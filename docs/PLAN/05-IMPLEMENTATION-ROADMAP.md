# 05 — Implementation Roadmap

**Status:** Specified — needs owner decision

This document defines the delivery order and phase gates for the Zedhub baseline dated 2026-12-02. It describes planned work, dependencies and evidence, not implemented capabilities. The target specification lives in `docs/`, executable work cards in `TASKS/`, and completed work and its rationale in `MEMORY/`.

## Delivery boundary

Zedhub is specified as a self-hosted L3 mesh VPN with WireGuard encryption, outbound member connections, direct paths when traversal succeeds, and ciphertext relay fallback. Member nodes need no public IP; the controller and at least one relay must nevertheless be reachable from every node. A small VPS is the reference deployment; domain, certificates and alternative reachability arrangements remain Q-01 in the [backlog](../../TASKS/BACKLOG.md).

The baseline excludes L2 bridging, broadcast or multicast emulation, mobile applications, compatibility with other VPN clients or control protocols, a hosted SaaS offering, and Kubernetes operators. It requires no third-party SaaS. Optional OIDC integration is an operator choice under Q-05.

## Reading order and authority

| Material | Purpose | Link |
|---|---|---|
| Scope | Product boundary and exclusions | [Product scope](01-PRODUCT-SCOPE.md) |
| Requirements | Functional obligations | [Requirements](02-REQUIREMENTS.md) |
| Quality requirements | Labelled targets and resource expectations | [Non-functional requirements](03-NON-FUNCTIONAL-REQUIREMENTS.md) |
| Architecture | Component relationships and trust boundaries | [System architecture](../ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md) |
| Decisions | Accepted specification ADRs and proposed ADRs | [Decision log](../../MEMORY/DECISIONS.md) |
| Work conventions | Task readiness, evidence and completion | [Task conventions](../../TASKS/00-TASK-CONVENTIONS.md) |
| Release evidence | Observable acceptance conditions | [Acceptance criteria](06-ACCEPTANCE-CRITERIA.md) |

No phase is complete merely because its cards have been drafted. No implementation or phase completion is claimed by this baseline.

## Sequence

```text
P0 Foundation
  |
  +-- exit evidence accepted --> P1 Core overlay
                                  |
                                  +--> P2 NAT traversal and relay
                                         |
                                         +--> P3 Policy, identity and DNS
                                                |
                                                +--> P4 Console, routing and platforms
                                                       |
                                                       +--> P5 Hardening and release

Each arrow requires the preceding phase's exit criteria to be met.
Owner decisions resolve conditional scope; they do not waive the gate.
```

Calendar dates, staffing and phase durations are unspecified. No schedule estimate is implied. Q-02, Q-09, Q-11 and Q-12 affect planning and must be resolved before making delivery commitments.

## Phase contracts

| Phase | Planned scope | Required exit evidence | Work cards |
|---|---|---|---|
| P0 — Foundation | Repository and one Go module; pinned toolchain; lint, vet, staticcheck, gosec and govulncheck; CI; target OS/architecture build scaffold; protobuf lint and breaking checks; signing skeleton; Linux namespace and nftables NAT lab | CI is green. A target lab topology with two namespaces behind different NAT types passes a raw UDP test. Build and contract tooling evidence is retained. | [P0](../../TASKS/PHASE-0-FOUNDATION.md) |
| P1 — Core overlay | Networks, nodes, pre-auth keys, IPAM, SQLite repository and audit table; gRPC machine-key challenge and netmap stream; Linux `zedhubd` with wireguard-go; `zedhub up/down/status/ping`; direct path with a reachable peer | A target lab pair of Linux nodes, one behind NAT and one reachable, exchanges WireGuard traffic. Restarting the controller does not drop the established tunnel. P1 abuse tests pass. | [P1](../../TASKS/PHASE-1-CORE-OVERLAY.md) |
| P2 — NAT traversal and relay | STUN; disco; candidates and concurrent probing; relay-first delivery and upgrade to direct; roaming; UPnP-IGD, NAT-PMP and PCP attempts; relay TCP/TLS transport (UDP deferred, ADR-168); relay map; `zedhub netcheck` | Every defined lab NAT pairing connects. The target is direct connectivity except symmetric with symmetric, port-restricted or CGNAT, which use relay (ADR-184). Roaming meets its approved target time. P2 abuse tests pass. | [P2](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md) |
| P3 — Policy, identity and DNS | Local accounts, TOTP, sessions and optional OIDC; admin RBAC; versioned ACL validation, assertions, compilation, peer visibility and inbound enforcement; key expiry and re-authentication; manual approval; tags; internal DNS; audit API | Authentication, authorization, ACL and enrollment abuse cases have passing tests. Session and CSRF controls are tested through the API/session surface before the P4 console. | [P3](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md) |
| P4 — Console, routing and platforms | Embedded console; API tokens; approved subnet routes and exit nodes; Windows and macOS agents; logs, metrics and alerts; deb/rpm/msi/pkg packages and container images | Every admin capability is available through the API and covered by the console. Windows and macOS pass the cross-platform E2E suite. Route and token abuse tests pass. | [P4](../../TASKS/PHASE-4-CONSOLE-ROUTING-PLATFORMS.md) |
| P5 — Hardening and release | Conditional PostgreSQL/HA; backup and restore; proposed network lock; external security review; parser fuzzing expansion; performance evaluation; operator and user documentation; release 1.0 | Applicable AC-01 through AC-30 have recorded passing evidence; no critical or high security finding remains open. Conditional criteria have an explicit owner disposition. | [P5](../../TASKS/PHASE-5-HARDENING-AND-RELEASE.md) |

The P2 connectivity target describes the controlled [NAT lab](../TESTING/01-NAT-LAB.md), not a guarantee for every real firewall or proxy. If neither a secure direct path nor a reachable authenticated relay is available, the connection fails closed.

## Security work by phase

| Phase | Abuse cases required by the baseline | Dependency or interpretation |
|---|---|---|
| P0 | Test tooling for subsequent AB cases | Signing scaffolding is not signed-release completion; the lab is not a production network. |
| P1 | AB-01..AB-05, AB-20, AB-21 | Minimum safe enrollment, replay resistance, exact AllowedIPs, bounded parsers, local socket permissions and secret-safe diagnostics precede broader identity work. |
| P2 | AB-06..AB-10 | Path authentication, reflection prevention, relay authorization, metadata exposure and fail-closed behavior are part of connectivity. |
| P3 | AB-11..AB-15, AB-17, AB-25; enrollment regression coverage | Policy failures must not enlarge access; expiry and stale-state behavior need an explicit contract. |
| P4 | AB-16, AB-18, AB-19; platform regression coverage | Route approval, exit selection and token scopes are enforced outside the UI. |
| P5 | AB-22..AB-24; regression of earlier cases | AB-24 documents an accepted controller-trust limitation until network lock is enabled and tested. |

Case definitions belong to the [attack-surface catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md). A final fuzzing campaign in P5 does not defer parser size limits or parser fuzz tests from the phase introducing a parser.

## Owner decisions and conditional scope

| Decision | Planning consequence | Required treatment |
|---|---|---|
| Q-01 | Reachability, DNS and TLS deployment | Resolve against [deployment topologies](../DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md); do not equate outbound agent connections with unreachable infrastructure. |
| Q-02, Q-03 | Scale, relay placement and bandwidth budget | Establish labelled targets through [performance method](../PERFORMANCE/00-TARGETS-AND-METHOD.md); no capacity result is claimed. |
| Q-04; ADR-004 Proposed | SQLite default and later PostgreSQL | P1 plans the SQLite path of ADR-004; confirmation is required before implementation freezes the storage contract. Both backends share repository tests if PostgreSQL proceeds. |
| Q-05 | Existing identity provider | Keep local accounts in P3; optional OIDC must not become a SaaS requirement. |
| Q-06 | Multi-network node membership | Baseline remains exactly one network per node; later scope requires an explicit decision. |
| Q-07; ADR-018 Proposed | SvelteKit static SPA versus React | Preserve the embedded console/API contract; do not treat the proposed stack as confirmed. |
| Q-08, Q-12, Q-13 | License, collaboration infrastructure and signing custody | Resolve before the corresponding repository, CI and distribution work becomes externally committed. |
| Q-09 | First-release platform priority | The target platform matrix remains ADR-016. Any change to the P4 exit gate requires an owner-approved specification change. |
| Q-10 | Audit and operational retention | Audit one year and operational logs thirty days are proposed initial values, not settled policy. |
| Q-11; ADR-019 Proposed | HA requirement and optional network lock | HA and network lock are separate decisions; neither follows automatically from the other. |

## Open gaps that gate the roadmap

These entries from the [backlog](../../TASKS/BACKLOG.md) must be closed before the phase named in the last column can meet its exit criteria. They identify missing contracts and do not approve an implementation choice.

| ID | Missing answer | Needed before |
|---|---|---|
| PG-04 | Define the minimum policy/peer-visibility mechanism for P1 and P2 before the full P3 ACL compiler, including directional reachability and reply handling. Default deny cannot be postponed. | P1 feature readiness |
| PG-05 | Approve numeric targets and measurement conditions for direct setup, relay overhead, fan-out latency, agent memory, capacity and roaming recovery. Q-02/Q-03 supply deployment inputs. | Performance-dependent phase exits |
| SG-01 | Specify cached-netmap validity, offline expiry, revocation delay, clock-skew handling and resynchronization. Preserve established tunnels without promising indefinite authorization. | P1 reliability contract; P3 expiry contract |
| PG-08 | Complete challenge replay rules, netmap sequencing/resync, disco formats, relay token claims/framing, keepalives and message/rate limits without selecting undocumented values. | The phase introducing each protocol surface |
| PG-07 | Specify co-hosted TCP 443 listener ownership, protocol dispatch and restrictive-egress/proxy support. TLS on port 443 alone is not an HTTP proxy compatibility contract. | P2 relay/deployment contract |
| PG-15 | Define Windows edition support, driver/package distribution and updater installation/rollback behavior under the signature-verification rule; connect these to Q-09/Q-13. | P4 platform/package specifications; P5 release |
| PG-16 | Define transit ACL semantics, approved route overlap/selection, exit-node consent and DNS/route rollback across supported hosts. An approved exit is a decryption endpoint, unlike a relay. | P4 routing; P3 DNS host integration |
| PG-19 | Define the phase-specific parser fuzzing evidence and how P5 expands it, plus the approved critical/high finding classification used by the release gate. | Parser feature readiness; P5 review |

## Owner decisions after the baseline (2026-12-02)

- **No CI for now (ADR-025).** Where an exit criterion says "CI green", the evidence until CI exists is a recorded local run of `make check`, `make test` and, where required, `make test-lab`, naming host, toolchain and commit. P0-08 is deferred. CI is revisited before P5-08.
- **No HA for 1.0 (ADR-024).** The P5 PostgreSQL and HA cards are dropped; P5 delivers tested backup and restore.

## Gate review procedure

1. Review the phase cards and their linked feature specifications against the fixed scope and ADR statuses.
2. Collect acceptance evidence, abuse tests, contract checks and lab configuration with their exact source revision.
3. Record unresolved Q/PG/SG items and distinguish blockers from explicitly deferred optional scope.
4. Record completed work and rationale in [MEMORY](../../MEMORY/README.md); this roadmap remains design intent.
5. Start the following phase only after the preceding phase's exit evidence meets the stated gate.

If evidence fails a gate, correct the work or request a specification decision. An unresolved target, unavailable required platform test, or open critical/high finding cannot be recorded as a passing result.
