# 04 — Protobuf Generation and Compatibility Checks

**Status:** Specified; execution review incomplete (see the P0-04 check record).

This specification defines the P0 contract-tooling foundation for protobuf lint, reproducible Go code generation, and backward-compatibility checks. It creates a versioned placeholder schema only; it does not define or implement the control protocol. The schema and configuration are planned inputs and do not claim that any tool has run successfully.

## 01 — Metadata and traceability

| Field | Value |
|---|---|
| Task and phase | P0-04, Phase 0 Foundation; surfaces: protocol and infra. Depends on P0-02 and the P0 phase gate. |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-02. |
| Decision status | ADR-005 and ADR-006 govern transport and key roles. No new ADR is proposed. PG-08 and PG-09 remain open and block implementation of their detailed wire contracts. |
| Traceability | FR-07, FR-08; NFR-21, NFR-23; AC-03; AB-04 (tooling preparation only). |
| Review roles | Protocol implementation, security, and operator/tooling review. No named assignees. |

## 02 — Problem and intended outcome

The control and netmap specifications require protobuf lint, generated code, and compatibility checks, but the repository has no accepted control schema or tooling contract. P0-04 establishes a repeatable Buf module and generator configuration and a minimal `zedhub.control.v1` envelope so later protocol work has a versioned baseline. Success is demonstrated by lint, generation and drift checks, and compatible/incompatible `buf breaking` fixtures under AC-03. No such result is claimed here.

## 03 — Scope, exclusions and dependencies

Included: Buf module configuration, pinned local Go protobuf generators, committed generated output under `proto/gen/go`, a source-relative generated-code destination, standard lint and file-level breaking checks, and the minimal placeholder envelope (ADR-086). Buf CLI version pinning and local check entry points are delivered through P0-02's pinned tooling. Excluded: control RPCs, message exchange, version negotiation, challenge/authentication, enrollment, netmap serialization, parser/runtime behavior, and CI platform selection (Q-12). Generated output is never edited by hand. The placeholder does not authorize P1 work before P0 exit. Product scope remains L3 only, with no mobile clients, third-party VPN compatibility, SaaS dependency, or Kubernetes operator.

## 04 — Actors, ownership and permissions

This task introduces no user-facing actor, resource, or permission. Developers and CI invoke read-only contract tooling over schema sources; only reviewed source changes alter the contract. The future controller and agent own their respective protocol endpoints, and network authorization remains enforced by the control service and receiving agent under the existing contracts. The REST RBAC contract in [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) is unaffected because no management operation or mutable network resource is added.

## 05 — User flows and state transitions

There is no runtime user or node state transition. The developer/tooling flow is:

| Initiator | Prior state | Authorization | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| Developer or CI | Schema source present | Repository read access | Run pinned lint/check commands | Source remains unchanged | Lint result and exit status |
| Developer or CI | Schema source present | Repository read access | Generate code from schema | Generated output reflects source | Reproducible generated diff or clean drift check |
| Reviewer or CI | Baseline schema available | Repository read access | Compare candidate schema to baseline | Compatible, or rejected as breaking | `buf breaking` result and exit status |
| Developer | Tool unavailable or check interrupted | Repository read access | Retry with pinned tooling | No contract state is inferred from an incomplete run | Failure remains visible; no pass is recorded |

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| FR-07, FR-08 (future P1 behavior) | Preserve the specified outbound TLS 1.3 control connection and authorized netmap delivery when their schemas are later defined; this placeholder adds neither behavior. | The schema contains no RPC or runtime behavior that could be mistaken for those features. | Schema review; AC-03 tooling checks. |
| NFR-21 | Version control protocol changes and require backward compatibility within a major version. | Lint and breaking checks are configured; an incompatible schema fixture is rejected. | AC-03; P0-04 contract checks. |
| NFR-23 | Include protobuf checks in the foundation toolchain. | Pinned local checks expose lint, generation drift, and breaking results. | AC-01 and AC-03. |

No requirement is weakened or redefined by this feature specification.

## 07 — Quality targets and measurement

Applicable quality contracts are NFR-21 and NFR-23. This tooling task has no performance target: it adds no runtime path and makes no latency, capacity, or resource claim. Tool versions and schema source revision must be recorded in check evidence. The pinned Buf CLI is supplied by P0-02; the remote generator version is fixed in `buf.gen.yaml`. No performance measurement is applicable under [the performance method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md).

## 08 — Architecture and trust boundaries

```text
reviewed .proto source
        |
        +--> pinned Buf CLI: lint / breaking
        |
        +--> pinned remote Go generator --> generated Go source (build output)
```

This is a build-time contract path only. It crosses no runtime trust boundary and handles no credentials, keys, user traffic, or persistent state. The future controller remains the membership authority; user traffic remains end-to-end encrypted. See [system architecture](../../docs/ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md) and [trust boundaries](../../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md).

## 09 — Control protocol contract

The new schema declares package `zedhub.control.v1` and a placeholder `ControlEnvelope` with major and minor version marker fields. Its `go_package` is `github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1;controlv1`, aligned with the module path `github.com/zed378/zedhub` now set in `go.mod`. It defines no gRPC service, RPC, authentication transcript, challenge binding, session, enrollment exchange, or error contract. It does not implement TLS or transport behavior. Compatibility is checked at file level against an explicitly selected prior schema baseline; the initial baseline has no prior release, and subsequent checks must compare against the accepted baseline or release reference. Removed field numbers and names must not be reused. Exact Buf CLI version is provided by P0-02's pinned tools; the generator is pinned in `buf.gen.yaml`. PG-08 still owns service/message names, transcript/session binding, enrollment handoff, rotation, and negotiation. PG-09 still owns netmap schema and synchronization. SG-03 still owns runtime parser and resource bounds. See [control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) and [netmap](../../docs/PROTOCOL/01-NETMAP.md).

## 10 — Data plane and WireGuard

Not applicable: this task changes build-time protocol tooling and adds no peer configuration, packet path, address, route, AllowedIPs, or filter. These remain governed by [WireGuard data plane](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md); no data-plane behavior is claimed.

## 11 — Agent and local host integration

Not applicable: no daemon, CLI, local socket, privileged operation, key store, route, interface, or DNS behavior is introduced. Existing boundaries remain in [agent architecture](../../docs/ARCHITECTURE/03-AGENT.md).

## 12 — NAT traversal, roaming and path selection

Not applicable: this schema foundation defines no discovery messages, candidates, probes, mappings, or connectivity selection. These are later-phase concerns in [NAT traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md) and PG-10/SG-11.

## 13 — Relay behavior and resource limits

Not applicable: no relay message, credential, transport, forwarding behavior, or runtime limit is introduced. The ciphertext-only relay contract remains in [relay protocol](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md); PG-11 and SG-04 remain open for that work.

## 14 — Keys, enrollment and lifecycle

Not applicable: no key, challenge, enrollment credential, lifecycle state, or rotation message is represented by the placeholder. No private material is generated, transmitted, stored, or logged. Future behavior remains governed by [key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md), [node lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), PG-08, and SG-02.

## 15 — Identity, admin authorization and network ACL

Not applicable: contract tooling has no caller authorization or network policy effect. It does not implement API authorization or packet filtering. Existing authority remains in [identity and sessions](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) and [network ACL policy](../../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md).

## 16 — Data model, transactions and migration

Not applicable: there are no database tables, fields, persistent mutations, migrations, or audit events. Generated code is a build artifact derived from schema source and is not controller state. The data model and atomic audit contract remain unchanged.

## 17 — REST API, CLI and console

Not applicable: no HTTP endpoint, CLI command, console action, or management API capability is added. The REST and UI contracts remain unchanged.

## 18 — Addressing, routing and DNS

Not applicable: this contract-tooling foundation carries no addresses, route advertisements, DNS records, or resolver settings. Address and name visibility rules remain unchanged.

## 19 — Failures, recovery and compatibility

| Failure class | Required behavior |
|---|---|
| Controller loss or partition | Not applicable to tooling. Future cached-netmap behavior remains SG-01. |
| Relay/direct-path loss | Not applicable; this task adds no traffic path. |
| Host interruption | An interrupted local check is a failed/incomplete check, never a pass. Re-running it uses the same pinned tools and sources. |
| Clock skew | Not applicable; no expiry, token, or time-dependent protocol behavior is added. |
| Mixed versions | No runtime negotiation is defined. The schema namespace is `v1`; `buf breaking` enforces schema compatibility against an explicitly documented baseline. PG-08 must decide runtime negotiation and support behavior before P1 protocol implementation. |

No fallback transport or runtime compatibility behavior is introduced.

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset/actor/scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| AB-04 | Malformed or incompatible protocol contracts could evade review or create unsafe future parser assumptions. This task only prepares the tooling harness. | Pinned lint/generation/breaking checks; no runtime parser is added. Future parsers require explicit size limits and fuzzing from their introduction. | CI/check failure output must identify the failing contract check without including secrets. | Deliberately incompatible schema change fails `buf breaking`; compatible change passes. P0 harness evidence under AC-03; runtime malformed-message and fuzz tests remain P1-06. |

No credential, local privilege, reflection, or cross-network attack surface is added. Security controls and the canonical AB meanings remain in [attack scenarios](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [security baseline](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), and [incident response](../../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md).

## 21 — Test plan, acceptance and evidence

P0-04 validation will run pinned Buf lint and generation, verify generated output is deterministic and drift-free, and compare a compatible schema evolution and a disposable incompatible mutation against the selected baseline. Evidence records source revision, exact tool versions, commands, fixtures, outcomes, and skips. AC-03 is the applicable acceptance criterion; AB-04 coverage is tooling preparation only. Runtime parser size-limit, malformed-message, and fuzz coverage is due with P1-06 and must not be inferred from these checks. No test result is asserted by this specification.

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| Phase work | P0-04 depends on P0-02 and the P0 foundation gate. P1 protocol implementation waits for P0 exit and its own readiness evidence. |
| Deployment/release | No runtime ports, certificates, release signing, or updater behavior changes. CI/release gates consume the protobuf checks under [CI/CD and release](../../docs/DEVOPS/01-CI-CD-AND-RELEASE.md). |
| Operation | No runtime logs, metrics, alerts, backup, or incident behavior changes. Check output contains no secrets. |
| Documentation | This feature specification and the four task-authorized schema/config files define the proposed P0 foundation. Shared plan/security intent is not changed. |
| Open decisions | PG-08: control RPCs, challenge transcript, session binding, enrollment handoff, key rotation, and version negotiation before P1. PG-09: netmap schema, sequencing, resynchronization, commit-to-stream ordering, and atomic application before P1. SG-03: concrete runtime parser/message/resource budgets before affected parsers ship. Q-12: CI platform selection before CI integration. The `go.mod` module path is set to `github.com/zed378/zedhub`, and the schema's `go_package` is aligned with it. |
| Completion record | Upon actual completion, record commands and observed results in the task memory record and update task tracking as the task workflow requires. This specification is not completion evidence. |

Before readiness review, validate relative links and ensure future check records distinguish configured behavior from executed evidence. No unresolved wire contract is silently selected here.
