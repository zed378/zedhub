# 03 — Git and Review Conventions

**Status:** Specified

This document specifies how Zerohub changes are scoped, reviewed, and recorded against the target specification. The baseline date is 2026-12-02. Repository hosting, CI platform, and issue tracker remain open in Q-12; these conventions do not assume a particular provider or branch-protection configuration.

## Sources of authority

| Source | Purpose |
|---|---|
| [Documentation map](../README.md) | Find what the system must do. |
| [Task conventions](../../TASKS/00-TASK-CONVENTIONS.md) | Find the work card, required specification, and evidence format. |
| [Roadmap](../PLAN/05-IMPLEMENTATION-ROADMAP.md) | Enforce phase order and exit criteria. |
| [Decision log](../../MEMORY/DECISIONS.md) | Explain accepted and proposed architectural decisions. |
| [Backlog](../../TASKS/BACKLOG.md) | Track unresolved owner questions and plan or security gaps. |
| [Memory guide](../../MEMORY/README.md) | Record what was done and why. |

Do not silently replace a missing contract with implementation behavior. Raise the question before committing to a public API, data model, security boundary, or protocol format.

## Change scope

- Keep a change tied to a task ID such as `P1-07` and its declared surface.
- Keep commits focused on one logical change that can be reviewed and recovered independently.
- Separate unrelated cleanup from security, protocol, or data-model changes.
- Include generated artifacts with their authoritative source and generation evidence when required.
- Do not commit secrets, real keys, real user data, local state, or credentials supplied in chat.
- Do not include copied source from another VPN project; approved libraries retain their license obligations.

Use task-prefixed commit subjects, for example `P1-07: validate machine-key challenge replay rejection`. The subject describes the actual diff; the example does not allocate that task number.

Branch names, merge strategy, required reviewer count, and hosting-specific protections are unresolved workflow details under [Q-12](../../TASKS/BACKLOG.md). This baseline assigns no defaults to them.

## Required workflow

```text
task card + cited specification
            |
            v
feature specification when required
            |
            v
behavior and abuse tests + implementation
            |
            v
checks + review evidence + memory record
            |
            v
task completion against its exit conditions
```

A feature specification is required for work touching keys, authentication, ACL, protocol, data model, relay, enrollment, or updater behavior. Use the [feature template](../PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md) and store it according to the [feature-spec guide](../../MEMORY/specs/README.md).

Phase N+1 does not begin before Phase N meets its exit criteria. A convenient implementation dependency does not waive this rule.

## Review description

| Field | Required content |
|---|---|
| Task and outcome | Task ID, concrete problem, and resulting behavior. |
| Specification | Relative links to the sections covered by the change. |
| Boundaries | Affected components, protocol versions, persistence, and privilege changes. |
| Security | Applicable AB-nn scenarios, enforcement points, and failure behavior. |
| Compatibility | Migration needs, `buf breaking` evidence, supported platform impact. |
| Validation | Commands actually run, environment, results, and checks not run with reasons. |
| Recovery | How a failed rollout is detected and recovered; data compatibility limits. |
| History | Feature specification, memory record, and ADR or backlog reference for deviations. |

Describe only capabilities supported by the evidence. A successful build is not proof of NAT traversal, authorization correctness, or platform runtime support.

## Reviewer checks

| Area | Review obligation |
|---|---|
| Authorization | Server checks every API request; receiving agent checks every inbound packet. |
| Membership visibility | Nodes receive only peers allowed by compiled policy. |
| WireGuard | AllowedIPs are exact assigned addresses plus approved routes. |
| Keys and traffic | Node private keys remain local; controller and relay see no plaintext user traffic. |
| Failure paths | No plaintext or unauthenticated fallback; limits precede untrusted allocation. |
| Audit | State-changing admin action and audit event share a transaction. |
| Local privilege | Daemon socket permissions meet the specified administrator/operator boundary. |
| Contracts | Protocol changes are versioned and backward compatible within a major version. |
| Supply chain | Dependency licenses, SBOM changes, and release verification remain accountable. |

Use the [security baseline](../SECURITY/05-SECURITY-CONTROLS-BASELINE.md) and [abuse catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md); a security-relevant feature is unfinished without its applicable abuse tests.

## Design changes and records

`docs/PLAN/` and `docs/SECURITY/` describe design intent. Do not edit them as incidental cleanup during feature work. An intentional change must identify the affected requirement, explain the decision, and obtain the product-owner decision where required.

Write a change record together with the implementation. Record failures, limitations, and deviations as well as passing checks. Do not turn a proposed ADR into an accepted decision by implementing it without resolving its owner question.

Release review also follows [CI/CD and release](../DEVOPS/01-CI-CD-AND-RELEASE.md): reproducible tagged-source binaries, signatures, and updater signature verification remain mandatory. Key custody is [Q-13](../../TASKS/BACKLOG.md).
