# 03 — Non-Functional Requirements

**Status:** Specified — needs owner decision.

This document defines the quality, security, reliability, and measurement obligations of Zerohub. Performance quantities are targets awaiting the deployment profile in Q-02, not measured capabilities. The baseline dated 2026-12-02 supplies no benchmark results and assigns no unsupported numerical thresholds.

## Target interpretation

FR IDs describe behavior in [02](02-REQUIREMENTS.md). NFR IDs describe the conditions under which that behavior must hold. IDs are permanent and never reused. A target marked pending cannot be claimed as passed.

The [performance method](../PERFORMANCE/00-TARGETS-AND-METHOD.md) owns test execution details. The product owner must settle scale through [Q-02](../../TASKS/BACKLOG.md), relay resources through Q-03, and HA need through Q-11 before numerical release thresholds are finalized.

## Performance targets

| ID | Requirement and measurement boundary | Target | Decision dependency |
|---|---|---|---|
| NFR-01 | Direct-path setup time: elapsed time from eligible peer candidates being available to successful encrypted traffic on the selected direct path | Target pending; report distribution and failures by NAT combination | Q-02 |
| NFR-02 | Relay overhead: additional latency and throughput cost of forwarding compared with a documented direct-path reference under controlled link conditions | Target pending; report TLS/TCP and UDP separately with relay resource use | Q-02, Q-03 |
| NFR-03 | Netmap fan-out latency: elapsed time from a committed coordination change to application of its authorized update by connected recipients | Target pending; report recipient count, delivery failures, and distribution | Q-02 |
| NFR-04 | Agent memory: process memory under a documented idle, active-peer, and roaming workload, including userspace WireGuard mode | Target pending per OS/architecture and workload | Q-02, Q-09 |
| NFR-05 | Nodes per controller: active node population sustained with control sessions, update fan-out, and reconnect activity inside the agreed latency/resource targets | Target pending; record networks, nodes per network, controller hardware, and backend | Q-02, Q-04 |
| NFR-06 | Network-change recovery: elapsed time from an address/network change to restored encrypted peer traffic | Target pending; distinguish direct recovery and relay fallback | Q-02, Q-03 |
| NFR-07 | Concurrent relayed sessions and relay bandwidth capacity under the approved deployment profile | Target pending; report resource saturation and metered bandwidth | Q-02, Q-03 |

These are required target categories, not proposed benchmark numbers. Before a performance gate can pass, the agreed target values, workload, hardware, link conditions, and sampling method must be recorded. Measurements alone do not supply an owner-approved capacity requirement.

## Security and confidentiality

| ID | Requirement | Verification obligation |
|---|---|---|
| NFR-08 | Node private keys remain on their generating node; controller records and netmaps contain public keys only | Inspect enrollment, rotation, storage, diagnostics, and fixtures against [key management](../SECURITY/03-KEY-MANAGEMENT.md) |
| NFR-09 | User traffic remains end-to-end WireGuard encrypted across direct and relay paths | Capture test traffic and test secure-path failure; AB-10 |
| NFR-10 | No plaintext or unauthenticated fallback is permitted | Negative tests fail closed for invalid authentication, encryption, and relay credentials |
| NFR-11 | Default-deny ACL and receiving-agent filtering apply to every packet; server authorization applies to every API request | Policy assertions and AB-03, AB-11, AB-12, AB-15, AB-18, AB-19 |
| NFR-12 | No private keys, pre-auth keys, API tokens, session cookies, passwords, or TOTP secrets appear in logs, errors, metrics, fixtures, or test output | Secret scanning and AB-21 regression evidence |
| NFR-13 | Protocol parsers have explicit size limits and are fuzzed; network reads are bounded | Parser tests from P1 onward; fuzzing evidence for the release gate; AB-04 |
| NFR-14 | Agent local control access is limited to root/Administrators and any explicitly configured operator group | Platform permission and abuse tests; AB-20 |
| NFR-15 | Controller membership authority is documented without overstating protection against controller compromise | AB-24 and ADR-019 remain explicit in threat and operator documentation |

The [security controls baseline](../SECURITY/05-SECURITY-CONTROLS-BASELINE.md) supplies the control catalog. The [attack-surface catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) supplies the fixed abuse-case test references.

## Reliability and recovery

| ID | Requirement | Verification obligation |
|---|---|---|
| NFR-16 | Controller outage does not itself interrupt established tunnels using the last netmap | Restart/partition tests; expiry and existing security validity rules still apply |
| NFR-17 | Relay failure, roaming, and partitions preserve encryption and expose connection failure rather than downgrade | Failure injection with path and recovery evidence |
| NFR-18 | State-changing admin actions and their audit events commit in the same transaction | Inject transaction failures and verify neither side commits alone |
| NFR-19 | Backup/restore is verified before release | Restore drill under [backup and restore](../DEVOPS/02-BACKUP-AND-RESTORE.md); recovery-time and recovery-point targets await Q-11 |
| NFR-20 | Reconnect activity and netmap subscriptions are bounded against resource exhaustion | AB-05 under the Q-02 workload; limit values belong to the protocol specification |

Outage behavior is specified in [failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md). Continued use of a cached netmap does not promise receipt of new revocations while the controller is unreachable.

## Compatibility and maintainability

| ID | Requirement | Verification obligation |
|---|---|---|
| NFR-21 | Control protocol changes are versioned and backward compatible within a major version | `buf breaking` and contract tests |
| NFR-22 | Every component uses the pinned Go toolchain within one module | Build and toolchain checks from P0 |
| NFR-23 | CI includes lint, vet, staticcheck, gosec, govulncheck, target builds, and protobuf checks | Required P0 evidence before P1 starts |
| NFR-24 | Both storage backends run the same behavioral test suite if the proposed backend split is accepted | SQLite/PostgreSQL conformance evidence; Q-04 and Q-11 |
| NFR-25 | Linux, Windows, and macOS agents satisfy the same applicable cross-platform E2E contract | Platform matrix; Q-09 defines first-release selection |
| NFR-26 | Releases are reproducible from tagged source, signed, and accompanied by third-party dependency license/SBOM records | Release verification and signature rejection tests; Q-08 and Q-13 |

## Operations and usability

| ID | Requirement | Verification obligation |
|---|---|---|
| NFR-27 | Logs, metrics, and alerts support failure diagnosis without exposing credentials or user plaintext | [Observability](../OBSERVABILITY/00-LOGS-METRICS-ALERTS.md), AB-09, AB-21 |
| NFR-28 | Console operations have REST equivalents and usable states for pending, failed, denied, and disconnected operations | [Console specification](../FRONTEND/00-CONSOLE.md) and API parity review |
| NFR-29 | Audit and operational log retention follow an owner-confirmed policy | Q-10: proposed audit retention 1 year (initial value), logs 30 days (initial value) |
| NFR-30 | Installation does not require a third-party SaaS service | Deployment review; optional external OIDC is an operator choice |
| NFR-31 | No critical/high security finding remains open at the release gate | External review and recorded remediation verification in P5 |

Console accessibility details belong to the [console specification](../FRONTEND/00-CONSOLE.md); this document introduces no additional conformance level or browser-support commitment beyond the supplied baseline.

## Evidence and change control

Every result must name the tested source version, platform, deployment profile, workload, and method. Failed trials and excluded scenarios remain visible. The [NAT lab](../TESTING/01-NAT-LAB.md) supplies repeatable traversal conditions; internet behavior is not inferred solely from lab success.

Target changes require an explicit recorded decision and updated acceptance evidence. Numerical gaps remain tied to [Q-02, Q-03, Q-09, and Q-11](../../TASKS/BACKLOG.md); no performance acceptance claim is possible while its required threshold is unset.
