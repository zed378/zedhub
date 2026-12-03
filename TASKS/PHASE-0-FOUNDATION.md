# 00 — Phase 0: Foundation

**Status:** Specified — baseline dated 2026-12-02; no implementation is complete.

This phase establishes the repository, pinned Go toolchain, local checks, CI, contract tooling, cross-platform build skeletons, release-signing skeleton, and Linux NAT lab. These cards describe future work; they do not report implemented capabilities. The lab must prove raw UDP connectivity before overlay implementation begins.

## Entry and exit

Read the [task conventions](00-TASK-CONVENTIONS.md), [roadmap](../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md), and [test strategy](../docs/TESTING/00-TEST-STRATEGY.md). Every card inherits the global Definition of Ready and Definition of Done. Sizes are relative estimates, not schedules. `TODO` means not started, including when task dependencies remain unmet.

| Gate | Required evidence |
|---|---|
| Entry | Baseline documents are available; unresolved decisions remain listed in the [backlog](BACKLOG.md). |
| Repository and tools | One Go module, pinned toolchain, documented layout, and repeatable local checks. |
| CI | Required checks are green on the selected CI platform; missing runners or skipped privileged tests do not count as passes. |
| Builds | Build skeletons for controller and relay on Linux amd64/arm64; agent and CLI on Linux amd64/arm64/armv7, Windows and macOS. Exact Windows/macOS architecture matrix is a plan gap to resolve before build acceptance. |
| Contracts | Protobuf lint, generation drift checks, and `buf breaking` run with an explicitly documented comparison base. |
| NAT lab | Two isolated node namespaces behind different NAT types exchange raw UDP; captures and assertions demonstrate the intended mappings and filtering. |
| Release foundation | Signing and reproducibility verification skeletons reject tampered test artifacts; production key custody remains Q-13. |

P1 must not begin before every P0 card and the exit evidence are accepted. Neither a successful cross-compilation nor a raw UDP test proves that an agent works on a target platform. No controller, relay, enrollment, or overlay feature is implemented in P0.

## Decisions and security mapping

| Reference | Effect on this phase |
|---|---|
| Q-12 | Repository hosting and CI platform must be confirmed before P0-08 can finish. Local scripts may be prepared independently. |
| Q-13 | Signing skeleton uses disposable test keys only. Production signing custody must not be silently selected. |
| Q-08 | Do not invent Zedhub's license; record dependency licenses separately. |
| Q-09 | Build all specified target families; first-release platform selection remains open. |
| Q-02 | No measured performance or capacity is claimed by the lab or CI skeleton. |
| [AB catalog](../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) | P0 creates harnesses. Feature-level abuse tests remain due in their assigned phases. |

### P0-01 — Repository and component skeletons

| | |
|---|---|
| **Status** | DONE |
| **Size** | S (estimate) |
| **Depends on** | None |
| **References** | [Repository structure](../docs/ENGINEERING/01-REPOSITORY-STRUCTURE.md), [Go standards](../docs/ENGINEERING/00-GO-STANDARDS.md), [ADRs](../MEMORY/DECISIONS.md) ADR-001, ADR-016 |
| **Specification required** | No — directory and executable scaffolding only |
| **Surface** | infra, controller, agent, relay, cli |

**Goal** — establish one Go module and the target component boundaries without product behavior.

**Steps** — create the documented target directories; pin the Go toolchain in `go.mod`; add buildable command skeletons for `zedhub-controller`, `zedhub-relay`, `zedhubd`, and `zedhub`; keep intentionally public packages separate from internal packages.

**Definition of Done** — module and command builds succeed from a clean checkout. Layout matches the specification, including `proto/`, `console/`, `deploy/`, `scripts/`, and `test/lab/`. Skeletons do not bind an unauthenticated management or control service. No copied VPN source or invented license is added.

**Abuse cases tested** — none directly; no protocol or privileged interface exists yet. P0-03 prepares AB-21 checks.

### P0-02 — Repeatable local developer commands

| | |
|---|---|
| **Status** | DONE |
| **Size** | M (estimate) |
| **Depends on** | P0-01 |
| **References** | [Local development](../docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md), [Go standards](../docs/ENGINEERING/00-GO-STANDARDS.md), [Git and review](../docs/ENGINEERING/03-GIT-AND-REVIEW-CONVENTIONS.md) |
| **Specification required** | No — tooling only |
| **Surface** | infra |

**Goal** — give local development and CI the same check entry points.

**Steps** — implement the planned Makefile commands; pin tool dependencies; document Linux prerequisites and privileged lab invocation separately from ordinary checks.

**Definition of Done** — `make setup`, `make check`, `make test`, `make test-lab`, `make test-abuse`, and `make build-all` have documented behavior and propagate failures. `make check` includes formatting, lint, `go vet`, staticcheck, gosec, and govulncheck. Setup reports unsupported or missing prerequisites. Empty abuse-test coverage is reported as incomplete, never as evidence that a security feature passed.

**Abuse cases tested** — none directly; tooling makes later AB-nn suites mandatory and visible.

### P0-03 — Secret hygiene and safe diagnostic harness

| | |
|---|---|
| **Status** | DONE |
| **Size** | M (estimate) |
| **Depends on** | P0-02 |
| **References** | [Errors, logging, and context](../docs/ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md), [Security baseline](../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), [Key management](../docs/SECURITY/03-KEY-MANAGEMENT.md) |
| **Specification required** | No — test tooling; runtime secret handling needs a feature specification in P1 |
| **Surface** | infra, lab |

**Goal** — keep sensitive material out of source control, fixtures, and test diagnostics from the first build.

**Steps** — configure secret scanning; provide synthetic fixtures and captured-output assertions; ensure future failure reports can be inspected without including credentials.

**Definition of Done** — deliberate synthetic scanner violations fail checks without printing their value. Safe synthetic identifiers are used in examples. Output checks cover logs, errors, and test reports. No real keys, user data, or chat-pasted credentials enter files. Test reports distinguish the harness from P1 runtime coverage.

**Abuse cases tested** — AB-21, harness coverage only; P1-02 and P1-13 must exercise actual runtime paths.

### P0-04 — Protobuf generation and compatibility checks

| | |
|---|---|
| **Status** | DONE |
| **Size** | M (estimate) |
| **Depends on** | P0-02 |
| **References** | [Control protocol](../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [Netmap](../docs/PROTOCOL/01-NETMAP.md), [CI and release](../docs/DEVOPS/01-CI-CD-AND-RELEASE.md) |
| **Specification required** | Yes — protocol tooling and compatibility contract |
| **Surface** | protocol, infra |

**Goal** — make protocol lint, reproducible generation, and breaking-change detection enforceable before messages are implemented.

**Steps** — pin protobuf and Buf tooling; define the generation workflow; document the initial baseline and subsequent comparison base.

**Definition of Done** — lint and generated-output drift checks run locally. A disposable incompatible schema mutation fails `buf breaking`; a compatible change passes. The initial absence of a prior release is handled explicitly rather than disabling future comparisons. P1 schemas and every subsequent major-version-compatible change inherit these checks. Transport and parser limits remain runtime obligations.

**Abuse cases tested** — AB-04 harness preparation; malformed-message and size-limit tests are due in P1-06, with parser fuzzing added alongside each parser.

### P0-05 — Cross-platform build matrix

| | |
|---|---|
| **Status** | DONE |
| **Size** | M (estimate) |
| **Depends on** | P0-01, P0-02 |
| **References** | [Go standards](../docs/ENGINEERING/00-GO-STANDARDS.md), [Repository structure](../docs/ENGINEERING/01-REPOSITORY-STRUCTURE.md), [ADRs](../MEMORY/DECISIONS.md) ADR-016, ADR-017 |
| **Specification required** | No — build skeletons only |
| **Surface** | infra, controller, relay, agent, cli |

**Goal** — expose unsupported dependencies before Linux runtime work begins.

**Steps** — encode the specified OS/architecture families; identify native driver and build constraints; register the unspecified Windows/macOS architecture matrix as a plan gap in the backlog workflow before accepting the matrix.

**Definition of Done** — `make build-all` builds controller and relay for Linux amd64/arm64 and agent/CLI skeletons for Linux amd64/arm64/armv7 plus the resolved Windows/macOS matrix. Unsupported targets fail visibly. Controller/relay static-link requirements are checked. Output records toolchain and target metadata. Build success is labelled compilation evidence, not Wintun, utun, installer, or E2E support.

**Abuse cases tested** — none directly; release-artifact tampering is prepared in P0-09 and tested fully under AB-23 in P5.

### P0-06 — NAT lab topology and lifecycle

| | |
|---|---|
| **Status** | REVIEW — lab runs on the shared owner VM (ADR-027 amendment); PG-24 details decided (ADR-047); interruption cleanup passes for all three stages at d74a0be; DoD check at P0-10 |
| **Size** | L (estimate) |
| **Depends on** | P0-02, P0-03 |
| **References** | [NAT lab](../docs/TESTING/01-NAT-LAB.md), [Test strategy](../docs/TESTING/00-TEST-STRATEGY.md), [NAT traversal](../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md) |
| **Specification required** | Yes — isolated network test topology and privileged setup |
| **Surface** | lab, infra |

**Goal** — create a repeatable Linux network-namespace and nftables environment for future traversal tests.

**Steps** — create isolated node, router, and reachable-service namespaces; implement explicit lab resource ownership; add setup, teardown, and interrupted-run cleanup; verify each NAT behavior independently.

**Definition of Done** — fixtures emulate full-cone, restricted-cone, port-restricted, and symmetric NAT, plus nested CGNAT. Tests establish actual mapping/filtering behavior with observations, rather than relying on fixture names. Reachability fixtures permit an outbound-only member configuration. Cleanup removes only lab-owned resources and leaves host routes and firewall rules intact. Missing privileges or nftables support fail the required lab gate visibly.

**Abuse cases tested** — AB-07 isolation harness preparation; no endpoint-candidate protocol exists yet. Real candidate-reflection tests are due in P2-03.

### P0-07 — Raw UDP proof and lab evidence

| | |
|---|---|
| **Status** | REVIEW — raw UDP proof and 16 calibration assertions pass on the lab VM (PG-24 decided, ADR-047); DoD check at P0-10 |
| **Size** | M (estimate) |
| **Depends on** | P0-06 |
| **References** | [NAT lab](../docs/TESTING/01-NAT-LAB.md), [Test strategy](../docs/TESTING/00-TEST-STRATEGY.md), [Performance method](../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md) |
| **Specification required** | No — executes the approved lab topology |
| **Surface** | lab |

**Goal** — demonstrate that the lab can test real packet delivery across distinct NAT behaviors.

**Steps** — stand up node namespaces behind two different NAT fixtures; use the lab's controlled endpoint exchange to exercise a feasible raw UDP path; collect mapping and packet-delivery assertions.

**Definition of Done** — `make test-lab` proves bidirectional raw UDP delivery for the selected feasible mixed-NAT topology and proves that deliberately blocked traffic does not arrive. Evidence identifies topology, nftables rules, observed endpoints, and commands. This is a harness proof, not a claim that arbitrary NAT combinations permit direct UDP. Capture artifacts contain synthetic traffic only. Repeated setup/teardown runs leave no stale lab resources.

**Abuse cases tested** — none at the product layer; isolation and blocked-delivery checks validate the harness used later for AB-03, AB-07, and AB-10.

### P0-08 — CI checks and required lab execution

| | |
|---|---|
| **Status** | BLOCKED — deferred by the owner: no CI for now (ADR-025, ADR-063); P0 exit uses recorded local evidence |
| **Size** | M (estimate) |
| **Depends on** | P0-02, P0-03, P0-04, P0-05, P0-07 |
| **References** | [CI and release](../docs/DEVOPS/01-CI-CD-AND-RELEASE.md), [Test strategy](../docs/TESTING/00-TEST-STRATEGY.md), [Backlog](BACKLOG.md) Q-12 |
| **Specification required** | No — CI integration of approved commands |
| **Surface** | infra, lab |

**Goal** — require the same foundation checks on review and integration.

**Steps** — configure the owner-selected platform; provision an isolated privileged lab runner; run checks, tests, contract checks, scans, and all-target builds; retain safe evidence.

**Definition of Done** — intentional lint, static-analysis, vulnerable-dependency, secret-scan, breaking-contract, build, and lab failures each block acceptance. Privileged lab execution is isolated from untrusted jobs and production credentials. A missing dependency or unavailable runner is not reported as a successful test. Green evidence exists for the baseline commit, including the raw UDP proof.

**Abuse cases tested** — AB-21 for CI output hygiene; AB-04 tooling checks only. Product abuse coverage is not inferred from a green skeleton pipeline.

### P0-09 — Release signing and reproducibility skeleton

| | |
|---|---|
| **Status** | DONE — release-integrity skeleton: sigstore-go offline verification with a real bundle, artifact-derived SBOM, manifests, checksums and reproducible builds verified at d74a0be and d2e7027; SG-09 (before the first signed release) and PG-06 (before the P5 updater) moved to release work (ADR-063, ADR-064) |
| **Size** | M (estimate) |
| **Depends on** | P0-03, P0-05 |
| **References** | [CI and release](../docs/DEVOPS/01-CI-CD-AND-RELEASE.md), [Key management](../docs/SECURITY/03-KEY-MANAGEMENT.md), [Security baseline](../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), [Backlog](BACKLOG.md) Q-08, Q-13 |
| **Specification required** | Yes — release integrity; no updater implementation |
| **Surface** | infra |

**Goal** — prepare a verifiable artifact pipeline without choosing unresolved production signing custody.

**Steps** — define artifact metadata, checksums, SBOM generation, and verification entry points; run repeat-build comparisons; use ephemeral synthetic signing material only in isolated tests.

**Definition of Done** — test artifacts verify, while unsigned, tampered, and wrong-key artifacts fail. Repeat builds from identical source and pinned inputs produce comparison evidence; unexplained differences block reproducibility acceptance. SBOM records third-party dependencies and licenses. No test private key is committed or printed. Q-13 remains open until the owner chooses custody; production signing and updater acceptance remain P5 obligations.

**Abuse cases tested** — AB-23, pipeline harness only; no claim of a signed production release or safe updater is made.

### P0-10 — Foundation exit review

| | |
|---|---|
| **Status** | WIP — owner gate decisions recorded (ADR-063 to ADR-065); waits on the A18 lab items and the Phase 0 summary record |
| **Size** | S (estimate) |
| **Depends on** | P0-01 through P0-09 |
| **References** | [Roadmap](../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md), [Acceptance criteria](../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), [Task conventions](00-TASK-CONVENTIONS.md), [Memory workflow](../MEMORY/README.md) |
| **Specification required** | No — evidence review |
| **Surface** | docs, infra, lab |

**Goal** — establish an auditable P0 exit before any P1 implementation starts.

**Steps** — review each card's evidence against the exit table; record outstanding owner decisions and gaps through the backlog owner; record completed work using the memory workflow.

**Definition of Done** — all P0 cards meet their DoD and the global DoD. CI is green and the mixed-NAT raw UDP proof is attached to the reviewed commit. Remaining Q-08/Q-13 production choices are explicitly distinguished from completed skeleton work. No unresolved gap needed by P1 is treated as decided. The phase record names the evidence and reviewer; it does not mark future product behavior implemented.

**Abuse cases tested** — review AB-04, AB-07, AB-21, and AB-23 harness evidence and confirm the later feature-test obligations remain assigned.
