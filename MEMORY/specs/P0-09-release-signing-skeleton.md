# 09 — Release signing and reproducibility skeleton

**Status:** Ready for implementation review except for the listed open items; P0-03/P0-05 evidence remains prerequisite for acceptance. Offline `sigstore-go` v1.4.1 bundle verification is integrated under ADR-052/ADR-053; production literal signer identity remains open under SG-09.

This specification records the Phase 0 release-integrity skeleton for P0-09. The implementation serializes and verifies deterministic manifests, writes and verifies sorted SHA-256 checksums, compares repeat builds across the target matrix, emits and verifies CycloneDX 1.5 JSON from each shipped artifact's embedded Go build information, verifies raw Ed25519 signatures with disposable test identities, and verifies Sigstore bundles offline with `sigstore-go` v1.4.1 (ADR-052) on Go 1.27.4 (ADR-053) against supplied or embedded trusted-root JSON and exact OIDC issuer/subject pins (no regular expressions). The SBOM records each artifact's digest, Go version, main module, and exactly its embedded dependency versions, sums, and replacements. License lookup reads only the local Go module cache and accepts only explicit SPDX identifiers; unavailable identifiers remain `unknown` and fail verification closed unless explicitly permitted for review. A test builds all four skeleton commands twice with identical build flags and compares the bytes. Real `sigstore-go` public-good bundle verification and negative controls (tampered artifact, wrong identity, missing/malformed bundle, input bounds) are tested in `internal/release` and `test/release-tools` using copied Apache-2.0 fixtures under `internal/release/testdata`. The shell verifiers invoke the test-only Go tool under `test/release-tools` using the pinned Go binary with `GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off` so offline toolchain checksum lookup does not block execution. ADR-022 settles the project license (`Apache-2.0`), ADR-023 accepts Sigstore cosign keyless signing, ADR-028 settles the production identity policy, ADR-052 selects `sigstore-go`, and ADR-053 pins Go 1.27.4; the literal issuer and subject remain open under SG-09. This status is not release evidence.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P0-09 — Release signing and reproducibility skeleton](../../TASKS/PHASE-0-FOUNDATION.md#p0-09--release-signing-and-reproducibility-skeleton); Phase 0, Foundation; infra surface. |
| Baseline and authoring date | Specification baseline and authoring date: 2026-12-02. |
| Preceding gate evidence | P0-03 secret-hygiene harness and P0-05 build-matrix evidence are required before implementation acceptance; this specification does not certify either dependency DONE. |
| Decision status | Accepted [ADR-001, ADR-016, ADR-017, ADR-020, ADR-023, ADR-028, ADR-052 and ADR-053](../DECISIONS.md) govern Go 1.27.4, target families, deployment, provenance, keyless cosign signing, and `sigstore-go` v1.4.1 offline bundle verification. ADR-028 pins one dedicated OIDC identity exactly and requires an artifact-shipped Sigstore bundle with offline verification. ADR-004 and ADR-018 are accepted; ADR-019 remains Proposed and is unrelated to this skeleton. SG-09 retains the literal issuer and subject values. |
| Requirements | Preparatory coverage for [FR-45](../../docs/PLAN/02-REQUIREMENTS.md), [NFR-26](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md); NFR-12, NFR-22 and NFR-23 apply to hygiene, pinned inputs and checks. |
| Acceptance and security | P0 contribution to [AC-01 and AC-03](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md); preparation only for P5 AC-27. [AB-23 and AB-21](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [SC-16 and SC-11](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), [DET-11 and DET-08](../../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md). |
| Review roles | Build/tooling implementation reviewer, security reviewer for verification and secret isolation, and release/operator reviewer for evidence and unresolved signer-identity policy. No named assignee or release authority is invented. |

The [CI/CD and release contract](../../docs/DEVOPS/01-CI-CD-AND-RELEASE.md), [key-management contract](../../docs/SECURITY/03-KEY-MANAGEMENT.md), P0-09 card and backlog are authoritative. No new FR/NFR/AC/AB identifiers are allocated here.

## 02 — Problem and intended outcome

Buildable command skeletons alone cannot demonstrate artifact integrity, traceable dependencies or reproducibility. A future operator needs to distinguish an authentic artifact from a replacement and to trace a binary to its exact source and build inputs. P0 must establish these checks before later runtime components and distribution workflows depend on them.

Implemented observable outcomes are deterministic manifests/SBOM JSON, sorted checksums, byte comparison, and verification that accepts the matching Ed25519 public key and rejects missing signatures, modified bytes, wrong keys, and verifier input over the initial size bound. The helpers do not orchestrate repeat builds or create a release evidence bundle. Production signing, release reproducibility evidence and updater acceptance remain future obligations; no result beyond the recorded local checks is claimed here.

## 03 — Scope, exclusions and dependencies

Implemented behavior is deterministic manifest serialization and verification, checksum generation and 1:1 verification, repeat-build byte comparison, CycloneDX JSON serialization and verification from shipped artifacts' embedded Go build information, offline license lookup from the local module cache, Ed25519 sign/verify helpers, `sigstore-go` v1.4.1 offline Sigstore bundle verification (`SigstoreVerifier`, `verify-sigstore`, `scripts/release-verify.sh --sigstore`) against supplied or embedded trusted-root JSON and exact issuer/subject pins, and shell entry points for manifest, checksum, repeat-build, verification and SBOM workflows. A package test builds all four skeleton commands twice with `-trimpath -buildvcs=false` and `CGO_ENABLED=0` and compares the resulting bytes. The SBOM records only dependencies present in each artifact's build information, including versions, sums, replacements, Go version, main module and artifact digest; license metadata is read offline and remains `unknown` unless an explicit SPDX identifier is present. Verification compares the complete deterministic document with the supplied artifacts and fails closed on mismatches or unknown licenses unless explicitly flagged for review. The package does not build and publish production release artifacts, invoke `cosign` against Fulcio/Rekor, deploy a production Sigstore trust root, or capture a complete release evidence bundle. [P0-03 and P0-05](../../TASKS/PHASE-0-FOUNDATION.md) remain prerequisite evidence for card acceptance; P0-02 supplies local command conventions. ADR-025 records that there is no CI for now, so this skeleton is local tooling only.

Excluded behavior is production key provisioning, live `cosign` CLI/OIDC/Rekor invocation, production Sigstore trusted-root deployment, release publication, automatic downloads, installation, rollback protection, key-recovery implementation and any updater. Platform installers, driver distribution, macOS signing/notarization and platform runtime support remain later-phase work under Q-09/PG-15. The Windows/macOS architecture matrix is decided by ADR-033 while Wintun/Windows-arm64 support remains open under PG-30; a partial matrix cannot be labelled complete.

The project license is Apache-2.0 under ADR-022. The artifact-based inventory takes dependency identities and sums from each binary's embedded Go build information and identifies licenses only from explicit SPDX headers in locally cached module files; other cases are `unknown` and require review. No SaaS signing dependency, Kubernetes integration, L2 feature, mobile client, VPN compatibility or copied VPN source is introduced. Test suites exercise disposable local Ed25519 keys, real `sigstore-go` public-good bundle testdata (`internal/release/testdata`, Apache-2.0), and isolated virtual Sigstore CAs; they do not invoke `cosign` or establish production trust roots.

## 04 — Actors, ownership and permissions

The developer or isolated test runner owns its disposable build workspace and generated test keys. A verifier is given artifact bytes, verification material and an explicit test trust identity. The reviewer inspects sanitized evidence. An attacker may replace artifact bytes, metadata, signatures or an offered public key; none of these inputs can authorize its own trust identity.

ADR-028 requires one dedicated manual release OIDC identity with exact issuer and subject pins; the literal values remain open under SG-09. When CI is introduced, its identity has a bounded migration window, after which the manual identity is removed. ADR-025 means releases are built and signed manually for now; Q-12 remains open for the future CI host. Unreviewed source and untrusted jobs must not receive production signing authority. Test signing material stays in the isolated run and is unavailable to unrelated jobs.

This is repository/release infrastructure, not a network-scoped management resource. Owner, network-admin, network-auditor and member roles gain no signing permission. The [RBAC contract](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) continues to govern product requests; there is no new product endpoint or UI authorization boundary.

## 05 — User flows and state transitions

States below describe a disposable test run, not node enrollment or production release lifecycle states.

| Initiating actor | Prior state | Authorization | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| Developer/test runner | Not started | Local workspace permission; no production authority | Capture source and pinned build inputs | Inputs recorded | Revision, target and toolchain manifest |
| Test runner | Inputs recorded | Isolated workspace | Build twice from identical inputs in separate clean build locations | Compared or rejected | Per-target digests and comparison report; unexplained differences block acceptance |
| Test runner | Compared | Disposable test identity only | Generate ephemeral signing material and sign selected test artifact | Test-signed | Signature, public test identity and artifact reference; no private material in evidence |
| Independent verifier | Test-signed | Explicit matching test trust identity | Check checksum and signature against exact artifact bytes | Verified for test use | Success labelled test-only |
| Independent verifier | Candidate artifact | No authority inferred from offered metadata/key | Missing signature, modified artifact or wrong identity | Rejected | Nonzero failure with bounded, secret-free reason |
| Runner | Any incomplete state | Own run resources only | Build, signing or verification interruption | Incomplete; cleanup attempted | Failure/incomplete report, never a reusable success marker |
| Developer/test runner | Rejected or incomplete | Fresh isolated run | Retry with regenerated test identity and rebuilt outputs | Inputs recorded | New evidence; stale signatures/results are not reused |

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Planned test reference |
|---|---|---|---|
| [FR-45](../../docs/PLAN/02-REQUIREMENTS.md) | Prepare tagged-source provenance and signature verification without implementing updater installation | Test artifacts map to exact source/input metadata; positive verification succeeds and negative cases fail | AB-23 pipeline harness in section 21; P5 retains full FR-45 acceptance |
| [NFR-26](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md), SC-16 | Record repeat-build comparisons and third-party dependency/license inventory | Rebuild report and SBOM identify versions, targets and license obligations; unexplained differences fail acceptance | Rebuild and inventory cases in section 21 |
| NFR-12, SC-11 | Keep test private material out of source, fixtures and diagnostic/evidence output | Captured success, rejection and cleanup output contains no protected sentinel/private key | AB-21 harness checks |
| NFR-22, NFR-23 | Use pinned build inputs and propagate prerequisite/build/check failures | Missing tools or targets are reported as incomplete/failing, not a passing release gate | Prerequisite and failure-propagation cases |

These obligations prepare existing requirements; they neither weaken release verification nor claim completion of P5 acceptance.

## 07 — Quality targets and measurement

The correctness target is matching artifact bytes for repeat builds with identical source and pinned inputs, with every unexplained difference blocking reproducibility acceptance. Record comparison scope per target; do not infer a whole-matrix result from one binary. Compare binary outputs separately from run-specific evidence, ephemeral signatures and incidental report timestamps.

Apply NFR-12, NFR-22, NFR-23 and NFR-26 from the [NFR catalog](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md). Reports identify host OS/architecture, Go/tool versions, dependency inputs, environment, flags, source reference, output digest and commands. If timings or memory are collected, label them measured and state hardware, workload, units and boundaries under the [performance method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md). No build-time, capacity or overlay performance threshold is selected; overlay path type is inapplicable to this local build harness. PG-05 performance decisions are not resolved here.

## 08 — Architecture and trust boundaries

```text
Identified source + pinned inputs
    -> isolated repeat builds -> binary comparison + manifest + SBOM
    -> isolated test signer [ephemeral private key stays here]
    -> artifact bytes + checksum + signature + public test identity
    -> independent verifier [explicit expected test trust identity]
    -> sanitized test evidence, never production publication
```

For production releases, ADR-028 requires one dedicated OIDC signer identity pinned by exact issuer and subject, with a Sigstore bundle shipped beside each artifact. Under ADR-052, `internal/release.SigstoreVerifier` wraps `sigstore-go` v1.4.1 (`pkg/verify`, `pkg/root`, `pkg/bundle`) to accept embedded or caller-supplied trusted-root JSON and exact issuer/subject pins (without regex matching), enforce transparency-log inclusion and signed observer timestamps offline, bound all inputs (`maxArtifactSize` 64 MiB, `maxMetadataSize` 4 MiB, `maxIdentityBytes` 4096), and fail closed on missing, malformed, wrong-identity, or tampered inputs. Production trust-root embedding/rotation and the literal issuer and subject remain open under PG-06 and SG-09.

The build/sign/verify boundary is the only changed surface. A checksum detects content change but is not independent proof of authenticity. Verification must bind the signature to the actual artifact, and the expected signer must come from the explicit test setup rather than attacker-supplied adjacent metadata. Build provenance and reproducibility evidence remain necessary even when a signature verifies.

Per [architecture](../../docs/ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md) and [trust boundaries](../../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md), neither controller nor relay receives plaintext user traffic or node private keys. This harness processes synthetic build artifacts and no user packets. The controller remains trusted for membership; Proposed ADR-019 is unaffected.

## 09 — Control protocol contract

Not applicable: no gRPC service, protobuf schema, challenge transcript, TLS configuration, netmap field, sequence, delta or resynchronization behavior changes. The boundary is local release tooling, outside the [control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) and [netmap](../../docs/PROTOCOL/01-NETMAP.md). Existing compatible-major-version and `buf breaking` checks remain required by the normal check workflow; this specification supplies no wire contract and does not settle PG-08.

## 10 — Data plane and WireGuard

Not applicable: the harness never configures peers, interfaces or packet filters and never forwards traffic. The [WireGuard data-plane contract](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md) remains intact: AllowedIPs are exactly peer addresses plus approved routes, receiving agents enforce policy, and traffic fails closed without an authenticated encrypted path. Compilation or signing evidence establishes no wireguard-go/kernel backend parity or target-host runtime support.

## 11 — Agent and local host integration

No `zedhubd` runtime operation, `zedhub` user command, local control socket, interface, route or resolver change is included. The [agent contract](../../docs/ARCHITECTURE/03-AGENT.md), including root/Administrators and explicitly configured operator-group socket access, is unaffected. Verification entry points belong to developer tooling and do not install or execute a verified binary as part of a trust check.

Local test workspace cleanup must release only resources owned by that run and remove ephemeral private material after success, failure or cancellation. Isolate concurrent runs so outputs or key material cannot be confused. Host interruption leaves the run incomplete and requires a fresh run; do not claim guaranteed secure erasure from storage. PG-15 remains open for platform/updater integration.

## 12 — NAT traversal, roaming and path selection

Not applicable: the release harness exchanges no endpoint candidates, STUN requests or disco probes and selects no direct/relay path. [Traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md) and [disco](../../docs/PROTOCOL/02-DISCO-MESSAGES.md) remain unchanged. No port mapping or birthday-paradox spraying is introduced; this work cannot establish NAT-lab or roaming acceptance.

## 13 — Relay behavior and resource limits

Not applicable: no relay listener, token verifier, forwarding queue, relay map or latency selection changes. The [relay protocol](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md) remains ciphertext-only and controller-authorized. Test release-signing keys are distinct from controller relay-token keys. PG-07/PG-08 relay integration and framing gaps are not resolved by signing artifacts; no new network parser is introduced here.

## 14 — Keys, enrollment and lifecycle

The relevant key class is the release-signing identity, separate from the node's Ed25519 machine identity and Curve25519 WireGuard/disco keys in [key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md). No enrollment, approval, node expiry, rotation or revocation behavior changes. Node private keys remain on their generating nodes; SG-01 offline validity remains outside this task.

Only ephemeral synthetic signing material generated during isolated tests is permitted. Never commit a private test key, embed it in a fixture, print it or retain it in reports/artifacts. Public test verification material must be clearly labelled disposable and must never become a product trusted root. The test verifier receives the expected public identity explicitly; a substituted key must fail.

**[ADR-023](../../MEMORY/DECISIONS.md#adr-023--release-signing-sigstore-cosign-keyless) accepts keyless cosign signing. [ADR-028](../../MEMORY/DECISIONS.md#adr-028--release-signer-identity-one-dedicated-identity-offline-bundle-verification) sets one dedicated identity pinned by exact issuer and subject, artifact-shipped bundles, offline verification, and fail-closed behavior for a missing or invalid bundle. [ADR-052](../../MEMORY/DECISIONS.md#adr-052--release-signature-verification-uses-the-sigstore-go-library) selects `sigstore-go` for bundle verification; `sigstore-go` v1.4.1 is integrated in `internal/release` and `test/release-tools` on Go 1.27.4 ([ADR-053](../../MEMORY/DECISIONS.md#adr-053--go-toolchain-1274-and-analyzer-pins-for-it)). [SG-09](../../TASKS/BACKLOG.md#security-gaps) remains OPEN for the literal issuer and subject values and emergency trust-policy authority, and [PG-06](../../TASKS/BACKLOG.md) remains OPEN for trusted-root snapshot format, update delivery, and rollback protection.** Offline keys and hardware tokens are not the selected custody for the baseline. A test against public fixtures does not supply production signer literals or updater trust-root rotation. PG-06 separately blocks updater trust distribution and rollback protection.

## 15 — Identity, admin authorization and network ACL

No session, account, token, management request, ACL rule, policy assertion or peer-visibility behavior changes. [Identity/sessions](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) and [ACL policy](../../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md) remain the product authority; receiving-agent default-deny enforcement continues to apply to every packet. PG-04 early-phase policy is not decided here.

Release verification authorizes acceptance of a test artifact against an expected test identity, not network membership or administrative access. Wrong-key or invalid verification has no permissive fallback. Production signer identities and CI privileges remain subject to SG-09 and Q-12.

## 16 — Data model, transactions and migration

Not applicable to the [product data model](../../docs/DATABASE/00-DATA-MODEL.md): no database table, column, constraint, index, repository query or migration changes. There is no persistent state-changing product admin action requiring a new audit transaction. Existing atomic audit requirements remain intact; Q-04 and Proposed ADR-004 backend decisions are unaffected.

Build manifests, checksums, SBOMs, signatures and reports are release evidence files, not controller records. Retain public provenance and outcomes only; exclude private signing material. Incomplete outputs must not be mistaken for an accepted result after interruption. This skeleton does not implement cosign metadata, trusted-root distribution or the updater contract; those remain bounded by SG-09 and PG-06.

## 17 — REST API, CLI and console

Not applicable to `/api/v1`, JSON resource contracts, pagination, RFC 9457 errors, sessions or console views: no management route or console capability is added. [API standards](../../docs/API/00-API-STANDARDS.md), [management API](../../docs/API/01-MANAGEMENT-API.md) and [console](../../docs/FRONTEND/00-CONSOLE.md) retain their existing contracts, including API parity and Q-07.

Implemented shell entry points are `scripts/release-manifest.sh`, `scripts/release-checksums.sh`, `scripts/release-reproducible.sh`, `scripts/release-verify.sh` (including `--sigstore`) and `scripts/release-sbom.sh`, backed by `test/release-tools` (`verify`, `verify-sigstore`, `manifest`, `verify-manifest`, `checksums`, `verify-checksums`, `sbom`, `verify-sbom`, `self-test`). The SBOM command inventories the local module graph, reports only explicit cached SPDX identifiers, and verifies the resulting CycloneDX JSON against the local module stream. The verifier in `test/release-tools` supports disposable Ed25519 test keys (`verify`) and offline `sigstore-go` bundle verification (`verify-sigstore` with explicit trusted-root JSON and exact issuer/subject pins) and does not install artifacts. Live `cosign` signing, embedded production Sigstore trust-root deployment, trust-root update distribution, and production signer literals remain unimplemented under P5-08 scope, PG-06, and SG-09.

## 18 — Addressing, routing and DNS

Not applicable: no per-network address allocation, ULA/prefix selection, route advertisement/approval, subnet/exit routing, DNS answer or resolver forwarding changes. The harness operates on local files and has no user-traffic path. [Addressing/routing](../../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md), [DNS](../../docs/ARCHITECTURE/08-DNS.md) and PG-16 remain unaffected; it neither decrypts endpoint traffic nor forwards relay ciphertext.

## 19 — Failures, recovery and compatibility

| Failure class | Specified outcome |
|---|---|
| Controller loss or partition | No dependency on a running controller; cached-netmap and SG-01 behavior are unchanged under [failure modes](../../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md). Missing build dependencies still fail rather than fabricate outputs. |
| Relay/direct-path loss | No overlay path is used. Any unavailable external build input is reported as unavailable; there is no unsigned or unauthenticated substitution. |
| Host interruption | Mark run incomplete, clean owned temporary resources where possible and retry from clean inputs with new disposable keys. Concurrent runs cannot share success markers or keys. |
| Clock skew | Record build inputs and explain timestamp-related differences; never waive unexplained binary differences. Production certificate validity and skew tolerance remain subject to SG-09/PG-06; this test-only harness has no production token validation. |
| Mixed versions/targets | Record source, tools and target per artifact. Test signature success promises no protocol/runtime compatibility. Do not accept a different artifact solely because its filename or version label matches. |
| Unsigned, malformed, modified or wrong-key input | Nonzero verification failure and sanitized reason; no installation, publication or success evidence. |
| Repeat-build mismatch | Preserve safe comparison evidence and block reproducibility acceptance until differences are explained and the acceptance obligation is met. |
| Suspected production signing compromise | Follow ADR-028: stop publishing, deny the identity, treat artifacts from the exposure window as suspect, and rebuild reviewed tagged source under a new identity. This specification does not implement that response. |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset/actor/scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| AB-23 | Supply-chain attacker replaces artifact, metadata, checksum, signature or offered signer identity | SC-16: compare source builds and verify exact artifact bytes against explicitly trusted identity; unsigned/untrusted artifacts fail closed | DET-11: digest/signature outcome and provenance mismatch | P0 pipeline harness rejects missing signature, modified bytes, swapped signature and wrong key, including replacement of adjacent checksum/public key. P5 must prove rejection before updater installation and recovery after SG-09 resolution. |
| AB-21 | Diagnostic reader obtains signing material from success/error/debug output or retained artifacts | SC-11: ephemeral key isolation, no private fixtures, secret-free reports and cleanup | DET-08: protected synthetic-sentinel checks | P0 harness captures success/failure/interruption output and scans retained artifacts for protected material without printing matches; later runtime AB-21 remains due. |

The [attack catalog](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) and [control baseline](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md) define these IDs. A signature does not protect against a stolen trusted authority; custody and compromise recovery remain SG-09. Reproducibility and provenance are separate checks, not an assertion that source is benign.

No local privileged service, reflection endpoint or cross-network resource is added, so AB-20, candidate-reflection and cross-network API assertions are not introduced by this task. Verification handles local test inputs, introduces no network protocol parser and cannot claim product DoS/parser coverage. Failure output must remain bounded and secret-free; PG-19 release fuzzing/severity evidence is not closed. Detection tests exercise sanitized DET-11 and DET-08 signals, without claiming production monitoring exists.

## 21 — Test plan, acceptance and evidence

All cases below are planned, not executed by writing this specification.

| Layer | Planned cases and assertion | Acceptance mapping |
|---|---|---|
| Unit/tooling | Exact artifact verifies with matching test identity; unsigned, empty/truncated signature, modified artifact, wrong key and swapped signature fail. A modified artifact accompanied by a replaced checksum/key still fails against the expected identity. | AC-03 signing-skeleton contribution; AB-23 harness |
| Build integration | Two clean builds from identical source/pinned inputs produce per-target binary comparisons; perturb input/output to demonstrate mismatch detection and failure propagation. Metadata records exact revision/tag when present, target, tools, dependencies, flags and environment. Untagged synthetic checks are not tagged-release proof. | AC-01 foundation; preparation for AC-27 |
| Inventory | SBOM records included dependency names, versions and license obligations; reconcile it against actual pinned dependencies. An incomplete inventory or unknown license is reported for review, never silently treated as licensed. Zedhub's license remains Q-08. | NFR-26; preparation for AC-27 |
| Secret hygiene/abuse | Generate disposable keys only during the run; inspect source/evidence and captured success, rejection, debug and interruption paths with protected sentinels. Never emit a matched value in failure diagnostics. | AB-21 harness, SC-11, DET-08 |
| Interruption/concurrency | Cancel build/sign/verify, retry cleanly, and run isolated concurrent jobs. Assert no accepted partial result, key reuse across runs or deletion of unrelated resources. | AC-03 supporting failure-path evidence |
| Cross-platform build | Consume P0-05 matrix and report each target's comparison separately; missing target/toolchain evidence blocks full-matrix acceptance. Cross-compilation is not target-host runtime coverage. | AC-01; does not satisfy AC-22 |
| Protocol/repository/NAT lab | No schema, database or packet-path changes; existing contract/full-suite/lab gates still apply where required. A skipped or unavailable gate is incomplete. | No new AC-02 topology or product protocol claim |
| Performance | No performance acceptance claim; optional measured build timings identify host and workload. | No overlay NFR performance acceptance |

Use the [test strategy](../../docs/TESTING/00-TEST-STRATEGY.md) and existing entry points `make check`, `make test`, `make test-abuse` and `make build-all` as applicable. Document exact additional signing/rebuild fixture commands when implementation supplies them. Because this work touches keys/release integrity, the repository requires the full suite plus `make test-lab`; absent harnesses, prerequisites or runners mean validation is incomplete. Empty abuse suites cannot establish AB-23 coverage.

Retain source/input manifests, exact commands, tool versions, per-target digests/comparison reports, public test signatures/identity, SBOM, sanitized positive/negative outcomes, skips and cleanup results. Use synthetic data only. No private key, real credential, chat-pasted credential or real user data enters reports or committed fixtures. Full P5 AC-27 additionally requires owner-approved production custody, license disposition, release reproducibility and updater rejection before installation; P0 evidence cannot satisfy that gate.

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| Phase work | Implement only P0-09 after P0-03/P0-05 readiness evidence. P0-08 integrates checks after Q-12; P0-10 reviews foundation evidence. No P1 or P5 implementation is authorized by this specification. |
| Deployment/release | Test-only tooling; no ports, certificates, service configuration, package installation, publication or production trust roots change. Checksum/signature verification stays independent of download and installation. |
| Operation | Retain sanitized provenance and verification failures for DET-11; use P0-03 hygiene for DET-08. No product metrics service or controller backup change. Do not back up ephemeral private keys. Evidence retention does not silently adopt Q-10's proposed durations. |
| Documentation | Implementation must document actual entry points, dependencies, verification instructions, safe cleanup and limitations. PLAN/SECURITY documents remain design intent; any change requires a separate deliberate decision. This specification-only assignment creates no implementation record or task-status update. |
| Completion record | After future implementation and required checks, record evidence/review in MEMORY and update task/progress records together under [task conventions](../../TASKS/00-TASK-CONVENTIONS.md). This document alone does not mark P0-09 DONE. |

| Open item | Exact unanswered question and blocking boundary | Needed before |
|---|---|---|
| [SG-09 — OPEN](../../TASKS/BACKLOG.md#security-gaps) | What literal OIDC issuer and subject values identify the dedicated manual release signer? The identity policy, bounded CI migration, offline bundle verification and compromise response are set by ADR-028. | Pin configuration and production verifier implementation before P5 acceptance |
| [Q-08 — DECIDED (ADR-022)](../../TASKS/BACKLOG.md#owner-questions) | Project license is Apache-2.0 (`ADR-022`); repository `LICENSE` file and third-party license audit remain tracked separately under P0-01/P0-10. | Distribution-policy and P5 release readiness |
| [PG-06 — OPEN](../../TASKS/BACKLOG.md) | What update protocol, trusted-root distribution, rollback protection and leaked-key recovery path are approved? | Updater design/implementation and P5 installation tests |
| [Q-12 — OPEN](../../TASKS/BACKLOG.md#owner-questions) | Which host/CI platform provides reviewed source, runner isolation and signing permission boundaries? | P0-08 hosted integration; no provider chosen here |
| [Q-09, PG-30 and PG-15 — OPEN](../../TASKS/BACKLOG.md) | Which first-release platforms and Windows/macOS architectures are approved, and what packaging/signing/notarization/rollback contract applies? | Full P0-05 build acceptance for architecture selection; P4/P5 packaging/release for remaining obligations |

ADR-023 resolves the production custody choice as keyless cosign signing, ADR-028 sets the identity, offline bundle and compromise-response policy, ADR-052 selects `sigstore-go` (v1.4.1 integrated for offline verification), and ADR-053 pins Go 1.27.4. SG-09 and PG-06 remain open for the literal issuer and subject values, emergency trust-policy authority, and production trust-root snapshot format/rotation; live production signing and updater installation are not implemented by this skeleton.
