# 01 — P0-01 Repository and component skeletons

**Status:** Recorded — skeleton files inspected and local Go checks verified on 2026-12-02; task acceptance and phase exit are not asserted.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-02 |
| Task | P0-01 |
| Title | Repository and component skeletons |
| Author / reviewer | Codex, Wave 2 Agent 4 (record and verification); implementation authorship and independent reviewer not verified. |
| Outcome | Documentation completed for observed implementation scaffolding; local test, vet, and build commands succeeded. Clean-checkout acceptance remains unverified. |
| Specification status | Specified; observed implementation and verification are recorded separately below. |
| Related ADRs | ADR-001 and ADR-016, both Accepted (specification), in the [decision log](../DECISIONS.md). |

## Purpose

The documented component boundaries needed concrete Go entry points and tracked directory anchors before later foundation tooling and product implementation could use them. The current working tree contains those skeletons. This record identifies the observed files and the checks actually executed, without treating compilation as evidence of VPN functionality.

## Scope and boundaries

The P0-01 footprint inspected comprises the following newly added files, observed as untracked additions in the shared working tree before this record was written. This inventory describes files already present; this recording task created only this Markdown record and does not establish individual implementation authorship.

| Files | Observed purpose |
|---|---|
| `go.mod` | One module, `github.com/zerohub/zerohub`, with `go 1.26.5`. |
| `cmd/zerohub-controller/main.go`, `cmd/zerohub-controller/main_test.go` | Controller entry point and argument/help/version tests. |
| `cmd/zerohub-relay/main.go`, `cmd/zerohub-relay/main_test.go` | Relay entry point and argument/help/version tests. |
| `cmd/zerohubd/main.go`, `cmd/zerohubd/main_test.go` | Agent entry point and help/version tests. |
| `cmd/zerohub/main.go`, `cmd/zerohub/main_test.go` | CLI entry point and argument/help/version tests. |
| `internal/controller/doc.go` | Private controller package boundary. |
| `internal/relay/doc.go` | Private relay package boundary. |
| `internal/agent/doc.go` | Private agent package boundary. |
| `internal/cli/doc.go` | Private CLI package boundary. |
| `pkg/README.md` | Reservation for deliberately public packages; no public Go API supplied. |
| `console/README.md` | Console directory anchor; frontend implementation deferred. |
| `deploy/README.md` | Deployment directory anchor; deployment implementation deferred. |
| `test/lab/README.md` | Lab directory anchor and planned topology; no executed lab proof. |

`proto/` and `scripts/` also exist and contain contract/tooling work. Their presence satisfies directory inspection only; this record does not claim their implementation for P0-01. Other observed foundation work, including `internal/diag/`, `internal/version/`, the Makefile, and contract tooling, is outside this inventory. Repository-wide Go checks include whatever Go packages were present during execution.

Controller services, relay forwarding, agent networking, the local daemon socket, enrollment, WireGuard integration, and console/deployment behavior remain outside this skeleton scope. No source, configuration, task board, index, or changelog was modified by this recording task.

## Specification and task references

- [P0-01 task card](../../TASKS/PHASE-0-FOUNDATION.md#p0-01--repository-and-component-skeletons): repository/module boundaries, buildable commands, required directories, and no unauthenticated service.
- [Repository structure](../../docs/ENGINEERING/01-REPOSITORY-STRUCTURE.md): Target tree, Directory responsibilities, and Source and generated artifacts.
- [Go standards](../../docs/ENGINEERING/00-GO-STANDARDS.md): Language and toolchain, Package design, and Review evidence.
- [ADR-001 and ADR-016](../DECISIONS.md): accepted specification choices for Go and target platform families.
- [Task conventions](../../TASKS/00-TASK-CONVENTIONS.md): Global Definition of Done and Deviation process.
- [Change record template](../templates/CHANGE-RECORD-TEMPLATE.md): required record sections and filing obligations.

No approved deviation was identified in the reviewed references. This record does not approve a design change or waive any acceptance requirement.

## Before and after

The foundation card describes the baseline as planned work with no implementation complete. At the start of this recording task, skeleton implementation files were already present as untracked working-tree additions. A historical clean baseline checkout was not built or otherwise reconstructed.

The inspected state has one Go module, four command packages, private component package anchors, and the required top-level directory boundaries. Command source provides process entry points and help/version handling; inspected tests exercise those paths. The repository-wide local Go test, vet, and build commands succeeded. The only before/after change made by this recording task is the addition of this evidence record.

## Decisions and rationale

ADR-001 supplies the accepted one-module Go design. The observed module declares `go 1.26.5`; the executed toolchain reports `go1.26.5`. No separate `toolchain` directive is present, and `GOTOOLCHAIN=auto` was reported. These observations establish the declared version and the version used here, not a guarantee that every future invocation uses exactly that compiler version.

Thin command packages and private package anchors reflect the documented boundary between executable wiring and future domain behavior. `pkg/` contains a reservation README rather than an invented public contract. No alternative architecture was selected by this recording task.

ADR-016 defines target platforms but does not turn this Windows host check into Linux or macOS acceptance. ADR-004, ADR-018, and ADR-019 remain Proposed; no database, console stack, or network-lock decision is made here. No feature specification is required by the P0-01 card because its scope is directory and executable scaffolding only.

## Security and privacy

Inspection of all four command entry points found argument/output handling and process exit only; they do not create network listeners or privileged local interfaces. Private package anchors contain no implementation. This is a source inspection finding, not an automated network-listener or authorization test.

No key generation/storage, identity, authorization, ACL, protocol parser, routing, or updater behavior was implemented by this record. Product-layer abuse cases are not applicable to this scaffolding, as stated in P0-01. No product-layer AB-nn pass is claimed. AB-21 harness work belongs to P0-03; the repository-wide test output included the concurrently present diagnostic package but does not establish AB-21 runtime coverage. No secrets, real keys, credentials, or real user data are included in this record.

## Validation and evidence

Commands ran from `C:\Users\Zed\Documents\Project\zerohub` in PowerShell on 2026-12-02. Evidence is the command output observed in this task's execution transcript; no separate log artifact was created.

| Check | Method / environment | Actual result | Non-sensitive evidence reference |
|---|---|---|---|
| Toolchain identity | `go version` | Reported `go version go1.26.5 windows/amd64`. | Execution transcript; toolchain output. |
| Go target and selection | `go env GOOS GOARCH GOTOOLCHAIN` | Reported `windows`, `amd64`, `auto`. | Execution transcript; environment output. |
| Automated Go tests | `go test ./...` | Exit 0. Four command packages and `internal/diag` reported `ok`; CLI, agent, and diagnostic results were cached. Five other internal packages reported `[no test files]`. | Execution transcript; package results and `GO_TEST_EXIT=0`. |
| Go static analysis | `go vet ./...` | Exit 0; no diagnostics. | Execution transcript; `GO_VET_EXIT=0`. |
| Go compilation | `go build ./...` | Exit 0; no diagnostics. Includes the four command packages on the current Windows amd64 host target. | Execution transcript; `GO_BUILD_EXIT=0`. |
| Static layout review | Enumerated the target directories and read the inventory files and P0-01 references. | Required directory families are present; inventory above records inspected skeleton files. | Files in Scope and boundaries; references above. |
| Static entry-point review | Read all four `main.go` files. | No listener or privileged socket creation present in the inspected entry points. | `cmd/zerohub-controller/main.go`, `cmd/zerohub-relay/main.go`, `cmd/zerohubd/main.go`, `cmd/zerohub/main.go`. |
| Clean-checkout validation | Not run. | Unverified; checks used a shared working tree containing untracked and concurrent foundation work. | Initial `git status --short` output in execution transcript. |
| Cross-platform matrix, race detector, full lint/security/contract suite, privileged NAT lab, product abuse suite | Not run by this recording task. | No pass claimed; ordinary test/vet/build results do not replace these gates. | No execution evidence; respective later foundation tasks retain ownership. |
| Performance measurements | Not run. | No throughput, latency, capacity, or resource-use result claimed. | Not applicable to skeleton recording. |

These are local command outcomes, not CI evidence or a P0 phase-exit decision. Cached test results are reported as observed; no fresh uncached or race-enabled run is implied.

## Compatibility and operations

This record adds documentation only and has no runtime migration, deployment, or recovery operation. The observed skeletons do not implement a running controller, relay, or agent service. The local Windows build proves compilation on that host target, not supported product operation there; controller and relay product targets remain Linux under ADR-016.

Removing this record reverses this documentation addition. Reverting implementation files belongs to their respective implementation changes; this record neither alters nor rolls back shared foundation work.

## Open questions and follow-up

The [backlog](../../TASKS/BACKLOG.md) remains authoritative. Q-08 still requires an owner license decision; this record adds no license. Q-09 still requires the first-release agent platform subset. Q-07 and Proposed ADR-018 remain unresolved for console implementation; the directory anchor does not select a stack. Q-12 still governs repository hosting and CI selection. None is silently resolved here.

Follow-up acceptance work includes clean-checkout build evidence, independent review, the owner/reviewer task-status update, memory index and changelog filing, and the later foundation toolchain/CI/platform/lab obligations. These follow-ups are recorded rather than performed because this task explicitly authorizes creation of only this record.

## Completion and limitations

The requested change record is complete for the inspected P0-01 skeleton footprint and the actual local `go test ./...`, `go vet ./...`, and `go build ./...` outcomes. The record distinguishes repository-wide command evidence from P0-01 ownership and distinguishes command scaffolding from product behavior.

Implementation authorship was not reconstructed; no independent reviewer or accepted clean-checkout result is asserted. The task card and phase status were not changed. This record does not mark P0-01 DONE, waive the global Definition of Done, accept the phase exit, or authorize Phase 1 work.

## Filing checklist

- [x] Every template section is filled, with explicit applicability and verification limits.
- [x] Filed as `records/2026-12-02-P0-01-repository-skeletons.md`.
- [ ] Add the record row to the [memory index](../MEMORY-INDEX.md): deferred to the integration owner under the one-file restriction.
- [ ] Add the significant-change entry to the [changelog](../CHANGELOG.md): deferred to the integration owner under the one-file restriction.
- [x] Approved decision changes: not applicable; no decision was approved or changed in this recording task. The [decision log](../DECISIONS.md) is unchanged.
- [ ] Keep the record with the implementation change: integration/commit remains the coordinating owner's responsibility; no commit was made here.
