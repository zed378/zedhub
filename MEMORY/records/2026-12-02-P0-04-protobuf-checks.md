# 04 — P0-04 Protobuf Generation and Compatibility Checks

**Status:** Verification incomplete — configuration and check scripts are present; required contract checks have not passed.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-02 |
| Task | P0-04 |
| Title | Protobuf generation and compatibility checks |
| Author / reviewer | Codex / no reviewer recorded |
| Outcome | Direct Buf lint and build passed; contract script and generation/compatibility checks remain unverified |
| Specification status | Specified; execution review incomplete |
| Related ADRs | ADR-005 and ADR-006 are referenced by the specification for transport and key roles; this tooling change does not implement either behavior. No ADR change or deviation is recorded. |

## Purpose

P0-04 calls for a repeatable protobuf contract workflow before the control protocol is implemented. Direct Buf lint and module build passed with Buf 1.47.2. The contract script could not be exercised because each Git Bash launch exited with Windows status `-1073741502` before producing script output. Generation and compatibility acceptance therefore remain unverified.

## Scope and boundaries

Inspected the P0-04 specification, task card, Buf configuration, wrapper scripts, and placeholder schema. `proto/buf.yaml` selects Buf v2, standard lint rules, and file-level breaking checks. `proto/buf.gen.yaml` pins `buf.build/protocolbuffers/go:v1.36.6`, generates to `gen/go`, and requests source-relative paths. The shell script requires an explicit breaking baseline for normal checks or an explicit initial-baseline invocation; it verifies shared setup prerequisites, lints, generates into temporary snapshots, compares checked-in output or two fresh generations, and runs `buf breaking` when a baseline is supplied. The PowerShell script forwards these options through Bash.

The schema is only the `zerohub.control.v1` `ControlEnvelope` placeholder with major/minor marker fields and a Go package option. It defines no RPC or runtime protocol behavior. Generated source is not present as checked-in output. No other task-owned work or phase acceptance is claimed. Compatible and incompatible schema fixture results, reproducible generation results, and a successful lint/breaking run remain unverified.

## Specification and task references

- [P0-04 task card](../../TASKS/PHASE-0-FOUNDATION.md#p0-04--protobuf-generation-and-compatibility-checks)
- [P0-04 feature specification](../specs/P0-04-protobuf-generation.md)
- [Task conventions](../../TASKS/00-TASK-CONVENTIONS.md)
- [Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) and [Netmap](../../docs/PROTOCOL/01-NETMAP.md)
- [CI and release](../../docs/DEVOPS/01-CI-CD-AND-RELEASE.md)

No approved deviation is recorded. ADR-005/ADR-006 remain referenced as applicable design context; this record does not change their status. PG-08 and PG-09 remain open for the detailed control and netmap wire contracts.

## Before and after

The feature specification described the contract tooling and placeholder schema as planned inputs and explicitly made no claim that tools had run successfully. Direct `.tools/bin/buf.exe lint proto` and `.tools/bin/buf.exe build proto` each exited 0. `bash scripts/proto-check.sh` and `bash scripts/proto-check.sh --initial-baseline` could not run: Bash exited with Windows status `-1073741502`, with no script output. The committed tree has no `proto` baseline. The spec explicitly defines an initial-baseline invocation, with later checks requiring a committed reference. No generation, drift, or compatibility result is established.

## Decisions and rationale

The current script requires an explicit comparison reference for later compatibility checks and provides `--initial-baseline` for the one invocation where no previous contract exists. The initial-baseline path reports that `buf breaking` is not applicable for that invocation; future invocations must use a committed reference. The generator version is fixed in `buf.gen.yaml`, while the spec assigns the Buf CLI version to P0-02 tooling. No prior release or comparison reference was supplied or exercised in this verification attempt. No unresolved owner decision was converted into a wire-contract assumption.

## Security and privacy

This is build-time contract tooling and a placeholder schema. It introduces no keys, identity, authorization, ACL, runtime parser, routing, or updater behavior, and handles no secrets or user data. AB-04 is tooling-harness preparation only. Its required incompatible-schema rejection and compatible-change acceptance were not run; runtime malformed-message, size-limit, and fuzz tests remain assigned to P1-06. No AB-04 pass is claimed.

## Validation and evidence

| Check | Method / environment | Actual result | Non-sensitive evidence reference |
|---|---|---|---|
| Static configuration and task review | Read P0-04 task/spec, `proto/buf.yaml`, `proto/buf.gen.yaml`, both `scripts/proto-check` wrappers, and the placeholder `.proto` | Inspected; configuration expresses the described workflow. This is not a successful execution result. | Repository files listed above; no generated output or tool-version evidence collected. |
| Contract script | `bash scripts/proto-check.sh` from the repository root | Failed to launch: PowerShell reported `proto-check=-1073741502`; no script output | Captured command output; no secrets or user data present. |
| Initial-baseline script | `bash scripts/proto-check.sh --initial-baseline` | Failed to launch: PowerShell reported `initial-baseline=-1073741502`; no script output | Captured command output; no secrets or user data present. |
| Buf lint | `.tools/bin/buf.exe lint proto` | Exit 0 (`lint=0`; repeated as `buf-lint=0`) | Direct local Buf output. |
| Buf module build | `.tools/bin/buf.exe build proto` | Exit 0 (`build=0`; repeated as `buf-build=0`) | Direct local Buf output. This is not Go code generation. |
| Buf version | `.tools/bin/buf.exe --version` | Exit 0; `1.47.2` | Direct local Buf output. |
| Go code generation and drift/repeatability | Not run; `buf.gen.yaml` uses a remote plugin and network access is unavailable | Incomplete; no generated output/drift evidence | `.tools/bin/protoc-gen-go.exe` and `proto/gen/go` are absent. |
| `buf breaking` initial baseline | Not reached because Bash would not launch | Incomplete; spec defines initial-baseline behavior, which intentionally has no comparison base | `git ls-tree -r --name-only HEAD proto` returned no paths. No pass claimed. |
| Compatible schema evolution and incompatible mutation fixtures | No fixture commands run | Not run; compatibility behavior is unverified | No fixture evidence collected. |
| Automated tests, manual checks, measurements | No tests or measurements run; no runtime behavior is in scope | Not run / not applicable for runtime measurements | This record reports the checks and launch failure above. |

## Compatibility and operations

No runtime compatibility, migration, deployment, recovery, or rollback behavior changed. The scripts define a build-time compatibility check against an explicitly supplied schema reference, but that check was not executed. Operational acceptance still requires a pinned toolchain run and documented baseline reference; no phase exit is inferred here.

## Open questions and follow-up

PG-08 (control protocol) and PG-09 (netmap schema and synchronization) remain open as identified by the specification and [backlog](../../TASKS/BACKLOG.md). Q-12 remains open for CI platform selection. Follow-up verification needs a working Bash launch and network access for the configured remote generation plugin, then generation/repeatability or drift checking, compatible and incompatible schema fixtures, and a documented baseline comparison. This record does not choose the future wire contracts.

## Completion and limitations

The repository currently has the documented Buf configuration, generation template, initial-baseline-aware check scripts, and minimal versioned placeholder schema. Buf lint and module build passed; the contract script did not launch, and generation, drift, and compatibility tests were not run. P0-04's required outcomes and task acceptance are not evidenced as complete. No reviewer sign-off or phase-gate acceptance is recorded.

## Filing checklist

- Template sections are present and filled, with non-applicable runtime areas explained above.
- Record path follows `records/YYYY-MM-DD-<task-id>-<slug>.md`.
- Memory index and changelog rows were not added because those shared files are outside this unit's ownership.
- No decision-log change was needed; no approved decision change or deviation occurred.
- Keep this record with the schema/check changes it explains; the specification status and unit report are updated alongside it.
