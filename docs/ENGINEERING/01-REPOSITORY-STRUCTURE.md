# 01 — Repository Structure

**Status:** Specified

This document defines the placement of Zedhub source, deployment assets, tests, specifications, execution plans, and historical records. The baseline date is 2026-12-02. P0-01 command skeletons and P0-02 Makefile/scripts exist; runtime overlay code and deployment capabilities remain phase-gated. The tree shows intended locations and does not claim every listed directory or capability is implemented.

## Target tree

```text
zedhub/
  cmd/
    zedhub-controller/
    zedhub-relay/
    zedhubd/
    zedhub/
  internal/
  pkg/
  proto/
  console/
  site/
  icon/
  deploy/
  scripts/
  test/
    lab/
    release-tools/
  docs/
  TASKS/
  MEMORY/
```

One Go module, `github.com/zed378/zedhub`, covers the Go components (ADR-001, ADR-041). `go.mod` pins Go 1.27.5 (ADR-149).

## Directory responsibilities

| Path | Responsibility | Boundary |
|---|---|---|
| `cmd/zedhub-controller` | Controller executable wiring, including admin subcommands | Domain behavior belongs in implementation packages. |
| `cmd/zedhub-relay` | Relay executable wiring | Relay forwarding never gains access to traffic plaintext. |
| `cmd/zedhubd` | Agent executable wiring | Owns privileged agent lifecycle through platform adapters. |
| `cmd/zedhub` | Local CLI wiring | Talks to the daemon over the restricted local socket. |
| `internal/` | Private implementation packages | Keep coordination, packet handling, policy, and persistence responsibilities explicit. |
| `pkg/` | Deliberately public reusable packages | Add only with an explicit supported public contract. |
| `proto/` | Versioned control protocol schemas and committed Go output in `proto/gen/go` | Pinned local generators; lint, drift, and breaking checks apply (ADR-086). Generated files are not edited by hand. |
| `console/` | Web console source and static build inputs | SvelteKit SPA (ADR-018). The build goes to `internal/controller/console/dist`, where only `placeholder.html` is committed (ADR-215). |
| `site/` | Landing page, documentation pages and their tests | Plain HTML, CSS and scripts in `site/public`, page fragments in `site/docs`, served by `site/main.go` on a name of its own, never by the controller (ADR-224, ADR-226). |
| `icon/` | The mark of Zedhub, its variants and rules | The page and the console hold checked copies (ADR-225). |
| `deploy/` | Compose definitions and systemd units | No Kubernetes operator in the baseline. |
| `scripts/` | Repeatable development, build, and release helpers | No real credentials or host-specific secrets. |
| `test/lab/` | Linux namespace and nftables NAT lab assets | Isolated networking and deterministic cleanup. |
| `test/release-tools/` | Test-only release verification utilities and their tests | Not distributed as product commands. |
| `test/lab/cmd/udpprobe/` | Test-only UDP probe used by NAT lab scenarios | Lab support utility, not a product command. |
| `docs/` | What must be true | Target specification, not a completion ledger. |
| `TASKS/` | Work order and completion evidence required | Phase gates and card acceptance conditions. |
| `MEMORY/` | What happened and why | ADRs, change records, changelog, feature specifications. |

Detailed internal package names are left to task specifications rather than invented here. See the [components and boundaries](../ARCHITECTURE/01-COMPONENTS-AND-BOUNDARIES.md) before selecting dependencies.

## Dependency direction

```text
binary entry points
       |
       v
component orchestration -----> domain rules / contract types
       |
       v
transport / repository / operating-system adapters

console ---- REST API ---- controller
CLI ------- local socket - agent
```

This diagram expresses responsibility, not mandatory package names. The CLI must not bypass daemon authorization by editing its key store or network interface directly. The console must not introduce capabilities absent from the REST API.

The controller is the coordination authority and persistence owner. The planned Phase 2 relay will forward ciphertext and provide STUN. The agent owns local keys, WireGuard configuration and inbound filtering. Path selection and local DNS are planned agent responsibilities. Do not share private node keys through a convenience package or controller API.

## Source and generated artifacts

- Keep generated Go code under `proto/gen/go`, committed and reproducible from checked contract sources (ADR-086).
- Keep hand-written logic outside generated files.
- Review schema and generated changes together with compatibility results.
- Pin `protoc-gen-go` and `protoc-gen-go-grpc` in local tooling rather than relying on global installations (ADR-086).
- Keep built binaries, transient lab state, coverage output, and local secrets out of source control.
- Track dependency licenses and SBOM inputs without copying source from other VPN projects.

The generator runs offline from pinned local tools; `make check` fails on generated-code drift (ADR-086). The [release specification](../DEVOPS/01-CI-CD-AND-RELEASE.md) governs distributed artifacts.

## Tests and fixtures

Place package-level tests with the behavior they exercise. Shared system scenarios and NAT topology assets belong under `test/`. Fixtures contain synthetic identities and synthetic traffic only. Test output must not expose generated secret material.

The NAT lab must cover full-cone, restricted-cone, port-restricted, symmetric NAT, and CGNAT. Its privileged setup and teardown follow the [NAT lab specification](../TESTING/01-NAT-LAB.md), not developer workstation firewall modifications performed ad hoc.

## Document ownership

| Need | Location |
|---|---|
| Find the authoritative contract | [Documentation map](../README.md) |
| Find the phase and task conventions | [Task conventions](../../TASKS/00-TASK-CONVENTIONS.md) |
| Record an unresolved question | [Backlog](../../TASKS/BACKLOG.md) |
| Explain a decision | [Decision log](../../MEMORY/DECISIONS.md) |
| Prepare a feature specification | [Feature template](../PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md) |
| Record completed work | [Memory guide](../../MEMORY/README.md) |

Directory creation alone provides no completion evidence for a capability. Phase N+1 begins only after Phase N meets its exit criteria in the [roadmap](../PLAN/05-IMPLEMENTATION-ROADMAP.md).
