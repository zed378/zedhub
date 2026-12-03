# 00 — Go Standards

**Status:** Specified

This document defines the engineering rules for Zedhub's Go controller, relay, agent, and CLI. It is a target specification dated 2026-12-02; no implementation or passing toolchain is claimed. Product decisions are recorded in [ADRs](../../MEMORY/DECISIONS.md), especially ADR-001, ADR-002, and ADR-020.

## Language and toolchain

| Subject | Rule |
|---|---|
| Language | Use Go for `zedhub-controller`, `zedhub-relay`, `zedhubd`, and `zedhub`. |
| Module | Use one Go module; pin the toolchain version in `go.mod`. |
| Version selection | Record the selected version during foundation work; this baseline supplies no version. |
| Formatting | Format Go source with `gofmt`; formatting differences fail review. |
| Static checks | Run lint, `go vet`, staticcheck, gosec, and govulncheck through the planned check workflow. |
| Dependencies | Pin dependencies, retain checksums, review licenses, and include them in the SBOM. |
| Protocol generation | Keep protobuf sources and generated output consistent; lint contracts and run `buf breaking`. |

Tool installation and exact invocations belong to the planned [local workflow](04-LOCAL-DEVELOPMENT.md) and [release pipeline](../DEVOPS/01-CI-CD-AND-RELEASE.md). Do not imply that these commands exist before Phase 0 supplies them.

## Package design

- Keep `main` packages limited to configuration, dependency wiring, process lifecycle, and exit handling.
- Put implementation packages under `internal/`; use `pkg/` only for an intentionally public contract.
- Define interfaces at the consuming boundary where substitution is needed; avoid interfaces that merely duplicate concrete types.
- Keep policy evaluation and address validation independently testable from transports and persistence.
- Keep platform-specific operations behind narrow adapters with explicit unsupported-platform errors.
- Share contract types through their authoritative definitions rather than duplicate wire structures.
- Prefer explicit dependencies over package-level mutable state.

The [repository structure](01-REPOSITORY-STRUCTURE.md) specifies placement; the [component boundaries](../ARCHITECTURE/01-COMPONENTS-AND-BOUNDARIES.md) specify responsibility.

## Ownership and concurrency

Every goroutine has an owner, cancellation path, and completion condition. A disconnected control stream must release subscriptions, timers, queued messages, and references to node state.

| Concern | Required behavior |
|---|---|
| Context | Propagate request or process context through blocking operations. |
| Goroutines | Join owned goroutines during shutdown; do not launch detached retry loops. |
| Queues | Bound queues and define overload behavior before accepting network input. |
| Shared state | Document ownership and synchronization for mutable maps and connection state. |
| Locks | Avoid network or disk waits while holding locks protecting shared peer state. |
| Timers | Stop unused timers and cancel retry work when its owner exits. |
| Races | Exercise concurrent paths with the Go race detector on supported test hosts. |

Reconnect behavior must follow the [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md); new retry intervals, queue limits, or timeouts require explicit contract values before implementation. This document supplies none.

## Errors and resource handling

Return errors with operation context and preserve their cause for classification. Do not use panic for malformed input, peer disconnects, authentication failures, or expected operating-system errors. See [errors, logging, and context](02-ERRORS-LOGGING-AND-CONTEXT.md).

- Close files, sockets, response bodies, and platform handles on all return paths.
- Check errors from writes, flushes, commits, and interface configuration.
- Check lengths and integer conversions before allocation or indexing.
- Make shutdown and cleanup safe after partial initialization.
- Treat an interrupted configuration change as a state requiring reconciliation, not automatic success.

## Security-sensitive code

| Surface | Rule | Abuse evidence |
|---|---|---|
| Keys | Use established cryptographic libraries; private machine, node, and disco keys remain on their originating node. | AB-21 |
| Challenges | Follow nonce freshness and replay rules from the control contract. | AB-02 |
| Parsers | Apply a size limit before allocating or reading an entire message; provide fuzz targets. | AB-04 |
| Peer setup | AllowedIPs contain exactly assigned peer addresses and approved routes. | AB-03 |
| Packet filter | Apply inbound ACL enforcement to every packet on the receiving agent. | AB-11 |
| Local socket | Restrict access to root/Administrators and an explicitly configured operator group. | AB-20 |
| Relay | Forward WireGuard ciphertext only; authenticate relay use with controller-signed tokens. | AB-08, AB-10 |

Do not log private keys, pre-auth keys, API tokens, cookies, passwords, or TOTP secrets. Neither controller nor relay may receive plaintext user traffic. A failed secure path fails closed. Consult the [abuse catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) before changing these paths.

## Persistence and contracts

Use a repository interface for persistence. SQLite in WAL mode is the accepted 1.0 backend under ADR-004. ADR-024 excludes HA from 1.0 and drops the Phase 5 PostgreSQL and HA cards; PostgreSQL is therefore not part of the 1.0 persistence scope. If a PostgreSQL backend is added later, it must pass the same repository contract suite. Apply versioned SQL migrations embedded in the controller with Goose before serving, under a migration lock (ADR-036). For the P1 schema, credential verifier, and SQLite connection settings, follow ADR-061 and the P1-01 specification.

Use parameterized SQL. Every state-changing admin action and its audit event commit in the same transaction. Keep migration and uniqueness behavior consistent with the [data model](../DATABASE/00-DATA-MODEL.md); do not choose database-specific semantics silently.

Protocol changes are versioned and backward compatible within a major version. Generated-code changes do not substitute for compatibility checks or malicious-input tests.

## Review evidence

Before a Go change is treated as finished, its task records formatting, applicable static checks, unit and integration results, affected AB-nn tests, and unresolved deviations. Security-relevant changes require their abuse tests. Cross-platform changes require build evidence and relevant runtime evidence; cross-compilation alone proves no runtime behavior.

Use [review conventions](03-GIT-AND-REVIEW-CONVENTIONS.md) and the [test strategy](../TESTING/00-TEST-STRATEGY.md). Do not change design intent in `docs/PLAN/` or `docs/SECURITY/` as a side effect of implementation.
