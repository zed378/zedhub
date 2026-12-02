# Web console

This directory is reserved for web console source and static build inputs, as
defined in the [repository structure](../docs/ENGINEERING/01-REPOSITORY-STRUCTURE.md).
No console implementation or frontend toolchain is provided here yet.

The web console stack remains **Proposed** under
[ADR-018](../MEMORY/DECISIONS.md#adr-018--web-console-embedded-in-the-controller)
and open owner question **Q-07** in the [backlog](../TASKS/BACKLOG.md).
The proposal is a SvelteKit static SPA with TypeScript strict mode, embedded in
the controller using `go:embed`. Stack-specific implementation awaits the owner
decision.

Every console capability must exist in the REST API. See the
[console specification](../docs/FRONTEND/00-CONSOLE.md) for the authoritative
requirements.
