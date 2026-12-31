# AGENTS.md

Instructions for any AI coding agent (Claude Code, Codex, and others) and for human contributors working in this repository. This file follows the [agents.md](https://agents.md) convention. If a `CLAUDE.md` is added later, keep it identical to this file: when one changes, change the other.

## Project summary

This repository builds **Zedhub**, a self-hosted L3 mesh VPN on WireGuard. The design uses an outbound agent (`zedhubd`) and a self-hosted controller (`zedhub-controller`) for networks, nodes, public keys, addresses, and policy. NAT traversal and self-hosted ciphertext relays (`zedhub-relay`) are implemented for Linux and verified in the NAT lab only. Services are Go; the console uses SvelteKit and TypeScript (ADR-018).

All engineering, design, and security work is already written in **`docs/`** (map in [`docs/README.md`](docs/README.md)) and is authoritative. **Do not re-derive the architecture, protocol, data model, API shapes, key model, or policy rules. Look them up.** Decisions and their alternatives are in [`MEMORY/DECISIONS.md`](MEMORY/DECISIONS.md) (ADR-001 to ADR-241).

**All documents, code comments, and commit messages are written in English.**

## Current state

- Phase 0 exit was accepted on 2026-12-03 (ADR-063). Phase 1 exit was accepted on 2026-12-22 (ADR-163), with rest work in PG-49. Phase 2 exit was accepted on 2026-12-27 by delegation of the owner (ADR-194), with rest work in PG-53. Phase 3 exit was accepted by the owner on 2026-12-28 (ADR-212), with rest work in PG-57. The active phase is **Phase 4, console, routing and platforms** ([`TASKS/PROGRESS.md`](TASKS/PROGRESS.md)). Agents send traffic through relays (round 76) and move it to confirmed direct paths (round 77), also through router port mappings (round 78), recover after a network change (round 79), and report reachability and the kind of path (round 80), verified only in the NAT labs. The lab matrix and measurements of round 81 meet their targets. The controller has local accounts, TOTP and browser sessions (round 82) and management routes for networks, nodes, pre-auth keys, users, roles and relays with role checks (round 83), and for network policies (round 84). It compiles the rules for each node and sends them on protocol 1.2 (round 85), and Linux agents enforce ping, TCP and UDP rules on every packet (round 86). Round 87 (P3-08, ADR-205, ADR-206) added node owners, tags, pre-auth key tags, the uniform 5-minute expiry margin, the expiry sweep (`active` nodes only), forced expiry, and node list filters in the controller; round 88 added join requests (`join_requests`, migration 15), manual approval (`require_approval`), interactive login with a short code on protocol `1.3`, and `zedhub up --login` (round 88 passed the lab VM gate). Round 89 (ADR-208) added `RotateNodeKeyRequest`/`RotateNodeKeyResponse` (no `ReauthRequest`, no operation ID), Linux `keys.next`/`keys.commit` staging and restart under one lock, `zedhub up --rotate-key` and `zedhub up --reauth`, and single expired peer removal on protocol `1.3` (verified on the lab VM). Rounds 90 and 91 (P3-09, ADR-209) added internal DNS and split DNS (`dns_settings` and `network_dns`, migration 16, protocol `1.4`, envelope digest `v6`, loopback resolver `127.0.0.55:53`, Linux `systemd-resolved`/plain `/etc/resolv.conf` host integration with `dns-backup.state`, `CAP_NET_BIND_SERVICE` in `zedhubd.service`, `status` DNS fields, and installed-view `ping <name>`; verified on the lab VM). Round 92 (P3-10, ADR-210, ADR-211) added `GET /audit-events` with NDJSON export, the audit action catalog, the removal of audit events after 365 days, and `nodesWithoutPortFilter` on the policy routes (passed the lab VM gate). Round 93 added tests only. Round 94 (P4-01, ADR-213) added scoped API tokens for the management API (`api_tokens` and `api_token_bindings`, migration 17). Round 95 (P4-04, ADR-214) added approved subnet routes on Linux agents (`subnet_routes`, migration 18, protocol `1.5`, `advertiseRoutes` in `agent.json`, route sets and chains in the packet filter, `test/lab/subnet.sh`; passed the lab VM gate). Round 96 (P4-02, ADR-215) added the web console in `console/` (sign-in, second factor, account page and device confirmation; administration screens followed in round 98), embedded from `internal/controller/console/dist`, and stopped `network-auditor` accounts from confirming devices. Round 97 (P4-05, ADR-216) added exit nodes on Linux agents (`exit_routes`, migration 19, protocol `1.6`, policy version 2 with `exit:<node-id>`, `advertiseExit` in `agent.json`, `zedhub exit`, `zedhubd --clear-exit`, policy routing in tables 5180 to 5200 with a socket mark, `test/lab/exit.sh`; passed the lab VM gate). Round 98 (P4-03, ADR-217) added console pages for the whole management API with a contract test against the Go routes, and let `DeleteNetwork` remove unused keys and outbox rows. Round 99 (P4-06, ADR-218) added the first parts of the Windows agent: a packet filter in the process, protected files and the named pipe. Round 100 (P4-06, ADR-219) added its Wintun adapter, addresses, routes, DNS rule, network change detection and ping, tested without a real adapter only. Round 101 (P4-06, ADR-220) joined the parts: `zedhubd` starts on Windows and manages its service with `--install-service` and `--uninstall-service`. Round 102 (P4-08, ADR-221) added loopback metrics listeners to the controller (`--metrics-listen`) and the relay (`metricsListen`), both off by default, and Prometheus alert rules with `promtool` tests in `deploy/prometheus/`. Round 103 (P4-08) added `zedhub metrics` and the connection state of nodes and relays in the API and the console, kept in memory only. Round 104 (P4-08) caused seven of the eleven alerts with real faults in the lab (`test/lab/alerts.sh`), with shortened windows. Round 105 (P4-07, ADR-223) added storage, the local socket, routes and network detection for macOS, compiled only. Round 106 (P4-09, ADR-222) added deb, rpm and tar packages for Linux (`make packages`), never installed yet. Round 107 (P4-07) completed the macOS agent (tunnel, resolver files, LaunchDaemon), which shares its tunnel manager and packet filter with Windows; it has never run on a Mac (M-01 to M-10), so it is not verified. Round 108 (P4-09, ADR-222) added controller and relay images and Compose files, and round 109 put the package version into every program (PG-64). Round 110 tested installation, upgrade and removal in containers of Debian 13, Ubuntu 24.04 and Fedora 43, and the images with Docker, both on amd64 only. Round 111 (P4-09, ADR-227) enrolled a node from the packages with the real `systemd-resolved` in containers of Debian 13, Ubuntu 26.04 and Fedora 43. It added support for nftables 1.1.3; Ubuntu 24.04 (1.0.9) is refused (PG-65). Round 111 made the packaged agent work with nftables 1.1.3 (ADR-227), and round 112 connected two nodes and a relay from packages in containers. Round 113 gave every admin command its own help and closed two test gaps of Phase 3 (PG-57). Round 114 ran an agent through an HTTP `CONNECT` proxy and a relay beside the controller in the lab (`test/lab/proxy.sh`, PG-53) and closed eight more test gaps. Round 115 switched between two direct paths in the lab (`test/lab/multipath.sh`), closed seven more test gaps and rewrote `README.md`. Round 116 measured 200 stalled clients and searched logs and metrics for secrets with live traffic (`test/lab/redaction.sh`). Round 117 ran the Windows agent on a real Windows 11 computer (W-01 to W-08 pass after three corrections, ADR-235; the start with Windows passed in round 119; Windows 10 and sleep and resume are open) and started Phase 5 beside the open Phase 4 (ADR-230): `admin backup` and `admin restore` with encrypted files (ADR-232, drill in `test/packages/install/pair.sh`), `scripts/fuzz.sh` with a parser list, `test/lab/memory.sh`, an evidence map for the abuse cases, and `internal/update`, which verifies a release (ADR-234). Round 118 added the installing part (`zedhubd --update`, Linux tarball only, refuses every source until SG-09 names a signer), ran the load lab for the first time (ADR-236), and tested every management route between two networks and the runbook commands against the code (`test/runbooks`). Round 119 (ADR-237) ran the updater with a real systemd service in containers (`test/packages/install/update.sh`), added commands that end all sessions and API tokens, linked nodes to their pre-auth key in the audit log, and added incident drills and the acceptance evidence map (`docs/TESTING/04`). Round 120 (P4-09, ADR-238) added a zip archive for Windows and put the npm packages of the console into the SBOM and the license files of the controller. Round 121 (PG-49, ADR-239) let a start replace the filter table of a killed agent whose `interfaceName` was changed, and tested a killed identity reset. Round 122 (PG-53, ADR-240) stopped an older relay signing key from signing again after a forced retirement. Round 123 (PG-49, ADR-241) let the offline lease of a node end with real tunnels in the lab (`test/lab/lease.sh`). The landing page and the documentation pages in `site/` (P4-11, ADR-224, ADR-226, ADR-228, ADR-229) are served at <https://zedhub.zedth.my.id> and still ask search engines not to list them; a change that makes a claim in `site/CLAIMS.md` false updates the page and `site/content/status.json` too, and a change to a command, an option, a setting or a route updates the documentation pages in both languages. Every round also updates the relevant documents. `README.md` explains the project to readers from outside: no ADR, PG or task numbers, and nothing about the look of the site. The management routes are off until the operator configures accounts. Controller, Linux agent, CLI and overlay lab code exist. On `9d8a211` (2026-12-15) the lab VM overlay run passed S1 to S6, S8, the abandonment lifecycle and the P1-15 omitted-`controllerURL` scenario, within the ADR-140 budget for S6. S7 is covered in process only (ADR-115). The live `abandoning` status was observed on `a4ec6e4` (2026-12-22). The real tunnel exit run passed on `be62601` (2026-12-22, ADR-156); it is evidence of stream behavior only. ADR-084 origin mTLS verification and SG-17 are deferred to Phase 5 (ADR-147). This evidence is no production deployment acceptance. P1 specifications are in `MEMORY/specs/`. The project was renamed from Zerohub to Zedhub (ADR-041).
- One ADR is still **Proposed**: ADR-019 (network lock). Do not treat it as accepted. Owner decisions of 2026-12-02 are ADR-021 to ADR-041 (see the decisions log for ADR-027 onward); the first set, ADR-021 to ADR-026, is: controller behind Cloudflare Tunnel with the relay on its own VPS, Apache-2.0, cosign keyless signing, no HA for 1.0, **no CI for now** (record local `make` evidence instead and never claim CI results), and the accepted RBAC table and REST conventions.
- Owner questions Q-01 to Q-13 are answered (Q-12: GitHub Issues, ADR-065). Decisions now run to ADR-241 (ADR-224, the mark of ADR-225 and the domain and host of ADR-226 were made by the owner); ADR-194 to ADR-199, ADR-201 to ADR-211 (except ADR-209 point 1, made by the owner), ADR-213, ADR-214, ADR-215, ADR-216, ADR-217 (except point 1, made by the owner), ADR-218, ADR-219, ADR-220, ADR-221, ADR-222, ADR-223, ADR-227, ADR-230 to ADR-241 and the details of ADR-228 and ADR-229 were made by delegation and the owner can reopen them. Plan gaps (PG-nn) and security gaps (SG-nn, including SG-17 on the Cloudflare TLS termination) are open in [`TASKS/BACKLOG.md`](TASKS/BACKLOG.md). [`TASKS/PROGRESS.md`](TASKS/PROGRESS.md) shows which cards wait on which entry.

## Setup, build, and test commands

P0-01 command entry points and P0-02 Makefile/scripts now include Phase 1 implementation and lab tooling. Local test results have the scope recorded with each run; they do not establish unrun lab or tunnel behavior. There is no CI pipeline (ADR-025). The development contract is in [`docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md`](docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md).

Use GNU make and Bash (Linux, macOS, or Git Bash/WSL on Windows), with the Go toolchain pinned in `go.mod`. Race-enabled tests also require a supported host and C compiler. Install the pinned development tools with `bash scripts/setup.sh --install`; setup verifies Go rather than installing it.

| Command | Current behavior and limitations |
|---|---|
| `make setup` | Verify the pinned Go toolchain and development tools in `.tools/bin`; report missing or mismatched prerequisites. |
| `make check` | Verify tool pins, check formatting, run lint, `go vet`, staticcheck, gosec, govulncheck, and delegate contract checks to `scripts/proto-check.sh`; missing prerequisites or incomplete contract tooling fail. |
| `make test` | Run existing unit and non-privileged integration tests with `go test -race -count=1 -v ./...`; passing skeleton tests does not establish runtime overlay coverage. |
| `make test-lab` | Require a dedicated Linux host/VM, root, iproute2, nftables, and `test/lab/run.sh`; fail while the P0-06/P0-07 lab runner is missing. |
| `make test-abuse` | Run race-enabled tests under `test/abuse` and require passing `TestABnn` mappings; empty or skipped suites fail, and unimplemented AB-nn cases remain incomplete. |
| `make console` / `make console-check` | Need Node 26 and npm 12. Build the console into the controller sources; `console-check` also runs Vitest and Playwright against a real local controller. Without a build, Go embeds a placeholder. The lab VM has no Node, so its gate covers the placeholder only. |
| `make site-check` | Needs Node 26 and npm 12. Test the landing page and the documentation pages in `site/` with Playwright in three browsers; it also needs Go, which serves them. It publishes nothing. |
| `make packages` | Needs `nfpm` from setup. Build and inspect the Linux packages. It installs and signs nothing. Also writes controller and relay images, and a zip archive for Windows if `make wintun` ran before (ADR-238); no container engine is needed. `test/packages/install/` tests the result in containers and needs Docker on Linux. |
| `make build-all` | Cross-compile skeleton commands for the Linux matrix plus Windows and macOS `amd64`/`arm64` defaults (ADR-033, overridable via `WINDOWS_ARCHES` and `MACOS_ARCHES`). Compilation does not establish target-host runtime support; Windows `arm64` remains compile-only until Wintun support is verified (PG-30). |

Run the relevant tests before treating a change as done. A change that touches keys, the control protocol, the netmap, ACL compilation or the packet filter, enrollment, the relay, authentication, authorization, or the data model **needs the full suite plus `make test-lab`**: these areas have cross-cutting invariants that a narrow test run does not catch. Until the required suites and lab exist and run, report validation as incomplete rather than passed.

## Where the specification is for which task

| Task | Main documents |
|---|---|
| First time in the repo | [`docs/PLAN/00`](docs/PLAN/00-PROJECT-CONTEXT.md), [`01`](docs/PLAN/01-PRODUCT-SCOPE.md), [`docs/ARCHITECTURE/00`](docs/ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md) |
| What is in scope now | [`TASKS/PROGRESS.md`](TASKS/PROGRESS.md), [`docs/PLAN/05`](docs/PLAN/05-IMPLEMENTATION-ROADMAP.md) |
| Component boundaries | [`docs/ARCHITECTURE/01`](docs/ARCHITECTURE/01-COMPONENTS-AND-BOUNDARIES.md) |
| Controller | [`docs/ARCHITECTURE/02`](docs/ARCHITECTURE/02-CONTROLLER.md) |
| Agent, local socket, CLI | [`docs/ARCHITECTURE/03`](docs/ARCHITECTURE/03-AGENT.md) |
| **WireGuard data plane, AllowedIPs** | [`docs/ARCHITECTURE/04`](docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md) (required before touching peer configuration) |
| NAT traversal, STUN, hole punching, path selection | [`docs/ARCHITECTURE/05`](docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), [`docs/PROTOCOL/02`](docs/PROTOCOL/02-DISCO-MESSAGES.md) |
| Relay | [`docs/ARCHITECTURE/06`](docs/ARCHITECTURE/06-RELAY.md), [`docs/PROTOCOL/03`](docs/PROTOCOL/03-RELAY-PROTOCOL.md) |
| IP allocation, subnet routers, exit nodes | [`docs/ARCHITECTURE/07`](docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) |
| DNS | [`docs/ARCHITECTURE/08`](docs/ARCHITECTURE/08-DNS.md) |
| **Enrollment and node lifecycle** | [`docs/ARCHITECTURE/09`](docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) |
| Controller outage, relay loss, clock skew | [`docs/ARCHITECTURE/10`](docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md) |
| **Control protocol and netmap** | [`docs/PROTOCOL/00`](docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [`01`](docs/PROTOCOL/01-NETMAP.md) |
| REST API | [`docs/API/00`](docs/API/00-API-STANDARDS.md), [`01`](docs/API/01-MANAGEMENT-API.md) |
| Database, migrations | [`docs/DATABASE/00`](docs/DATABASE/00-DATA-MODEL.md) |
| Accounts, sessions, OIDC | [`docs/AUTHORIZATION/00`](docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) |
| Admin roles and permissions per route | [`docs/AUTHORIZATION/01`](docs/AUTHORIZATION/01-ADMIN-RBAC.md) |
| **ACL policy, compilation, peer visibility** | [`docs/AUTHORIZATION/02`](docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md) |
| **Security: assets, threats, abuse cases** | [`docs/SECURITY/00`](docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md) to [`05`](docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md) (`02` required before touching keys, protocol, relay, enrollment, policy, or the API) |
| Key types, storage, rotation, expiry | [`docs/SECURITY/03`](docs/SECURITY/03-KEY-MANAGEMENT.md) |
| Logs, metrics, alerts, what must never be logged | [`docs/OBSERVABILITY/00`](docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) |
| Web console | [`docs/FRONTEND/00`](docs/FRONTEND/00-CONSOLE.md) |
| How to write Go code here | [`docs/ENGINEERING/00`](docs/ENGINEERING/00-GO-STANDARDS.md) to [`04`](docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md) |
| Deployment, CI/CD, release, backup, runbooks | [`docs/DEVOPS/`](docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md) |
| Tests and the NAT lab | [`docs/TESTING/00`](docs/TESTING/00-TEST-STRATEGY.md), [`01`](docs/TESTING/01-NAT-LAB.md); evidence in [`02`](docs/TESTING/02-ABUSE-CASE-EVIDENCE.md) and [`04`](docs/TESTING/04-ACCEPTANCE-EVIDENCE.md) |
| Performance targets | [`docs/PERFORMANCE/00`](docs/PERFORMANCE/00-TARGETS-AND-METHOD.md) |
| Definition of done | [`TASKS/00-TASK-CONVENTIONS.md`](TASKS/00-TASK-CONVENTIONS.md), [`docs/PLAN/06`](docs/PLAN/06-ACCEPTANCE-CRITERIA.md) |
| Why a decision was made | [`MEMORY/DECISIONS.md`](MEMORY/DECISIONS.md) |
| Open questions and gaps | [`TASKS/BACKLOG.md`](TASKS/BACKLOG.md) |

## Workflow for a task

Order: read the task card in `TASKS/` → read every document in its References → check `TASKS/BACKLOG.md` for entries the card waits on → write the feature specification when required → **tests first** for security-relevant behavior, including the card's AB-nn cases → implementation → update contracts and documents → a record in `MEMORY/records/` → update `TASKS/PROGRESS.md` and the phase file in the same commit.

A feature specification ([`docs/PLAN/09`](docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md), stored in `MEMORY/specs/<task-id>-<slug>.md`, all 22 sections filled) is **required** for anything that touches keys, authentication, authorization, ACL policy, the control or relay protocol, the data model, enrollment, the relay, or the updater. Skip it only for trivial changes (typos, configuration, text).

If an answer is not in `docs/`, it is a real gap: add it to `TASKS/BACKLOG.md` and stop that part of the work. Do not decide it silently. If the documents turn out to be wrong, follow the deviation protocol in [`TASKS/00-TASK-CONVENTIONS.md`](TASKS/00-TASK-CONVENTIONS.md): stop, write an ADR, raise it with the product owner.

## Code style

- **Go**, one module, toolchain pinned in `go.mod`. `gofmt`, `go vet`, staticcheck, gosec, govulncheck clean. Details in [`docs/ENGINEERING/00`](docs/ENGINEERING/00-GO-STANDARDS.md) and [`02`](docs/ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md).
- Package layout per [`docs/ENGINEERING/01`](docs/ENGINEERING/01-REPOSITORY-STRUCTURE.md): commands in `cmd/`, implementation in `internal/`, `pkg/` only for packages deliberately made public.
- Every network read has a size limit and a deadline. Every goroutine has an owner and a way to stop. `context.Context` flows through every blocking call.
- Protocol messages are defined in `proto/` and generated; never hand-edit generated code.
- SQL is parameterized only, and only the repository package runs SQL.
- **Code comments** explain *why*, and refer to IDs (ADR-nnn, AB-nn, PG-nn). A TODO carries a task ID.
- **Commits**: one logical change, subject `P1-07: verify machine-key challenge signature`, with a `Refs:` trailer naming the documents implemented. Details in [`docs/ENGINEERING/03`](docs/ENGINEERING/03-GIT-AND-REVIEW-CONVENTIONS.md).

## Hard rules (do not violate)

1. **Private keys never leave the node that generated them.** The controller stores and transmits public keys only. Nothing logs a private key, pre-auth key, API token, session cookie, password, or TOTP secret.
2. **The controller and relays never see plaintext user traffic.** No feature may add a path where they do.
3. **No plaintext or unauthenticated fallback.** If a secure path cannot be established, the connection fails closed.
4. **Default deny.** A node reaches a peer only when the compiled policy allows it, and a node is told about a peer only when it may talk to it.
5. **ACL is enforced on the receiving agent on every packet.** Hiding something in the UI is not a control. Controller-side authorization is enforced on every API request.
6. **WireGuard `AllowedIPs` for a peer are exactly that peer's assigned addresses plus admin-approved routes.** Never wider.
7. **Every console capability exists in the REST API.** No console-only shortcut.
8. **Every state-changing admin action writes an audit event in the same transaction.**
9. **Every protocol message parser is fuzzed and has a size limit.** No unbounded reads from the network.
10. **The agent's local control socket is accessible only to root/Administrators** and an explicitly configured operator group.
11. **A security-relevant feature is not done without its abuse-case tests** (AB-nn in [`docs/SECURITY/02`](docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md)).
12. **No secrets, real keys, or real user data** in the repository, fixtures, logs, or test output. Credentials a person pastes into a chat or command are never written into any file, document, or commit.
13. **Do not build phase N+1 before phase N meets its exit criteria** ([`docs/PLAN/05`](docs/PLAN/05-IMPLEMENTATION-ROADMAP.md)).
14. **Unmeasured performance numbers are labelled** `target`, `estimate`, or `initial value`. Never present them as fact.
15. **`docs/PLAN/` and `docs/SECURITY/` are design intent.** Do not edit them as a side effect of feature work. If the plan must change, that is a separate deliberate change the product owner knows about.
16. **Protocol changes are versioned and backward compatible within a major version.** `buf breaking` passes.
17. **Do not introduce L2 bridging, Kubernetes, a SaaS dependency, or code copied from other VPN projects** without an ADR approved by the product owner.
18. **Release binaries are reproducible from tagged source and signed.** The agent's updater verifies signatures before installing.
19. **Do not describe a capability as working before it ships and is tested.** This applies to documents, UI text, release notes, and code comments.

## PR and change instructions

- Title starts with the task ID. The description links the `docs/` sections the change implements, so reviewers check against the specification, not only against the diff.
- List the tests added and run, by layer ([`docs/TESTING/00`](docs/TESTING/00-TEST-STRATEGY.md)), and the AB-nn cases they cover.
- State any deviation from the documents with its ADR link. A documented deviation is a decision; an undocumented one is a bug not yet found.
- Include the `MEMORY/records/` record and the `TASKS/PROGRESS.md` update in the same change.

## When uncertain

Ask rather than assume. The documents are detailed so that implementation does not require guessing. A question they do not answer is a gap to raise, not a decision to make silently.
