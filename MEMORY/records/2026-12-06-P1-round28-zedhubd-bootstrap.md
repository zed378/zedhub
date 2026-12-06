# Round 28 record: zedhubd process bootstrap (code and gates, no end-to-end run)

**Date:** 2026-12-06.

## What changed

- `internal/agent/agentlock` (ADR-111), `internal/agent/bootstrap` (composition, `Run`), `internal/agent/hostlinux` (real WireGuard and nftables constructors, ADR-104/106), daemon forwarding handler, bounded detach/install under the shutdown budget (ADR-098), runtime floor seeding and detach ordering.
- `cmd/zedhubd` parses `--config` and `--socket`, handles SIGINT/SIGTERM, exit codes 0/1/2. Default config path `/etc/zedhub/agent.json` (ADR-112).
- `deploy/systemd/zedhubd.service`, process-level abuse tests, AB coverage audit tests, spec and architecture document reconciliation (A45, A47), overlay lab scenario scaffold (A46).
- Coordinator fixes after the first gate run: name clash in `daemon`, two test fakes, interface-name fixture of 16 bytes, an audit fixture whose lease exceeded the protocol cap, lint SA1029.
- Shutdown decision taken by the coordinator, not by a specification: when the control writer ignores cancellation past the shared budget, the runtime still tries one bounded detach and tears the installer down, so the gate is not left open (hard rule 3). Two U163 tests were changed to match. This is a gap for the owner to confirm.
- `Managed.Up` on an already active overlay now runs `PrepareUp` when a network is given, so a different network is refused (ADR-107). No dedicated test yet.

## Evidence (lab VM, root and ordinary user, local only; no CI, ADR-025)

check 0; test 1621 pass, 44 skip, 0 fail (race); sudo test-abuse 0; build-all 0; test-lab 42 assertions; nft packets 31, matrix 61; wg packets 3; root agent suite 1035 pass, 4 skip; fuzz 60 s FuzzBootstrapViewMaterialization and FuzzViewAdapter pass; overlay negative tests 5 and preflight pass; no zhlab objects left, root state hash unchanged.

## Not established

No overlay scenario S1 to S8 was run; no real enrollment against a controller; `zedhubd` has not been started as a service. PG-39 open. Release-signer and Cloudflare tunnel items unchanged.
