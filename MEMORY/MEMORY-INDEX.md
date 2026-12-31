# 01 — Memory Index

**Status:** Specified. Baseline dated 2026-12-02. Records through round 97 on 2026-12-29. Phase 1 exit was accepted on 2026-12-22 (ADR-163), Phase 2 exit on 2026-12-27 (ADR-194), Phase 3 exit on 2026-12-28 (ADR-212).

This index provides one entry per completed change record so a reader can find what changed, why it changed, and what evidence exists without confusing specification work with implementation.

## Records

| Date | Task | Record | Outcome |
|---|---|---|---|
| 2026-12-14 | P1-14 | [Phase 1 exit checklist](records/P1-exit-checklist.md) | Review inventory reconciled on this date. The owner accepted the exit on 2026-12-22 (ADR-163). |
| 2026-12-29 | P4-06 | [Round 99 Windows filter and storage](records/2026-12-29-P4-06-round99-windows-filter-and-storage.md) | Packet filter, protected files and named pipe of the Windows agent, which does not start yet (ADR-218). |
| 2026-12-30 | P4-10 | [Round 113 help and audit tests](records/2026-12-30-P4-10-round113-help-and-phase-3-tests.md) | Help of every command, audit rollback and export limits tested; [draft of the Phase 4 evidence](records/draft-phase-4-exit-evidence.md). |
| 2026-12-31 | P5-10 | [Round 124 all labs](records/2026-12-31-P5-10-round124-all-labs.md) | `make test-lab` runs every lab with a pass or a fail (ADR-242). |
| 2026-12-31 | P1 | [Round 123 lease lab](records/2026-12-31-P1-round123-lease-lab.md) | The end of the offline lease with real tunnels (ADR-241, PG-49, PG-57). |
| 2026-12-31 | P2 | [Round 122 retired relay key](records/2026-12-31-P2-round122-retired-relay-key.md) | A superseded relay key never signs again (ADR-240, PG-53). |
| 2026-12-31 | P1 | [Round 121 renamed interface and killed reset](records/2026-12-31-P1-round121-renamed-interface-and-killed-reset.md) | A start replaces the filter table of an interface that is gone (ADR-239); reset killed at every step (PG-49). |
| 2026-12-31 | P4, P5 | [Round 120 Windows archive and npm licenses](records/2026-12-31-P4-P5-round120-windows-archive-and-npm-licenses.md) | Zip archive for Windows, npm packages of the console in the SBOM and the license files (ADR-238). |
| 2026-12-31 | P5 | [Round 119 incident drills and updater run](records/2026-12-31-P5-round119-incident-drills-and-updater-host-run.md) | Updater with real systemd in containers, commands for an incident, drills, evidence map (ADR-237). |
| 2026-12-31 | P5 | [Round 118 updater, load run and abuse tests](records/2026-12-31-P5-round118-updater-loads-and-abuse-tests.md) | Installation part of the updater, first run of the memory lab, tests between networks, exercise for a stolen database (ADR-236). |
| 2026-12-31 | P4, P5 | [Round 117 Windows runs, backup and hardening](records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md) | W-01 to W-08 on Windows 11, three faults fixed; encrypted backup and restore with a drill; first parts of P5-05 to P5-08 (ADR-230 to ADR-235). |
| 2026-12-31 | P1, P3 | [Round 116 stalled clients and redaction lab](records/2026-12-31-P2-P3-round116-stalled-clients-and-redaction-lab.md) | 200 stalled clients measured; no secret in logs and metrics with live traffic (PG-49, PG-57). |
| 2026-12-30 | P2, P3 | [Round 115 two paths and test gaps](records/2026-12-30-P2-P3-round115-two-paths-and-test-gaps.md) | A switch between two direct paths in the lab; seven test gaps of Phase 3 closed; new README (PG-53, PG-57). |
| 2026-12-30 | P2, P3 | [Round 114 proxy lab and test gaps](records/2026-12-30-P2-P3-round114-proxy-lab-and-test-gaps.md) | An agent through a `CONNECT` proxy and a co-hosted relay in the lab; eight test gaps of Phase 3 closed (PG-53, PG-57). |
| 2026-12-30 | P4-11 | [Site revamp](records/2026-12-30-P4-11-site-revamp.md) | New start page after the brief of the owner, one source for the product state, own fonts (ADR-229). |
| 2026-12-30 | P4-11 | [Documentation pages](records/2026-12-30-P4-11-documentation-pages.md) | 14 pages in two languages on the site, checked against the source (ADR-228). |
| 2026-12-30 | P4-09 | [Round 112 two nodes from packages](records/2026-12-30-P4-09-round112-two-nodes-from-packages.md) | Direct path, relay and denial between two nodes from packages in containers. |
| 2026-12-30 | P4-09 | [Round 111 agent from its package](records/2026-12-30-P4-09-round111-agent-from-packages.md) | Enrollment and DNS through the real systemd-resolved from packages; nftables 1.1.3 supported, 1.0.9 refused (ADR-227). |
| 2026-12-30 | P4-09 | [Round 110 installation tests](records/2026-12-30-P4-09-round110-installation-tests.md) | Packages tested in containers of three distributions, images with Docker; three faults fixed. |
| 2026-12-30 | P4-09 | [Round 109 program version](records/2026-12-30-P4-09-round109-program-version.md) | Programs report the version of their package; packaging refuses a difference (PG-64). |
| 2026-12-30 | P4-09 | [Round 108 images and Compose](records/2026-12-30-P4-09-round108-images-and-compose.md) | Images of controller and relay with Compose files; programs run without an engine, no engine test yet (ADR-222). |
| 2026-12-30 | P4-09 | [Round 106 Linux packages](records/2026-12-30-P4-09-round106-linux-packages.md) | deb, rpm and tar files with service units, inspected but never installed (ADR-222). |
| 2026-12-30 | P4-07 | [Round 107 macOS tunnel](records/2026-12-30-P4-07-round107-macos-tunnel.md) | Tunnel, DNS files and service for macOS; compiled, never run on a Mac (ADR-223). |
| 2026-12-30 | P4-07 | [Round 105 macOS parts](records/2026-12-30-P4-07-round105-macos-parts.md) | Storage, socket, routes and network detection for macOS, compiled only (ADR-223). |
| 2026-12-30 | P4-11 | [Landing page](records/2026-12-30-P4-11-landing-page.md) | A static page in two languages with evidence for every statement; online with `noindex` (ADR-224, ADR-226). |
| 2026-12-30 | P4-08 | [Round 104 alert exercise](records/2026-12-30-P4-08-round104-alert-exercise.md) | Real faults raise seven of the eleven alerts in the lab; the relay lab skips no check (ADR-221). |
| 2026-12-30 | P4-08 | [Round 103 agent metrics and connection state](records/2026-12-30-P4-08-round103-agent-metrics-and-connection-state.md) | `zedhub metrics`, connection fields in API and console (ADR-221). |
| 2026-12-30 | P4-08 | [Round 102 metrics and alerts](records/2026-12-30-P4-08-round102-metrics-and-alerts.md) | Metrics of controller and relay on loopback, alert rules with tests and runbook steps (ADR-221). |
| 2026-12-30 | P4-06 | [Round 101 Windows service](records/2026-12-30-P4-06-round101-windows-service.md) | The Windows agent starts, installs itself as a service and removes it; not run on a test machine yet (ADR-220). |
| 2026-12-29 | P4-06 | [Round 100 Windows network](records/2026-12-29-P4-06-round100-windows-network.md) | Adapter, addresses, routes, DNS rule, network changes and sockets of the Windows agent, which does not start yet (ADR-219). |
| 2026-12-29 | P4-03 | [Round 98 console administration](records/2026-12-29-P4-03-round98-console-administration.md) | Console pages for the whole management API; unused networks can be deleted (ADR-217). |
| 2026-12-29 | P4-05 | [Round 97 exit nodes](records/2026-12-29-P4-05-round97-exit-nodes.md) | Internet traffic through an approved exit, blocked when it fails; own traffic of the agent outside the tunnel (ADR-216). |
| 2026-12-28 | P4-02 | [Round 96 console foundation](records/2026-12-28-P4-02-round96-console-foundation.md) | Web console for sign-in, second factor and device confirmation; auditors cannot confirm devices (ADR-215). |
| 2026-12-28 | P4-04 | [Round 95 subnet routes](records/2026-12-28-P4-04-round95-subnet-routes.md) | Approved subnet routes on Linux agents, migration 18, protocol 1.5 (ADR-214). |
| 2026-12-28 | P4-01 | [Round 94 API tokens](records/2026-12-28-P4-01-round94-api-tokens.md) | Scoped API tokens for the management API, migration 17 (ADR-213). |
| 2026-12-28 | P3-10 | [Round 92 audit API](records/2026-12-28-P3-10-round92-audit-api.md) | `GET /audit-events`, NDJSON export, action catalog, retention of 365 days, `nodesWithoutPortFilter` (ADR-210, ADR-211). |
| 2026-12-28 | P3-10 | [Round 93 evidence tests](records/2026-12-28-round93-phase-3-evidence-tests.md) | Tests for the largest gaps of the evidence map. No product code changed. |
| 2026-12-28 | P3-10 | [Phase 3 exit evidence](records/2026-12-28-phase-3-exit-evidence.md) | Map from AC-13 to AC-18 to tests and lab runs, with gaps. The owner accepted the exit (ADR-212). |
| 2026-12-28 | P3-09 | [Rounds 90 and 91 internal DNS](records/2026-12-28-P3-09-internal-dns.md) | `dns_settings`/`network_dns` (migration 16), protocol `1.4`, envelope digest `v6`, loopback resolver, Linux `hostdns` with `dns-backup.state`, `zedhub ping <name>` (ADR-209). verified on the lab VM. |
| 2026-12-28 | P3-08 | [Round 89 key change and reauth](records/2026-12-28-P3-08-round89-key-change-and-reauth.md) | `RotateNodeKeyRequest`/`RotateNodeKeyResponse`, `observedChallenge` forwarding fix, Linux `keys.next`/`keys.commit` staging, `EnrollRequest` re-auth, restart under one lock, `1.3` single expired peer removal, `zedhub up --rotate-key`/`--reauth` (ADR-208). verified on the lab VM. |
| 2026-12-28 | P3-08 | [Round 88 login and approval](records/2026-12-28-P3-08-round88-login-and-approval.md) | Join requests (migration 15), protocol `1.3`, manual approval, interactive login routes/CLI, and `admin node pending|approve|reject` (ADR-205, ADR-206, ADR-207). Lab VM gate passed. |
| 2026-12-28 | P3-08 | [Round 87 owners, tags and expiry](records/2026-12-28-P3-08-round87-owners-tags-expiry.md) | Node owners, tags, pre-auth key tags, 5-minute expiry margin, sweep (`active` only), forced expiry, and REST/CLI routes in the controller (ADR-205, ADR-206). Local checks and the VM gate passed on `825a6b9`. |
| 2026-12-27 | P3-07 | [Round 86 packet filter](records/2026-12-27-P3-07-round86-packet-filter.md) | Agents enforce TCP and UDP rules with their own connection state and use protocol 1.2 (ADR-204). |
| 2026-12-27 | P3-06 | [Round 85 compiled policies](records/2026-12-27-P3-06-round85-compiled-policy.md) | The controller compiles the policy for each node and can send it on protocol 1.2. Agents ask for 1.2 with P3-07 (ADR-202, ADR-203). |
| 2026-12-27 | P3-05 | [Round 84 ACL policies](records/2026-12-27-P3-05-round84-acl-policy.md) | Policies are checked, stored and published, and replace the echo grants. Only ping can be allowed until P3-07 (ADR-201). |
| 2026-12-27 | P3-04 | [Round 83 management API](records/2026-12-27-P3-04-round83-management-api.md) | REST routes for networks, nodes, keys, users, roles and relays with role checks in the transaction (ADR-198, ADR-199). |
| 2026-12-27 | P3-01, P3-02 | [Round 82 accounts and sessions](records/2026-12-27-P3-01-P3-02-round82-accounts-and-sessions.md) | Local accounts, TOTP and browser sessions in the controller (ADR-195, ADR-196). No management route used them in that round. |
| 2026-12-27 | P2-11 | [Round 81 matrix and measurements](records/2026-12-27-P2-11-round81-matrix-and-measurements.md) | All 25 NAT pairs as expected, targets met in the lab, two defects fixed (ADR-192, ADR-193). |
| 2026-12-27 | P2-12 | [Phase 2 exit checklist](records/P2-exit-checklist.md), [abuse map](records/P2-ab-coverage.md) | Evidence for every Phase 2 obligation. Exit accepted by delegation (ADR-194). |
| 2026-12-27 | P2-10 | [Round 80 netcheck](records/2026-12-27-P2-10-round80-netcheck.md) | `netcheck` measures reachability on request, `status` and `ping` show the kind of path, verified in the NAT lab. |
| 2026-12-23 | P2-09 | [Round 79 roaming](records/2026-12-23-P2-09-round79-roaming.md) | Agents on Linux recover peer traffic after a network change, verified in the NAT lab. |
| 2026-12-23 | P2-08 | [Round 78 router port mappings](records/2026-12-23-P2-08-round78-router-port-mappings.md) | Agents map their port on the router and learn addresses from authenticated pings, verified in the NAT lab. |
| 2026-12-23 | P2-07 | [Round 77 direct paths](records/2026-12-23-P2-07-round77-direct-paths.md) | Peer traffic moves from the relay to a confirmed direct path and back, verified in the NAT lab. |
| 2026-12-23 | P2-03, P2-06 | [Round 76 agent paths](records/2026-12-23-P2-03-P2-06-round76-agent-paths.md) | Agents publish candidates and send traffic through relays, verified in the NAT labs. Direct paths are confirmed but not used. |
| 2026-12-23 | P2-03, P2-06 | [Round 75 path building blocks](records/2026-12-23-P2-03-P2-06-round75-path-building-blocks.md) | The controller shares home relays and candidates. Relay choice, token batches and the prober are written, not connected to the agent. |
| 2026-12-23 | P2-02, P2-05 | [Round 74 disco and relay](records/2026-12-23-P2-02-P2-05-round74-disco-and-relay.md) | Disco probes and relay forwarding implemented, not connected to path selection. P2-03 and P2-06 decided (ADR-180 to ADR-183). |
| 2026-12-22 | P2-01, P2-04, P1-13 | [Round 73 discovery wiring](records/2026-12-22-P2-01-P2-04-round73-discovery-wiring.md) | STUN discovery runs in the agent, relay feed limits and PG-49 (c) to (f) fixed. P2-02 and P2-05 drafts wait for the owner. |
| 2026-12-22 | P2-04 | [Round 72 agent protocol 1.1](records/2026-12-22-P2-04-round72-agent-protocol-11.md) | Agents use protocol 1.1 and take relay maps (ADR-171, PG-51 closed). VM gate and overlay lab passed. |
| 2026-12-22 | P2-04 | [Round 71 controller wiring](records/2026-12-22-P2-04-round71-controller-wiring.md) | Token issuance and the relay state feed run in the controller. The agent part is not merged (PG-51, ADR-171 proposed). |
| 2026-12-22 | P2-01, P2-04 | [Round 70 STUN and relay token parts](records/2026-12-22-P2-01-P2-04-round70-stun-and-relay-token-parts.md) | Separate parts implemented and tested, not connected. VM gates, the overlay lab and the STUN NAT scenario passed. |
| 2026-12-22 | P1-05 | [Round 69 identity reset](records/2026-12-22-P1-05-round69-identity-reset.md) | `zedhubd --reset-identity` (ADR-162, PG-48) implemented; unit, abuse and overlay lab tests passed. |
| 2026-12-22 | P1-14 | [Round 68 tunnel run and stalled streams](records/2026-12-22-P1-14-round68-tunnel-run-and-stalled-streams.md) | Real tunnel test passed in both modes (ADR-156). Clients that stop reading no longer hold controller goroutines. Parser limit and abuse tests widened. |
| 2026-12-22 | P1-13 | [Round 67 owner decisions and live abandoning status](records/2026-12-22-P1-13-round67-owner-decisions-and-live-abandoning.md) | ADR-152 to ADR-155 applied, `abandoning` observed in the lab, CLI response checks tightened, tunnel hostname kept out of process arguments. |
| 2026-12-15 | P1-13 | [Round 66 tests and specification status](records/2026-12-15-P1-13-round66-tests-and-spec-status.md) | Load-dependent test timeout fixed, five test files added, keepalive counters registered, specification status updated. |
| 2026-12-15 | P1-13 | [Round 65 document consolidation](records/2026-12-15-P1-13-round65-document-consolidation.md) | Documents reconciled with code and accepted ADRs. |
| 2026-12-14 | P1-13 | [Round 64 lab and build scripts](records/2026-12-14-P1-13-round64-lab-script-hygiene.md) | Controller and script fixes, ADR-150 and ADR-151. Overlay rerun passed S1 to S6, S8, abandonment lifecycle and P1-15. |
| 2026-12-14 | P1-13 | [Round 63 in-process integration](records/2026-12-14-P1-13-round63-in-process-integration.md) | Race checks passed after a test fix. |
| 2026-12-14 | P1-13 | [Round 62 regression review](records/2026-12-14-P1-13-round62-regression-review.md) | Reviewed rounds 42 to 61. Windows and lab VM checks passed. |
| 2026-12-14 | P1-13 | [Round 61 failure injection](records/2026-12-14-P1-13-round61-failure-injection.md) | Windows and lab VM checks passed on the final code commit. |
| 2026-12-14 | P1-13 | [Round 60 compatibility and versioning](records/2026-12-14-P1-13-round60-compatibility-versioning.md) | Windows and lab VM checks passed on the final commit. |
| 2026-12-14 | P1-13 | [Go 1.27.5 upgrade](records/2026-12-14-P1-13-go-1.27.5-upgrade.md) | ADR-149 updates Go and `golang.org/x/net`. |
| 2026-12-14 | P1-16 | [Netmap keepalive counters](records/2026-12-14-P1-16-keepalive-counters.md) | Sent and skipped keepalives counted in process; tests pass on Windows; Linux race, abuse and lab runs not recorded; export waits for PG-27 |
| 2026-12-08 | P1-01 to P1-16 (R41–59) | [ADR-141 to ADR-148 and lab evidence](records/2026-12-08-P1-rounds41-57-adr141-148-and-lab.md) | Landed work and revision-specific local evidence; S5/S6/S8 pass on `ea60464` under ADR-140; check passes on `4ed4b45`, Linux race on `4ed4b45` and `615a4b8`; P1-15 lab scenario passes on `615a4b8`; tunnel/operator run outstanding; no Phase 1 exit |
| 2026-12-07 | P1-13 | [Abuse-case coverage map](records/P1-ab-coverage.md) | Source review only. |
| 2026-12-07 | P1 | [Rounds 36 to 40](records/2026-12-07-P1-rounds36-40-hardening-and-audits.md) | Tunnel idle and update checks provide transport evidence only (ADR-147). |
| 2026-12-07 | P1-05 to P1-14 | [Rounds 34 and 35](records/2026-12-07-P1-rounds34-35-version-refusal-abandon-lab.md) | ADR-106 close-only wired, `--abandon-pending` through daemon, S1 to S4(e1) pass, S4(e2) fails; S5, S6, S8 not run |
| 2026-12-07 | P1-08 to P1-15 | [Rounds 30 to 33](records/2026-12-07-P1-rounds30-33-epoch-controller-abandon.md) | Durable `history_epoch`, `--controller`, `--abandon-pending`, ping selector, containment, lab VM gates; tunnel not run |
| 2026-12-06 | P1-08 to P1-15 | [First overlay lab run (round 29)](records/2026-12-06-P1-round29-overlay-s1-s3.md) | Real `zedhubd` and controller pass S1 to S3 on lab VM; S4 to S8 not passing; ADR-113 and P1-15 recorded |
| 2026-12-06 | P1-10 to P1-13 | [zedhubd process bootstrap (round 28)](records/2026-12-06-P1-round28-zedhubd-bootstrap.md) | `agent.lock`, bootstrap, `hostlinux`, systemd unit, lab VM gates; no overlay S1 to S8 run |
| 2026-12-06 | P1-02 to P1-12 | [Bootstrap wiring parts (round 27)](records/2026-12-06-P1-round27-bootstrap-wiring-parts.md) | Enrollment preparer, `interfaceName`, ADR-106/107 seams, lab VM gates; `zedhubd` not wired |
| 2026-12-04 | P1-02 to P1-12 | [Bootstrap seams](records/2026-12-04-P1-round25-bootstrap-seams.md) | Lab VM gates, packet tests, 6 fuzz targets; no card closed |
| 2026-12-04 | P1-05 to P1-13 | [Daemon bootstrap parts](records/2026-12-04-P1-round24-bootstrap-parts.md) | Lab VM gates, packet tests, 27 fuzz targets; no card closed |
| 2026-12-04 | P1-01 to P1-13 | [Wiring and review round](records/2026-12-04-P1-round23-wiring-review.md) | Lab VM gates, WireGuard and nft packet tests, fuzzing; no card closed |
| 2026-12-03 | P1-08 to P1-12 | [Agent runtime, socket and CLI, partial](records/2026-12-03-P1-rounds21-22-agent-socket-cli.md) | Lab VM gates, nft packet tests and 14 fuzz targets; cards WIP |
| 2026-12-03 | P1-05, P1-08, P1-09 | [Exact read-back and node names](records/2026-12-03-P1-round20-readback-and-node-names.md) | Lab VM gates and nft namespace smoke; cards not closed |
| 2026-12-03 | P1-08, P1-09 | [Netmap and admission, partial](records/2026-12-03-P1-round19-netmap-and-admission-partial.md) | Lab VM gates on partial code; cards WIP |
| 2026-12-03 | P1-05, P1-07 | [Enrollment and challenge](records/2026-12-03-P1-round18-enrollment-and-challenge.md) | Lab VM gates; transport race fix; cards REVIEW |
| 2026-12-03 | P1-03, P1-04, P1-06 | [Admin, IPAM, control transport](records/2026-12-03-P1-round17-admin-ipam-control-transport.md) | Lab VM gates and fuzz runs; cards REVIEW |
| 2026-12-03 | P1-01, P1-03, P1-05 | [Bootstrap state and pre-auth form](records/2026-12-03-P1-round16-bootstrap-state-and-preauth-form.md) | Migration 2, key wire form, lab VM evidence |
| 2026-12-03 | P1-02 | [Node keys](records/2026-12-03-P1-02-node-keys.md) | Key storage, AB-20/AB-21, lab VM evidence; card REVIEW |
| 2026-12-03 | P1-01 | [Repository](records/2026-12-03-P1-01-repository.md) | SQLite repository and atomic audit; card REVIEW |
| 2026-12-03 | P0-06, P0-07 | [Lab evidence at 868c528](records/2026-12-03-P0-06-P0-07-lab-evidence-868c528.md) | Member-to-member raw UDP through two NATs, 34 calibration assertions, missing-tool negatives; no CI result |
| 2026-12-03 | P0-10 | [P0 phase summary](records/2026-12-03-P0-phase-summary.md) | Phase 0 exit accepted 2026-12-03; P0-01..P0-10 evidence, ADR-063..065, deferred release work |
| 2026-12-02 | P0 evidence | [P0 evidence at d74a0be](records/2026-12-02-P0-evidence-d74a0be.md) | Go 1.27.4 recorded local checks, lab interruption evidence and d2e7027 SBOM addendum; no CI result |
| 2026-12-02 | P0 exit evidence | [P0 exit evidence at 8b35bb5](records/2026-12-02-P0-exit-evidence-8b35bb5.md) | Recorded clean-source local and shared-VM checks, including build and earlier NAT-lab evidence; no CI result |
| 2026-12-02 | P0-02 to P0-07 | [Lab-host evidence](records/2026-12-02-P0-02-to-P0-07-lab-host-evidence.md) | Shared-VM calibration, harness and rename evidence; review-era profile limitations remain recorded |
| 2026-12-02 | P0-09 | [Release signing and reproducibility](records/2026-12-02-P0-09-release-signing.md) | Signing skeleton only. |
| 2026-12-02 | P0-05 | [Cross-platform build matrix](records/2026-12-02-P0-05-build-matrix.md) | ADR-033 applied (`amd64`/`arm64` defaults for Windows/macOS); 28-target PowerShell loop and Linux VM `make build-all` (`zed-research`, `d8a886a`) exited 0; compilation evidence only |
| 2026-12-02 | DOC (owner answers) | [Owner answers to Q-01 to Q-13](records/2026-12-02-DOC-owner-answers.md) | Answers recorded; ADR-004/018 Accepted; ADR-021 to ADR-026 added; P5-01/02 dropped; SG-17 opened; no code |
| 2026-12-02 | P0-04 | [Protobuf generation and compatibility checks](records/2026-12-02-P0-04-protobuf-checks.md) | 22-section spec, `buf.yaml`, `buf.gen.yaml`, `control.proto` placeholder, and `proto-check` scripts created; `buf` execution pending `.tools/bin` install |
| 2026-12-02 | P0-03 | [Secret hygiene and safe diagnostic harness](records/2026-12-02-P0-03-secret-hygiene.md) | `.gitleaks.toml`, `internal/diag` redaction/scanner, AB-21 harness tests, and synthetic fixtures added; `go test`/`go vet` pass, `gitleaks` CLI not installed |
| 2026-12-02 | P0-02 | [Repeatable local developer commands](records/2026-12-02-P0-02-local-dev-commands.md) | `Makefile` and `scripts/*.sh`/`ps1` created and syntax/failure-verified; GNU `make` and `.tools/bin` pinned tools not yet installed |
| 2026-12-02 | P0-01 | [Repository and component skeletons](records/2026-12-02-P0-01-repository-skeletons.md) | `go.mod` (Go 1.26.5), `.gitignore`, 4 command skeletons, `internal/` packages, and placeholder dirs created; `go test`/`go vet`/`go build` pass |
| 2026-12-02 | DOC (baseline) | [Baseline specification](records/2026-12-02-DOC-baseline-specification.md) | Whole specification drafted by 14 Codex lanes and reviewed; gap IDs consolidated, RBAC and API routes proposed; no code |

## Feature specifications (post-baseline)

Specifications describe the target design. REVIEW and WIP refer to the [task board](../TASKS/PROGRESS.md). The two analyses support their respective cards.

| Date | Task | Specification | Status |
|---|---|---|---|
|  | P1-01 | [Repository and atomic audit](specs/P1-01-repository-and-audit.md) | REVIEW |
| 2026-12-07 | P1-01b | [Controller backup and restore](specs/P1-01b-backup-restore.md) | Specification for P5-03 (ADR-159 to ADR-161, ADR-232); implemented and drilled in round 117 |
|  | P1-02 | [Node keys](specs/P1-02-node-keys.md) | REVIEW |
|  | P1-03 | [Bootstrap administration](specs/P1-03-bootstrap-admin.md) | REVIEW |
|  | P1-04 | [IP allocation](specs/P1-04-ip-allocation.md) | REVIEW |
|  | P1-05 | [Enrollment](specs/P1-05-enrollment.md) | REVIEW |
|  | P1-06 | [Control transport](specs/P1-06-control-transport.md) | REVIEW |
|  | P1-07 | [Machine-key challenge](specs/P1-07-machine-key-challenge.md) | REVIEW |
|  | P1-08 | [Netmap delivery](specs/P1-08-netmap-delivery.md) | WIP |
|  | P1-09 | [Peer admission](specs/P1-09-peer-admission.md) | WIP |
|  | P1-10 | [Linux agent](specs/P1-10-linux-agent.md) | WIP |
|  | P1-11 | [Local socket](specs/P1-11-local-socket.md) | WIP |
|  | P1-12 | [CLI](specs/P1-12-cli.md) | WIP |
|  | P1-13 | [Integration and abuse suite](specs/P1-13-integration-and-abuse-suite.md) | WIP |
|  | P1-13 | [S6 gate window](specs/P1-13-s6-gate-window-analysis.md) | Analysis |
| 2026-12-06 | P1-15 | [`zedhub up --controller <domain>`](specs/P1-15-controller-flag.md) | WIP. The omitted-`controllerURL` lab scenario passed on `615a4b8`. |
|  | P1-16 | [Netmap keepalive](specs/P1-16-netmap-keepalive.md) | REVIEW |
|  | P1-16 | [Keepalive timing](specs/P1-16-keepalive-analysis.md) | Analysis for ADR-139 |
|  | P1-xx | [Phase 1 metrics](specs/P1-xx-metrics.md) | Export details await PG-27. |

## Maintenance

Add new records above existing entries.
Keep one row per record and retain historical entries.
Use the task identifier from the [task conventions](../TASKS/00-TASK-CONVENTIONS.md).
Use a short outcome that distinguishes documentation, implementation, and verification.
Do not include secrets or real user data in descriptions.

The [memory guide](README.md) explains when a record is required.
The [decision log](DECISIONS.md) preserves the reasoning behind architectural choices.
The [changelog](CHANGELOG.md) summarizes significant changes at a coarser level.
