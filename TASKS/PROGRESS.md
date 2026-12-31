# PROGRESS

A compact status board for every task card. **Start here** to see what is in scope now. Update it in the same commit as the work it reflects (global Definition of Done in [`00-TASK-CONVENTIONS.md`](00-TASK-CONVENTIONS.md)). Sizes are relative estimates (S, M, L); P3 to P5 cards get sizes when their phase starts.

> State on 2026-12-03: **Phase 0 exit accepted by the owner** (ADR-063 to ADR-065). P0-01 to P0-07, P0-09 and P0-10 DONE with recorded local and shared-VM evidence (latest lab evidence at 868c528). P0-08 BLOCKED (CI deferred, ADR-025, ADR-063). SG-09 and PG-06 carry to the release work. The active phase is **P1 — Core overlay**: each card starts test-first from its specification in `MEMORY/specs/`.

> Owner answers, 2026-12-02: Q-01 to Q-11 and Q-13 answered, Q-12 partly (no CI for now; tracker open), PG-02 accepted. See [`BACKLOG.md`](BACKLOG.md) and ADR-021 to ADR-034. P0 exit evidence is recorded local/VM runs, not CI (ADR-025); do not claim CI results.

> State on 2026-12-08 (through round 59; board reconciled 2026-12-14): Owner decisions run to ADR-148 (ADR-141 to ADR-148 accepted 2026-12-08). On `ea60464`, shared-VM overlay run `202612081549301423015` passed controller serve, S1 to S6, S8, and `abandon_pending_lifecycle`; S6 recorded `reconnecting_lost=1`, `max_consecutive_lost=1`, within ADR-140. Host root IPv4/IPv6 routes, links and nftables ruleset were unchanged. `abandon_pending_status` remains pending (ADR-143 transient `abandoning` not observed live); S7 remains in process only (ADR-115).

> Local Linux gates supplied by the coordinator: `make build-all` and root `make test-abuse` passed on `ea60464` (mapped AB-nn tests only; unimplemented cases remain incomplete). Unprivileged `infra` `make test-abuse` fails by design: root-only AB-20 socket tests skip and the gate rejects skips. `make check` passed on `4ed4b45`; Linux `go test -race ./...` on `4ed4b45`: passed (53 packages ok, exit 0). Earlier Linux `go test -race ./...` passed on `c40ad94` (53 packages ok). On 2026-12-07, with the keepalive build, the five-minute idle window through the real tunnel passed twice and netmap update delivery was verified twice ([record addenda](../MEMORY/records/2026-12-07-P1-rounds36-40-hardening-and-audits.md)); transport evidence only. The operator exit run required by ADR-147 (ADR-119, P1-14) still awaits the owner's hostname and route confirmation; ADR-084 origin mTLS and SG-17 are deferred to Phase 5, and PG-33 hidden TTY prompt to Phase 4 (ADR-147). PG-41 was decided on 2026-12-22 (ADR-152). Round 58–59: overlay run `202612081632501643145` on `615a4b8` passed every scenario above plus `p115_omitted_controller_url` (S6 again 1 lost, max 1 consecutive); Linux race on `615a4b8` passed (53 packages ok). This evidence does not establish Phase 1 exit or authorize Phase 2; the owner accepts exit.

> State on 2026-12-15 (through round 66): Owner decisions run to ADR-151 (ADR-150 and ADR-151 accepted 2026-12-14). On `9d8a211`, shared-VM overlay run `202612141845291549411` passed S1 to S6, S8, `abandon_pending_lifecycle` and the P1-15 scenario, and `make check`, Linux `go test -race ./...` (54 packages) and the root tests passed. Host routes, links and nftables ruleset were unchanged. Round 64 fixed two controller bugs found by the lab ([record](../MEMORY/records/2026-12-14-P1-13-round64-lab-script-hygiene.md)). Still open: `abandon_pending_status` (ADR-143), S7 live evidence (ADR-115), the operator exit run (ADR-147), and the owner decisions PG-41, PG-42 and PG-43. Round 66 fixed a test that timed out only on an overloaded host and added crash-ordering, reopen and audit-failure tests ([record](../MEMORY/records/2026-12-15-P1-13-round66-tests-and-spec-status.md)). Phase 1 exit is not established.

> State on 2026-12-22: Owner decisions run to ADR-155. ADR-152 to ADR-155 settle PG-41, PG-42, PG-43 and PG-45: `BUSY` exits `8`, failed removed-node maintenance retries instead of stopping the controller, and the netmap record, combined deltas and interface-only overlap warning are accepted. On `a4ec6e4` the overlay lab observed the live `abandoning` status for the first time (ADR-143). Still open for Phase 1 exit: the operator tunnel run (ADR-147) and owner acceptance ([round 67 record](../MEMORY/records/2026-12-22-P1-13-round67-owner-decisions-and-live-abandoning.md)).

> State on 2026-12-22 after round 68: Under ADR-156 the coordinator ran the real tunnel test on `be62601`, and both five-minute modes passed. A client that stopped reading could keep controller goroutines after its stream slot was free; this is fixed. The owner then settled PG-46 (`dial-failed` state, ADR-157) and PG-47 (2 s write limit, ADR-158). Backup and restore are P5-03 work and no Phase 1 exit condition (ADR-159 to ADR-161). Open for the owner: Phase 1 exit acceptance (P1-14) ([round 68 record](../MEMORY/records/2026-12-22-P1-14-round68-tunnel-run-and-stalled-streams.md)). Phase 1 exit is not established.

> State on 2026-12-22 after round 69: Owner decisions run to ADR-162. `zedhubd --reset-identity` settles PG-48: a removed, expired or unknown node can enroll again with new keys. All gates and the overlay lab passed on `df3d315` ([round 69 record](../MEMORY/records/2026-12-22-P1-05-round69-identity-reset.md)). Open for the owner: Phase 1 exit acceptance (P1-14). Phase 1 exit is not established.

> State on 2026-12-22, Phase 1 closed: the owner accepted the Phase 1 exit (ADR-163). Remaining items are in PG-49. The active phase is **P2, NAT traversal and relay**. P2-01 and P2-04 have no open card dependency; both need an approved specification first.

> State on 2026-12-22, Phase 2 decisions: the owner settled the relay and traversal questions in ADR-164 to ADR-170. The UDP relay is deferred to PG-50. The P2-01 and P2-04 specifications are ready for implementation; no Phase 2 capability exists yet.

> State on 2026-12-22 after round 70: The separate parts of P2-01 and P2-04 are implemented and tested but not connected, so no Phase 2 capability exists yet. All VM gates and the overlay lab passed on `99cb01a`. The STUN scenario passed under all five NAT profiles of the lab ([round 70 record](../MEMORY/records/2026-12-22-P2-01-P2-04-round70-stun-and-relay-token-parts.md)).

> State on 2026-12-22 after round 71: The controller issues relay tokens on protocol 1.1 streams and serves the relay state feed, and the relay process fetches it. Agents still offer 1.0 only, and no relay forwards traffic, so no Phase 2 capability exists yet. The agent part waits for ADR-171 (PG-51) ([round 71 record](../MEMORY/records/2026-12-22-P2-04-round71-controller-wiring.md)).

> State on 2026-12-22 after round 72: Agents use protocol 1.1 and keep the relay map in memory (ADR-171 accepted, PG-51 closed). Nothing uses the map or requests tokens yet, and no relay forwards traffic, so no Phase 2 capability exists yet ([round 72 record](../MEMORY/records/2026-12-22-P2-04-round72-agent-protocol-11.md)).

> State on 2026-12-22 after round 73: The agent runs STUN discovery when it has a relay map and keeps the candidates in memory. Nothing publishes or uses them, and no relay forwards traffic, so no Phase 2 capability exists yet. The [P2-02](../MEMORY/specs/P2-02-disco-keys-and-probes.md) and [P2-05](../MEMORY/specs/P2-05-relay-forwarding-tcp-tls.md) specification drafts wait for owner decisions ([round 73 record](../MEMORY/records/2026-12-22-P2-01-P2-04-round73-discovery-wiring.md)).

> State on 2026-12-23 after round 74: The agent answers authenticated disco probes, and the relay can forward packets for authenticated nodes. The agent starts no relay client, publishes no candidates and never switches a path, so no Phase 2 capability exists yet. The [P2-03](../MEMORY/specs/P2-03-candidate-exchange-and-hole-punching.md) and [P2-06](../MEMORY/specs/P2-06-home-relay-and-relay-first.md) specifications are ready for implementation (ADR-180 to ADR-183), and their wire contract is merged ([round 74 record](../MEMORY/records/2026-12-23-P2-02-P2-05-round74-disco-and-relay.md)).

> State on 2026-12-23 after round 75: The controller shares published home relays and candidates with authorized peers. No agent publishes them yet, and the relay choice, the token batches and the prober are not connected to the daemon, so no Phase 2 capability exists yet ([round 75 record](../MEMORY/records/2026-12-23-P2-03-P2-06-round75-path-building-blocks.md)).

> State on 2026-12-23 after round 76: Agents publish a home relay and candidates, and send traffic through relays. This passed in the NAT labs, not in a production deployment. Direct paths are confirmed but not used until P2-07 ([round 76 record](../MEMORY/records/2026-12-23-P2-03-P2-06-round76-agent-paths.md)).

> State on 2026-12-27 after round 82: The controller has local accounts, TOTP and browser sessions (ADR-195, ADR-196). No management route uses them until P3-04, and they are off without `--totp-key-file` and `--public-origin` ([round 82 record](../MEMORY/records/2026-12-27-P3-01-P3-02-round82-accounts-and-sessions.md)). ADR-194 to ADR-198 were made by delegation; the owner can reopen them.

> State on 2026-12-28 after round 96: P4-02 is DONE. The controller serves a web console for sign-in, the second factor and the confirmation of a device (ADR-215, [record](../MEMORY/records/2026-12-28-P4-02-round96-console-foundation.md)). Administration screens follow with P4-03. PG-59 lists the checks that need other browsers, a screen reader or the owner.

> State on 2026-12-29 after round 97: P4-05 is DONE for Linux. A device can send its internet traffic through an approved exit node, and the traffic is blocked when that exit is gone (ADR-216, protocol 1.6, migration 19, [record](../MEMORY/records/2026-12-29-P4-05-round97-exit-nodes.md)). The agent now keeps its own connections out of the tunnel, which closes PG-58. Verified in the NAT lab only. Next are the administration screens (P4-03).

> State on 2026-12-29 after round 98: P4-03 is DONE. The console has a page for every management capability of the API, and a test compares the two (ADR-217, [record](../MEMORY/records/2026-12-29-P4-03-round98-console-administration.md)). The owner approved the design. A network that no device ever joined can now be deleted after changes to it. No screen reader and no released browser was used yet (PG-59).

> State on 2026-12-29 after round 99: P4-06 is IN PROGRESS. Round 1 and 2 of 5 of the [specification](../MEMORY/specs/P4-06-windows-agent.md) are built: packet filter, files, keys, state, lock and local pipe (ADR-218, [record](../MEMORY/records/2026-12-29-P4-06-round99-windows-filter-and-storage.md)). `zedhubd` refuses to start on Windows until the adapter, routes, DNS and the service exist. The runs W-01 to W-08 need a Windows test machine with administrator rights.

> State on 2026-12-29 after round 100: P4-06 is IN PROGRESS, round 3 of 5. The adapter, addresses, routes, DNS rule, network changes and ping of the Windows agent are built (ADR-219, [record](../MEMORY/records/2026-12-29-P4-06-round100-windows-network.md)). None of it ran with a real adapter yet, and `zedhubd` still refuses to start on Windows. Next: join the parts, the service and the build of the driver file. W-01 to W-08 still need a Windows test machine with administrator rights.

> State on 2026-12-30 after round 104: P4-08 is DONE. The controller and the relay serve metrics on loopback, off by default, and alert rules with tests and runbook steps exist (ADR-221, [record 102](../MEMORY/records/2026-12-30-P4-08-round102-metrics-and-alerts.md)). `zedhub metrics` prints the values of the agent, and the API and the console show the connection state of devices and relays (PG-60, [record 103](../MEMORY/records/2026-12-30-P4-08-round103-agent-metrics-and-connection-state.md)). Seven alerts were caused by real faults in the lab ([record 104](../MEMORY/records/2026-12-30-P4-08-round104-alert-exercise.md)). Next: P4-09, and the macOS agent (P4-07) as far as it goes without a Mac.

> State on 2026-12-30, landing page: the owner approved the plan, and the page is built and tested but not published (P4-11, ADR-224, [record](../MEMORY/records/2026-12-30-P4-11-landing-page.md)). The domain, the server and the checks by hand are open (PG-63).

> State on 2026-12-30 after round 106: P4-07 and P4-09 are IN PROGRESS. The macOS agent has its storage, socket, routes and network detection, compiled only ([record 105](../MEMORY/records/2026-12-30-P4-07-round105-macos-parts.md)). Linux packages can be built and inspected ([record 106](../MEMORY/records/2026-12-30-P4-09-round106-linux-packages.md)). Next: the tunnel, the resolver and the service on macOS, then images with Compose. The installation tests wait for a decision of the owner about containers on the lab VM.

> State on 2026-12-30 after round 107: P4-07 stays IN PROGRESS. The macOS agent has all its parts and `zedhubd` no longer refuses to start there, but it has never run on a Mac ([record 107](../MEMORY/records/2026-12-30-P4-07-round107-macos-tunnel.md)). M-01 to M-10 need a Mac from the owner, as W-01 to W-08 need a Windows machine. Next: images and Compose files (P4-09).

> State on 2026-12-30 after round 108: P4-09 stays IN PROGRESS. Images of the controller and the relay and their Compose files exist ([record 108](../MEMORY/records/2026-12-30-P4-09-round108-images-and-compose.md)). The installation tests and a run with a container engine wait for a decision of the owner. Programs of `make build-all` now report the version of their package (PG-64, [record 109](../MEMORY/records/2026-12-30-P4-09-round109-program-version.md)).

> State on 2026-12-30 after round 110: the owner allowed throw-away containers. Installation, upgrade, downgrade, removal and purge pass on Debian 13, Ubuntu 24.04 and Fedora 43, and the images run with Docker ([record 110](../MEMORY/records/2026-12-30-P4-09-round110-installation-tests.md)). The tests found three faults, now fixed. P4-09 stays IN PROGRESS: ARM and real hosts are open, and MSI and pkg wait for P4-06 and P4-07. The landing page is online at the domain of the owner, still with `noindex` (ADR-226, PG-63).

> State on 2026-12-30 after round 111: a node from the packages enrolls and resolves names through the real `systemd-resolved` on Debian 13, Ubuntu 26.04 and Fedora 43 ([record 111](../MEMORY/records/2026-12-30-P4-09-round111-agent-from-packages.md)). The test showed that the agent had refused the nftables version of every system of round 110; it now supports 1.1.3 (ADR-227). Ubuntu 24.04 is not supported (PG-65). P4-09 stays IN PROGRESS as after round 110.

> State on 2026-12-30 after round 112: two nodes from packages connect directly and through a relay from a package, in containers ([record 112](../MEMORY/records/2026-12-30-P4-09-round112-two-nodes-from-packages.md)). P4-09 stays IN PROGRESS: ARM, real hosts and the Compose files with the host network are open, and MSI and pkg wait for P4-06 and P4-07. The site has documentation pages in two languages (P4-11, ADR-228, [record](../MEMORY/records/2026-12-30-P4-11-documentation-pages.md)).

> State on 2026-12-30 after round 113: every admin command explains its options, and PG-57 (c) and (d) are closed ([record 113](../MEMORY/records/2026-12-30-P4-10-round113-help-and-phase-3-tests.md)). The evidence for the exit of Phase 4 exists as a [draft](../MEMORY/records/draft-phase-4-exit-evidence.md). P4-10 stays TODO, because it needs the Windows and macOS runs.
>
> State on 2026-12-30 after round 114: an agent works through an HTTP `CONNECT` proxy, and a relay beside the controller, in the lab (PG-53 (a) closed). Eight more test gaps of Phase 3 are closed (PG-57 (e), [record 114](../MEMORY/records/2026-12-30-P2-P3-round114-proxy-lab-and-test-gaps.md)). No card changes its state.
>
> State on 2026-12-30 after round 115: agents switch between two direct paths in the lab (PG-53 (c) closed), and seven more test gaps of Phase 3 are closed (PG-57 (e), [record 115](../MEMORY/records/2026-12-30-P2-P3-round115-two-paths-and-test-gaps.md)). The README is new. No card changes its state.
>
> State on 2026-12-31 after round 116: 200 stalled clients do not hold up the controller (PG-49 (b) closed), and a lab run with live traffic finds no secret in logs and metrics ([record 116](../MEMORY/records/2026-12-31-P2-P3-round116-stalled-clients-and-redaction-lab.md)). PG-57 keeps only the items that need a special host, and OIDC. No card changes its state.

> State on 2026-12-31 after round 117: the Windows agent ran on a real computer for the first time. W-01 to W-08 pass on Windows 11 after three corrections (ADR-235), except sleep and resume and the start with Windows. Windows 10 is open, so P4-06 stays IN PROGRESS. Phase 5 has started beside the open Phase 4 (ADR-230): encrypted backup and restore with a measured drill (P5-03), a list of all parsers with new fuzz targets (P5-05), a load script (P5-06), a map of the abuse cases to their tests (P5-07) and the verifying part of the updater (P5-08) ([record 117](../MEMORY/records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md)).

> State on 2026-12-31 after round 118: the updater installs a verified release on Linux and returns to the old version if the new one does not answer; it refuses every source until a signer exists (P5-08, SG-09). The first run of the load lab met its targets (P5-06, ADR-236). Every management route is tested between two networks, and the answer to a stolen database is written and exercised in process (P5-03, P5-07) ([record 118](../MEMORY/records/2026-12-31-P5-round118-updater-loads-and-abuse-tests.md)).
>
> State on 2026-12-31 after round 119: the updater ran with a real systemd service in containers, and a fault of its way back is fixed (P5-08). The controller host can end all sessions and API tokens, and the audit log links nodes to their pre-auth key (ADR-237). Drills for a leaked key, a compromised node, a compromised relay and a leaked release identity run in process (P5-09). A map shows the evidence for each acceptance criterion (P5-10). The Windows agent came back by itself after a restart of Windows 11 (P4-06) ([record 119](../MEMORY/records/2026-12-31-P5-round119-incident-drills-and-updater-host-run.md)).

> State on 2026-12-31 after round 120: `make packages` writes a zip archive for Windows, and the controller names the npm packages of its console with their licenses (P4-09, P5-08, ADR-238). An installer with a signature waits for a certificate ([record 120](../MEMORY/records/2026-12-31-P4-P5-round120-windows-archive-and-npm-licenses.md)).

> State on 2026-12-31 after round 121: two leftovers of Phase 1 are done (PG-49 (g) and (h), ADR-239): a start after a crash accepts a changed `interfaceName`, and a killed identity reset is tested ([record 121](../MEMORY/records/2026-12-31-P1-round121-renamed-interface-and-killed-reset.md)).

> State on 2026-12-31 after round 122: a forced retirement of the relay signing key really stops signing, and the token request limit is accepted (PG-53 (d) and (f), ADR-240). Only runs on real networks are left in PG-53 ([record 122](../MEMORY/records/2026-12-31-P2-round122-retired-relay-key.md)).

> State on 2026-12-31 after round 123: the end of the offline lease and the restart without the controller are tested with real tunnels (`test/lab/lease.sh`, ADR-241). A clock that was set back is still tested in the process only (PG-49 (a), [record 123](../MEMORY/records/2026-12-31-P1-round123-lease-lab.md)).

> State on 2026-12-31 after round 124: `make test-lab` runs every lab with a pass or a fail, one after another (ADR-242, [record 124](../MEMORY/records/2026-12-31-P5-10-round124-all-labs.md)).
>
> State on 2026-12-30, site: the start page follows the design brief of the owner, and the documentation has pages for the project status and the test evidence (P4-11, ADR-229, [record](../MEMORY/records/2026-12-30-P4-11-site-revamp.md)). P4-11 stays IN PROGRESS, because the checks by hand are open (PG-63).

> State on 2026-12-30 after round 101: P4-06 is IN PROGRESS, round 4 of 5. `zedhubd` starts on Windows and manages its own service (ADR-220, [record](../MEMORY/records/2026-12-30-P4-06-round101-windows-service.md)). Only the platform runs W-01 to W-08 are left. They need a Windows test machine with administrator rights, so the card waits for the owner. Until they pass, the Windows agent is not verified.

> State on 2026-12-28 after round 95: P4-04 is DONE for Linux agents. A node can offer the networks behind it, and an approved route together with a policy rule lets other devices reach them (ADR-214, migration 18, protocol 1.5, [record](../MEMORY/records/2026-12-28-P4-04-round95-subnet-routes.md)). The lab VM gate and `test/lab/subnet.sh` passed.

> State on 2026-12-28 after round 94: P4-01 is DONE. The management API accepts scoped API tokens for scripts (ADR-213, migration 17, [record](../MEMORY/records/2026-12-28-P4-01-round94-api-tokens.md)). The lab VM gate passed.

> State on 2026-12-28, Phase 3 closed: the owner accepted the exit (ADR-212). Remaining items are in PG-57. The active phase is **P4, console, routing and platforms**.

> State on 2026-12-28 after round 92: Administrators, auditors and owners can read and export the audit log in their scope through the management API, and events are removed after 365 days (ADR-210, [round 92 record](../MEMORY/records/2026-12-28-P3-10-round92-audit-api.md)). The lab VM gate passed. The [evidence map](../MEMORY/records/2026-12-28-phase-3-exit-evidence.md) lists what is covered and what is missing. Round 93 closed the largest gaps with tests only ([record](../MEMORY/records/2026-12-28-round93-phase-3-evidence-tests.md)).

> State on 2026-12-28 after round 91: Rounds 90 and 91 of P3-09 implemented internal DNS and split DNS (`dns_settings` and `network_dns`, migration 16, off by default, installation-wide `base_domain` default `zedhub.internal` for `owner` only, protocol `1.4`, envelope digest `v6`, loopback resolver `127.0.0.55:53`, Linux `systemd-resolved`/plain `/etc/resolv.conf` integration with `dns-backup.state`, `CAP_NET_BIND_SERVICE` in `zedhubd.service`, `dnsState`/`dnsBaseDomain` status fields, and installed-view `ping <name>`; ADR-209, [record](../MEMORY/records/2026-12-28-P3-09-internal-dns.md)). `systemd-resolved` is tested with a fake command runner only (`PG-56`); `test/lab/dns.sh` covers plain `/etc/resolv.conf` only. Verification: passed on the lab VM.

> State on 2026-12-28 after round 89: Round 89 of P3-08 implemented key rotation (`RotateNodeKeyRequest`/`RotateNodeKeyResponse` on protocol `1.3`, no `ReauthRequest`, no operation ID), `observedChallenge.RotateNodeKey` forwarding fix, Linux `keys.next`/`keys.commit` staging and `AdoptNodeKey`, `EnrollRequest`-based `Preparer.Reauth`, restart under the same `agent.lock`, single expired peer removal on protocol `1.3`, `zedhub up --rotate-key` and `zedhub up --reauth`, `zedhub status` expiry fields, and `test/lab/join.sh` steps `step4a_rotate_a` and `step4b_reauth_a` (ADR-208, [round 89 record](../MEMORY/records/2026-12-28-P3-08-round89-key-change-and-reauth.md)). Verification: local checks, the lab VM gate, `join.sh` and `acl.sh` passed.

> State on 2026-12-28 after round 88: Round 88 of P3-08 implemented join requests (migration 15), manual approval (`require_approval`), interactive login with a short code on protocol `1.3`, `POST /api/v1/enrollments/lookup|confirm`, `POST .../approve|reject`, `GET .../nodes?state=pending`, `admin network update --require-approval`, `admin node pending|approve|reject`, `MaintainJoinRequests`, and `zedhub up --login` (ADR-205, ADR-206, [round 88 record](../MEMORY/records/2026-12-28-P3-08-round88-login-and-approval.md)). The console login page is planned for P4-02, so today a user confirms a code only through the REST routes. Verification: local checks, the lab VM gate and `test/lab/join.sh` passed.

> State on 2026-12-28 after round 87: Round 87 of P3-08 implemented node owners, tags, pre-auth key tags, the uniform 5-minute expiry margin, the expiry sweep (`active` nodes only), forced expiry, node list filters, and `admin tag`/`node tag`/`node set-owner`/`node expire` commands in the controller (ADR-205, ADR-206, [round 87 record](../MEMORY/records/2026-12-28-P3-08-round87-owners-tags-expiry.md)). Interactive login, manual approval, and re-authentication are not implemented yet (rounds 88 and 89); until then an expired node must be removed and enrolled anew. Local checks and the VM gate passed on `825a6b9`.

> State on 2026-12-27 after round 86: Policies can allow TCP and UDP ports, and Linux agents enforce them on every packet, over relays and direct paths (ADR-204, [round 86 record](../MEMORY/records/2026-12-27-P3-07-round86-packet-filter.md)). Update all agents before publishing such rules (PG-55). The next task is P3-08.

> State on 2026-12-27 after round 85: The controller compiles policies with ping, TCP and UDP rules for each node and can send them on protocol 1.2 (ADR-202, ADR-203). Agents neither ask for 1.2 nor enforce such rules, so only ping can be published ([round 85 record](../MEMORY/records/2026-12-27-P3-06-round85-compiled-policy.md)). The next task is P3-07.

> State on 2026-12-27 after round 84: Administrators can check and publish a policy for a network over the management API (ADR-197, ADR-201). It replaces the echo grants and can allow only ping for now ([round 84 record](../MEMORY/records/2026-12-27-P3-05-round84-acl-policy.md)).

> State on 2026-12-27 after round 83: The management API serves networks, nodes, pre-auth keys, users, roles, relays and health with role checks (ADR-198, ADR-199). It is off until the operator configures accounts ([round 83 record](../MEMORY/records/2026-12-27-P3-04-round83-management-api.md)).

> State on 2026-12-27, Phase 2 closed: the exit was accepted by delegation of the owner (ADR-194). Remaining items are in PG-53. The active phase is **P3, policy, identity and DNS**.

> State on 2026-12-27 after round 81: All 25 ordered NAT pairs of the lab connect as expected, and the measured values meet the targets of ADR-126, ADR-189 and ADR-193. These are results of one lab VM, not of real networks ([round 81 record](../MEMORY/records/2026-12-27-P2-11-round81-matrix-and-measurements.md)).

> State on 2026-12-27 after round 80: `zedhub netcheck` measures reachability on request, and `status` and `ping` show whether a peer uses a direct path or a relay (ADR-191). This passed in the NAT lab, not in a production deployment ([round 80 record](../MEMORY/records/2026-12-27-P2-10-round80-netcheck.md)).

> State on 2026-12-23 after round 79: Agents on Linux recover peer traffic after a change of address or router (ADR-189). A new control stream of a node replaces its old one (ADR-190). This passed in the NAT lab, not in a production deployment. A node that moves while the controller is down may stay unreachable until the controller is back ([round 79 record](../MEMORY/records/2026-12-23-P2-09-round79-roaming.md)).

> State on 2026-12-23 after round 78: Agents map their WireGuard port on the router with PCP, NAT-PMP or UPnP-IGD (ADR-187). This passed against a lab router, not a real one. Agents also probe the source address of an authenticated ping (ADR-188) ([round 78 record](../MEMORY/records/2026-12-23-P2-08-round78-router-port-mappings.md)).

> State on 2026-12-23 after round 77: Peer traffic moves from the relay to a confirmed direct path and back. This passed in the NAT lab, not in a production deployment. The owner accepted one more rule for leaving a dead path (ADR-186) ([round 77 record](../MEMORY/records/2026-12-23-P2-07-round77-direct-paths.md)).

## Summary

| Phase | File | Cards | TODO | WIP / REVIEW | BLOCKED | DONE | DROPPED | Exit card |
|---|---|---|---|---|---|---|---|---|
| P0 Foundation | [PHASE-0](PHASE-0-FOUNDATION.md) | 10 | 0 | 0 | 1 | 9 | — | P0-10 |
| P1 Core overlay | [PHASE-1](PHASE-1-CORE-OVERLAY.md) | 16 | 0 | 0 | 0 | 16 | — | P1-14 |
| P2 NAT traversal and relay | [PHASE-2](PHASE-2-NAT-TRAVERSAL-AND-RELAY.md) | 12 | 0 | 0 | 0 | 12 | — | P2-12 |
| P3 Policy, identity, DNS | [PHASE-3](PHASE-3-POLICY-IDENTITY-DNS.md) | 10 | 1 | 0 | 0 | 9 | — | P3-10 |
| **P4 Console, routing, platforms (active)** | [PHASE-4](PHASE-4-CONSOLE-ROUTING-PLATFORMS.md) | 11 | 1 | 4 | 0 | 6 | — | P4-10 |
| P5 Hardening and release | [PHASE-5](PHASE-5-HARDENING-AND-RELEASE.md) | 10 | 8 | 0 | 0 | 0 | 2 | P5-10 |
| **Total** | | **69** | **10** | **4** | **1** | **52** | **2** | |

The "Waiting on" column lists owner questions (Q-xx) and gaps (PG-xx, SG-xx) from [`BACKLOG.md`](BACKLOG.md) that must be answered before the card meets its Definition of Ready. A card whose blocker is still open when its dependencies are DONE moves to `BLOCKED`, naming the blocker.

## P0 — Foundation

| ID | Task | Size | Depends on | Waiting on | Status |
|---|---|---|---|---|---|
| P0-01 | Repository and component skeletons | S | — | — | DONE |
| P0-02 | Repeatable local developer commands | M | P0-01 | — | DONE |
| P0-03 | Secret hygiene and safe diagnostic harness | M | P0-02 | — | DONE |
| P0-04 | Protobuf generation and compatibility checks | M | P0-02 | — | DONE |
| P0-05 | Cross-platform build matrix | M | P0-01, P0-02 | — | DONE |
| P0-06 | NAT lab topology and lifecycle | L | P0-02, P0-03 | — | DONE |
| P0-07 | Raw UDP proof and lab evidence | M | P0-06 | — | DONE |
| P0-08 | CI checks and required lab execution | M | P0-02, P0-03, P0-04, P0-05, P0-07 | Deferred by owner (ADR-025, ADR-063) | BLOCKED |
| P0-09 | Release signing and reproducibility skeleton | M | P0-03, P0-05 | SG-09 and PG-06 moved to release work (ADR-063) | DONE |
| P0-10 | Foundation exit review | S | P0-01 to P0-09 (P0-08 deferred, ADR-025) | — | DONE |

## P1 — Core overlay

Closed by ADR-163. The "Waiting on" column shows what each card listed before the acceptance; open rest work is in PG-49.

| ID | Task | Size | Depends on | Waiting on | Status |
|---|---|---|---|---|---|
| P1-01 | Repository interface, SQLite schema, and atomic audit | L | P0-10 | PG-12, SG-05 (P1-01b spec waits on PG-22) | DONE |
| P1-02 | Node key generation, local storage, and safe diagnostics | M | P0-10 | SG-10 | DONE |
| P1-03 | Controller bootstrap administration and network lifecycle | L | P1-01 | PG-01 | DONE |
| P1-04 | Stable IP allocation per network | M | P1-01, P1-03 | PG-16 | DONE |
| P1-05 | Pre-auth keys and enrollment | L | P1-02, P1-03, P1-04 | PG-08, PG-18, PG-39 (`abandon_pending_status` passed on `a4ec6e4`), SG-15; SG-17 deferred to P5 (ADR-147) | DONE |
| P1-06 | Bounded control protocol and TLS transport | L | P0-10, P1-02 | PG-07, PG-08, PG-11, PG-19, PG-36 (`cloudflared` identity check at P1-14), SG-03; SG-17 deferred to P5 (ADR-147) | DONE |
| P1-07 | Machine-key challenge authentication | M | P1-05, P1-06 | PG-08, SG-02, SG-03; SG-17 deferred to P5 (ADR-147) | DONE |
| P1-08 | Netmap snapshots, deltas, and reconnect control | L | P1-04, P1-07 | PG-09, SG-01, SG-03, SG-16; S6 passed under ADR-140 on `ea60464` and `615a4b8`; ADR-148 join timing landed (`8e3983f`) | DONE |
| P1-09 | Authorized peer admission and narrow WireGuard configuration | L | P1-04, P1-05, P1-07 | PG-04, PG-09, PG-14, SG-13, SG-14, SG-16; S5 passed on `ea60464` and `615a4b8` | DONE |
| P1-10 | Linux agent lifecycle and direct connectivity | L | P1-02, P1-06, P1-08, P1-09 | PG-09, PG-14, PG-39 (`abandon_pending_status` passed on `a4ec6e4`), SG-01, SG-16; S5/S6/S8 and abandonment lifecycle passed on `ea60464` and `615a4b8` | DONE |
| P1-11 | Restricted Linux local control socket | M | P1-10 | SG-06, PG-39 (`abandon_pending_status` passed on `a4ec6e4`); Linux `FuzzAgentEventFields` ran 120 s on `4ed4b45` with no failure | DONE |
| P1-12 | CLI up, down, status, and ping | M | P1-11 | SG-06, SG-13, PG-39 (`abandon_pending_status` passed on `a4ec6e4`); PG-33 deferred to P4 (ADR-147); `up` after a daemon restart fixed and lab-verified on `615a4b8` | DONE |
| P1-13 | Core overlay integration and abuse suite | L | P1-01 to P1-12 | S7 in-process evidence; tunnel run passed on `be62601` (ADR-156); open items of P1-01 to P1-12 | DONE |
| P1-15 | `zedhub up --controller <domain>` | S | P1-05, P1-12 | PG-40 resolved (ADR-113); omitted-`controllerURL` lab scenario (`p115.sh`) passed on `615a4b8` | DONE |
| P1-16 | Netmap stream keepalive | M | P1-06, P1-07, P1-08 | Implemented (ADR-139, AB-26); five-minute idle run through the real tunnel passed twice and update delivery was verified twice (2026-12-07 record, transport evidence only); counters in process, export waits for PG-27; Linux race, root abuse and lab runs with the counters passed on `9d8a211`; idle and update delivery passed again through the tunnel on `be62601` (ADR-156) | DONE |
| P1-14 | Core overlay exit review | S | P1-13, P1-15 | P1-13 evidence, P1-15 lab evidence, ADR-085 / ADR-119 tunnel stream run passed on `be62601` (ADR-156); origin mTLS/SG-17 deferred to P5 (ADR-147); owner acceptance | DONE |

## P2 — NAT traversal and relay

Closed by ADR-194. Open rest work is in PG-53.

| ID | Task | Size | Depends on | Waiting on | Status |
|---|---|---|---|---|---|
| P2-01 | STUN discovery and candidate inventory | M | P1-14 | — | DONE |
| P2-02 | Disco keys and authenticated probe messages | L | P2-01 | — | DONE |
| P2-03 | Authorized candidate exchange and concurrent hole punching | L | P2-01, P2-02 | SG-03 (capacity and fuzz evidence, P2-11) | DONE |
| P2-04 | Controller-signed relay tokens and relay map | M | P1-14 | — | DONE |
| P2-05 | Relay forwarding over TCP/TLS | L | P2-04 | — (UDP relay deferred, PG-50) | DONE |
| P2-06 | Home relay selection and relay-first delivery | M | P2-04, P2-05 | — | DONE |
| P2-07 | Path selection and relay-to-direct upgrade | L | P2-03, P2-06 | — | DONE |
| P2-08 | Router-assisted port mappings | M | P2-03, P2-07 | — | DONE |
| P2-09 | Roaming and secure failure recovery | L | P2-07, P2-08 | — | DONE |
| P2-10 | Netcheck and safe path diagnostics | M | P2-01, P2-06, P2-07, P2-09 | — | DONE |
| P2-11 | NAT matrix, relay security, and performance evidence | L | P2-01 to P2-10 | — | DONE |
| P2-12 | NAT traversal and relay exit review | S | P2-11 | — | DONE |

## P3 — Policy, identity, DNS

Closed by ADR-212. Open rest work is in PG-57. P3-03 stays optional.

| ID | Task | Size | Depends on | Waiting on | Status |
|---|---|---|---|---|---|
| P3-01 | Local accounts and TOTP | L | P2-12 | SG-07 | DONE |
| P3-02 | Sessions and CSRF protection | M | P3-01 | SG-07 | DONE |
| P3-03 | Optional OIDC integration (not required for P3 exit, Q-05) | — | P3-01, P3-02 | SG-12 | TODO |
| P3-04 | Administrative RBAC at every API boundary | L | P3-01, P3-02 | — | DONE |
| P3-05 | ACL policy parsing, validation, and assertions | L | P3-04 | — | DONE |
| P3-06 | Per-node compilation and peer visibility | — | P3-05 | SG-14, SG-16 | DONE |
| P3-07 | Receiving-agent packet filter | — | P3-06 | SG-13 | DONE |
| P3-08 | Expiry, re-authentication, approval, and tags | — | P3-04, P3-06, P3-07 | SG-01; rounds 87, 88 and 89 passed the lab VM gate (ADR-205 to ADR-208) | DONE |
| P3-09 | Internal DNS and split DNS | — | P3-06, P3-07, P3-08 | PG-56 (follow-up); rounds 90 and 91 passed the lab VM gate (ADR-209) | DONE |
| P3-10 | Audit API and phase acceptance | — | P3-01 to P3-09 | — | DONE |

## P4 — Console, routing, platforms

| ID | Task | Size | Depends on | Waiting on | Status |
|---|---|---|---|---|---|
| P4-01 | Scoped management API tokens | — | P3-10 | — (SG-07, SG-15 decided by ADR-213) | DONE |
| P4-02 | Embedded console foundation | — | P3-10 | — (PG-26 decided by ADR-215); rest work PG-59 | DONE |
| P4-03 | Console administration and API parity | — | P4-01, P4-02 (routing screens: P4-04, P4-05) | — (decided by ADR-217); rest work PG-59, PG-60 | DONE |
| P4-04 | Approved subnet routes | — | P3-10 | — (routes of PG-16 decided by ADR-214); rest work PG-58 | DONE (Linux) |
| P4-05 | Approved exit nodes | — | P4-04 | — (decided by ADR-216) | DONE |
| P4-06 | Windows agent and local CLI | — | P3-10 | PG-15, PG-30, SG-06, SG-10; Windows 10, sleep and resume | IN PROGRESS |
| P4-07 | macOS agent and local CLI | — | P3-10 | PG-15, PG-30, SG-06, SG-10; a Mac for the platform runs | IN PROGRESS |
| P4-08 | Metrics, logs, and alerts | — | P3-10 | — | DONE |
| P4-09 | Packages and reference deployment | — | P4-06, P4-07 | PG-15 | IN PROGRESS |
| P4-10 | Cross-platform E2E and phase handoff | — | P4-01 to P4-09 | — | TODO |
| P4-11 | Public landing page (not part of the exit) | — | P4-03 | PG-63; checks by hand | IN PROGRESS |

## P5 — Hardening and release

| ID | Task | Size | Depends on | Waiting on | Status |
|---|---|---|---|---|---|
| P5-01 | PostgreSQL backend and repository parity | — | P4-10 | — | DROPPED (no HA for 1.0, ADR-024) |
| P5-02 | Conditional HA controller | — | P5-01 | — | DROPPED (no HA for 1.0, ADR-024) |
| P5-03 | Backup, restore, and database theft response | — | P4-10 | PG-21, PG-22, SG-05 | IN PROGRESS |
| P5-04 | Optional network lock | — | P4-10 | ADR-019 disposition, SG-08 | DROPPED (not in 1.0, ADR-233) |
| P5-05 | Parser fuzzing and protocol hardening campaign | — | P4-10 | PG-19 | IN PROGRESS |
| P5-06 | Performance and capacity evidence | — | P4-10 | PG-05 | IN PROGRESS |
| P5-07 | External review and security findings closure | — | P4-10, P5-05 | PG-19 | IN PROGRESS |
| P5-08 | Reproducible signed releases and update verification | — | P4-10 | PG-06, SG-09, ADR-025 revisit (CI) | IN PROGRESS |
| P5-09 | Operator/user documentation and response exercises | — | P5-03, P5-08 | — | IN PROGRESS |
| P5-10 | Acceptance and 1.0 release gate | — | P5-03 to P5-09 | — | IN PROGRESS |

## Updating this board

- Change a card's status here and in its phase file in the same commit.
- `DONE` requires the card's DoD, the global DoD, and a record in [`../MEMORY/records/`](../MEMORY/records/) listed in [`../MEMORY/MEMORY-INDEX.md`](../MEMORY/MEMORY-INDEX.md).
- When a backlog entry is answered, remove it from the "Waiting on" column and cite the decision (ADR or backlog row) in the commit.
- Add a dated line under the state note when a phase starts or passes its exit review. Do not claim CI, lab, or deployment results that were not observed.
