# 02 — Changelog

**Status:** Specified — baseline dated 2026-12-02.

This changelog summarizes significant recorded changes to Zedhub (named Zerohub before ADR-041) and links their evidence; the baseline entry describes documentation only and does not announce an implemented product.

## 2026-12-31: Round 124, one command for all labs

- `make test-lab` runs every lab with a pass or a fail instead of the simulated NATs only, and `LABS` selects some (ADR-242).

Evidence: [round 124 record](records/2026-12-31-P5-10-round124-all-labs.md).

## 2026-12-31: Round 123, end of the offline lease in the lab

- `test/lab/lease.sh` shows with real tunnels that a node stops when its lease ends without the controller, that others go on, and that a restarted agent stays closed (ADR-241). No product code changed.

Evidence: [round 123 record](records/2026-12-31-P1-round123-lease-lab.md).

## 2026-12-31: Round 122, retired relay keys

- After `admin relay-key retire --force-no-signing` no older key signs relay tokens again, and a new key can be made at once (ADR-240). Before, the previous key signed for up to 10 more minutes.

Evidence: [round 122 record](records/2026-12-31-P2-round122-retired-relay-key.md).

## 2026-12-31: Round 121, changed interface name after a crash

- The Linux agent starts again after a crash also if `interfaceName` was changed in between (ADR-239). Before, the administrator had to remove a filter table by hand.
- A test kills an identity reset at every step and checks that repeating it finishes the work.

Evidence: [round 121 record](records/2026-12-31-P1-round121-renamed-interface-and-killed-reset.md).

## 2026-12-31: Round 120, archive for Windows and licenses of the console

- `make packages` also writes a zip archive for Windows with the programs, `wintun.dll` and installation steps (ADR-238). It is not signed.
- The SBOM of a controller with a web console lists the npm packages in it, and its packages hold their license texts.

Evidence: [round 120 record](records/2026-12-31-P4-P5-round120-windows-archive-and-npm-licenses.md).

## 2026-12-31: Round 119, incident drills and the updater with a real service

- New commands on the controller host: `admin session revoke-all` and `admin api-token list`, `revoke` and `revoke-all` (ADR-237).
- Audit events name the pre-auth key that a node joined with, so a leaked key can be followed to its nodes.
- The updater returns to the previous version also after a new version that crashed several times.
- Runbooks and drills for a leaked key, a compromised node and a compromised relay.
- A map of the evidence for each acceptance criterion.
- All 198 fuzz targets ran for 60 s each. They found one fault: a log line kept text joined to the end of a quoted secret. It is fixed.
- The Windows service started by itself after a restart of the computer, and the tunnel came back before anybody signed in.

Evidence: [round 119 record](records/2026-12-31-P5-round119-incident-drills-and-updater-host-run.md).

## 2026-12-31: Round 118, updater and first load run

- `zedhubd --update` installs a verified release from the Linux archive and returns to the previous version if the new one does not answer. No signed release exists, so it refuses every source today (ADR-234).
- `zedhub status` names the version that runs.
- The load lab ran for the first time. Memory of the agent has a target now (ADR-236).
- New tests: every management route between two networks, a restored controller with a relay and agents, and the runbook for a stolen database.

Evidence: [round 118 record](records/2026-12-31-P5-round118-updater-loads-and-abuse-tests.md).

## 2026-12-31: Round 117, first Windows runs, backup and restore

- The Windows agent ran on a real Windows 11 computer. Three faults were found and fixed: refused adapter settings, no restart after a stop, and a wrong exit code of `zedhub` without permission (ADR-235).
- `zedhub-controller admin backup` and `admin restore` make and use encrypted backups (ADR-232). A lost controller was replaced in containers in 110 s.
- The controller removes old rows of the update queue (PG-61).
- Phase 5 has started (ADR-230): parser list, new fuzz targets, load script, evidence map and the verifying part of the updater (ADR-234). The network lock is not part of 1.0 (ADR-233).

Evidence: [round 117 record](records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md).

## 2026-12-31: Round 116, stalled clients and a scan for secrets

- A test with 200 clients that stop reading measures their memory and shows that other clients and administrators are not held up (PG-49 (b)).
- A new lab script searches the logs, reports and metrics of all programs for every key of the run (PG-57 (e)).

Evidence: [round 116 record](records/2026-12-31-P2-P3-round116-stalled-clients-and-redaction-lab.md).

## 2026-12-30: Round 115, two direct paths and a new README

- A new lab script shows that agents move to a clearly faster direct path without losing a ping, and recover when the link in use is cut (PG-53 (c)).
- Tests cover the audit log for every role and scope, rollback of every kind of change, and live credentials in log and metrics (PG-57 (e)).
- The README describes the project in detail for readers from outside. The site names the new lab runs.

Evidence: [round 115 record](records/2026-12-30-P2-P3-round115-two-paths-and-test-gaps.md).

## 2026-12-30: Round 114, proxy lab and test gaps

- A new lab script runs an agent that reaches the controller and the relay only through an HTTP `CONNECT` proxy, with both on one host (PG-53 (a)).
- Tests compare the audit events and the security headers of every API route, and prove that refused requests change no data (PG-57 (e)).

Evidence: [round 114 record](records/2026-12-30-P2-P3-round114-proxy-lab-and-test-gaps.md).

## 2026-12-30: Round 113, command help and audit tests

- Every command of `zedhub-controller admin` explains its options with `--help`, and `zedhub <command> --help` prints the usage.
- Tests prove that relay, join and DNS changes store nothing when their audit event fails, and that an audit export continues without a gap at its limits (PG-57 (c) and (d)).
- A draft maps the exit gate of Phase 4 to its evidence.

Evidence: [round 113 record](records/2026-12-30-P4-10-round113-help-and-phase-3-tests.md).

## 2026-12-30: Documentation pages on the site

- The start page of the site is new (ADR-229): path diagram, NAT table with reasons, trust boundaries and a list of product states from one file. The documentation has two more pages, "Project status" and "Test evidence".
- The site has 14 documentation pages in English and Indonesian, with a sidebar and a search (ADR-228). They describe what the code does now. Tests compare both languages and look up options, settings and routes in the source.
- Landing page: a link to the documentation, a theme that the browser remembers, and fixes for small windows with large text.

Evidence: [record](records/2026-12-30-P4-11-documentation-pages.md).

## 2026-12-30: Round 112, two nodes and a relay from packages

- A tunnel between Debian 13 and Fedora 43 with a controller and a relay on Ubuntu 26.04, all from packages in containers: direct path, relay, return to the direct path, and denial.
- The installation guide names `relayCAFile`.

Evidence: [round 112 record](records/2026-12-30-P4-09-round112-two-nodes-from-packages.md).

## 2026-12-30: Round 111, the agent from its package

- The Linux agent now also accepts nftables 1.1.3 (Debian 13, Fedora 43). Before, a packaged agent worked on neither. Version 1.0.9 of Ubuntu 24.04 stays refused, and the package says so at installation (ADR-227, PG-65).
- The agent package requires `nftables`, and on Debian and Ubuntu also `netbase`. A refused nftables version is now reported as such.
- Enrollment and internal DNS with the real `systemd-resolved` are tested in containers (PG-56).

Evidence: [round 111 record](records/2026-12-30-P4-09-round111-agent-from-packages.md).

## 2026-12-30: Round 110, installation tests and the landing page online

- Packages and images are tested in containers (`test/packages/install`). Fixed: the rpm could not be installed on Fedora, `systemctl reload` stopped a relay that serves STUN only, and it failed on a Debian without `/bin/kill`.
- The landing page is served at <https://zedhub.zedth.my.id> by a small program in `site/` (ADR-226). Search engines are still asked not to list it.

Evidence: [round 110 record](records/2026-12-30-P4-09-round110-installation-tests.md), [landing page record](records/2026-12-30-P4-11-landing-page.md).

## 2026-12-30: Round 108, images and Compose

- `make packages` also writes images of the controller and the relay, and `deploy/compose/` has a file for each (ADR-222). No container engine has run them yet.
- Programs of `make build-all` report the version of their package instead of `dev` (PG-64).

Evidence: [round 108 record](records/2026-12-30-P4-09-round108-images-and-compose.md), [round 109 record](records/2026-12-30-P4-09-round109-program-version.md).

## 2026-12-30: Round 107, macOS agent

- `zedhubd` has all its parts for macOS: a `utun` tunnel, resolver files and a LaunchDaemon (ADR-223). It has never run on a Mac.
- `zedhub status` shows the interface name on Windows and macOS.

Evidence: [round 107 record](records/2026-12-30-P4-07-round107-macos-tunnel.md).

## 2026-12-30: Landing page and mark

- `site/` holds a landing page in English and Indonesian. It is not published (ADR-224).
- The page, the console and `README.md` show the mark in `icon/` (ADR-225).
- `SECURITY.md` says how to report a vulnerability in private.

Evidence: [landing page record](records/2026-12-30-P4-11-landing-page.md).

## 2026-12-30: Round 106, Linux packages

- `make packages` builds deb, rpm and tar files for the agent, the controller and the relay (ADR-222). They were inspected but never installed, and no release exists.

Evidence: [round 106 record](records/2026-12-30-P4-09-round106-linux-packages.md).

## 2026-12-30: Round 105, parts of the macOS agent

- `zedhubd` still refuses to start on macOS. Protected storage, the local socket, routes and network change detection exist and compile (ADR-223). They have never run on a Mac.
- Linux uses the same storage code as before under new file names.

Evidence: [round 105 record](records/2026-12-30-P4-07-round105-macos-parts.md).

## 2026-12-30: Round 103, agent metrics and connection state

- The API and the console show whether a device has a control connection, when it was last seen, and when a relay last fetched its state. A restart of the controller clears these values (ADR-221, PG-60).
- `zedhub metrics` prints the counters of the agent as Prometheus text, with the same access as `zedhub status`.

Evidence: [round 103 record](records/2026-12-30-P4-08-round103-agent-metrics-and-connection-state.md).

## 2026-12-30: Round 102, metrics and alert rules

- The controller option `--metrics-listen 127.0.0.1:<port>` and the relay setting `metricsListen` serve metrics for Prometheus. Both are off by default, accept loopback only and need no login (ADR-221).
- `deploy/prometheus/` holds an example configuration and 11 alert rules. The thresholds are initial values. Each rule names a section of the [runbooks](../docs/DEVOPS/03-RUNBOOKS.md#alerts).
- The agent has no metrics yet.

Evidence: [round 102 record](records/2026-12-30-P4-08-round102-metrics-and-alerts.md).

## 2026-12-30: Round 101, service of the Windows agent

- `zedhubd` starts on Windows, in a console or as a service. `--install-service` and `--uninstall-service` manage the service (ADR-220). The agent has not run with a real adapter or as an installed service yet, so do not use it before W-01 to W-08 pass.
- `make wintun` fetches and checks the driver file.
- Nothing changes on Linux.

Evidence: [round 101 record](records/2026-12-30-P4-06-round101-windows-service.md).

## 2026-12-29: Round 100, network parts of the Windows agent

- `zedhubd` still refuses to start on Windows. The adapter with its addresses and routes, the DNS rule, network change detection, port mapping, ping and the sockets outside the tunnel exist (ADR-219). They were tested without administrator rights only, so never with a real adapter.
- Nothing changes on Linux.

Evidence: [round 100 record](records/2026-12-29-P4-06-round100-windows-network.md).

## 2026-12-29: Round 99, first parts of the Windows agent

- `zedhubd` still refuses to start on Windows. The packet filter, the protected storage of keys and state, and the local pipe exist and are tested (ADR-218). The network adapter, routes, DNS and the service follow.
- Nothing changes on Linux.

Evidence: [round 99 record](records/2026-12-29-P4-06-round99-windows-filter-and-storage.md).

## 2026-12-29: Round 98, console administration

- The console covers the whole management API: networks, devices, approvals, pre-auth keys, tags, policy, routes, exits, DNS, users, roles, API tokens, audit events, relays and the own account (ADR-217). Each role sees only what it may use.
- A network that no device ever joined can be deleted after changes to its tags, DNS or policy, and with unused keys. Before, the controller refused this for good. Roles in the network must be revoked first.
- `zedhub up --login` tells the user to confirm the code in the console.

Evidence: [round 98 record](records/2026-12-29-P4-03-round98-console-administration.md).

## 2026-12-29: Round 97, exit nodes

- A Linux device can send its internet traffic through another one: `zedhub exit list`, `exit set` and `exit clear` (ADR-216, protocol 1.6). It needs an approval, a policy rule with `exit:<node-id>` in a version 2 document, and the choice of the user.
- While an exit is selected, internet traffic never leaves directly. This holds when the exit fails, after `zedhub down` and after a crash. `zedhubd --clear-exit` ends it when the agent does not start.
- The routes of peers and subnets moved from the main table to table 5185. A static route of the host to the same prefix no longer wins over a subnet route.
- A subnet route that covers the address of the controller or a relay no longer cuts the client off (PG-58).
- The controller applies migration 19 at the next start.

Evidence: [round 97 record](records/2026-12-29-P4-05-round97-exit-nodes.md).

## 2026-12-28: Round 96, console foundation

- The controller serves a web console at its own address when accounts are configured. People sign in, set up the second factor, and confirm a device that shows a login code (ADR-215). Administration screens follow with P4-03.
- An account whose only role in a network is `network-auditor` can no longer confirm a device there. Give it the `member` role too if it needs a device.
- Building a release needs `make console` first (Node 26, npm 12). `ZEDHUB_RELEASE=1 make build-all` refuses to build without it. Working on the Go code needs no Node.
- The controller logs the event `console` at the start.

Evidence: [round 96 record](records/2026-12-28-P4-02-round96-console-foundation.md).

## 2026-12-28: Round 95, subnet routes

- A Linux agent offers the networks behind it with `advertiseRoutes` in `agent.json`. A route works after an administrator approves it and a policy rule allows the traffic (ADR-214).
- New routes: `GET /networks/{net}/routes`, `GET /networks/{net}/routes/{route}`, and `POST` on its `/approve` and `/revoke`. The policy routes also return `nodesWithoutSubnetRoutes`.
- `zedhub status` shows offered routes, their state, missing IP forwarding and routes that conflict with a local network.
- Protocol 1.5. Agents on 1.0 to 1.4 keep working without subnet routes. Migration 18 adds `subnet_routes`; an older controller refuses the new database.
- The layout of the packet filter changed. After a crash of an older agent, remove its table `inet zedhub_filter` before the new one starts.

Evidence: [round 95 record](records/2026-12-28-P4-04-round95-subnet-routes.md).

## 2026-12-28: Round 94, API tokens

- The management API accepts scoped API tokens for scripts: `GET`, `POST` and `DELETE /api/v1/api-tokens` and `Authorization: Bearer` (ADR-213). Migration 17 adds `api_tokens` and `api_token_bindings`; an older controller refuses the new database.
- A password change or reset, a second-factor change or reset, disabling or deleting an account, and `admin user revoke-sessions` now also end the API tokens of the user.

Evidence: [round 94 record](records/2026-12-28-P4-01-round94-api-tokens.md).

## 2026-12-28: Phase 3 exit accepted

- The owner accepted the Phase 3 exit (ADR-212). Phase 4 is active. Round 93 added tests only.

Evidence: [Phase 3 exit evidence](records/2026-12-28-phase-3-exit-evidence.md), [round 93 record](records/2026-12-28-round93-phase-3-evidence-tests.md).

## 2026-12-28: Round 92, audit API, export and retention

- Added `GET /api/v1/audit-events` with filters, pages and an NDJSON export, a catalog of audit actions with the metadata a reader may see, and the removal of events after 365 days (ADR-210).
- The policy routes name nodes that get no peer because they cannot filter ports (ADR-211, closes PG-55).
- Deleting an account now writes `role.revoke` for each role that it loses.

Evidence: [P3-10 record](records/2026-12-28-P3-10-round92-audit-api.md).

## 2026-12-28: Rounds 90 and 91, internal DNS and split DNS

- Added `dns_settings` (singleton, default `zedhub.internal`, `owner` only) and `network_dns` (off by default, JSON `split_routes` up to `32`) in migration 16 (30 application tables total), protocol `1.4` (`DnsConfig`, `SplitDnsRoute`, `node_name`), and `EnvelopeDigest` domain `v6` outside `AuthorizationDigest` (ADR-209). Names and DNS changes emit `network.dns` and `node.renamed` without moving `policy_revision`.
- Added REST routes `GET`/`PUT /api/v1/dns/settings` (`owner` only) and `GET`/`PUT /api/v1/networks/{net}/dns` (`network:read`/`network:update`, single document, no per-route endpoint), `dnsLabel` on nodes, and host commands `admin dns get|set|get-base-domain|set-base-domain`.
- Added loopback-only resolver (`127.0.0.55:53` default, plain UDP/TCP upstream, `golang.org/x/net/dns/dnsmessage` with pre-validation limits), Linux-only `hostdns` (`systemd-resolved` via `resolvectl` tested with a fake runner only, and regular `/etc/resolv.conf` with `dns-backup.state`; no `resolvconf` backend; no search domain), `CAP_NET_BIND_SERVICE` in `zedhubd.service` (plain `/etc/resolv.conf` hosts need a drop-in with `ReadWritePaths=/etc`), `dnsState`/`dnsBaseDomain` status fields, and installed-view `zedhub ping <name>`.
- Closed `PG-17` and the DNS part of `SG-06` for Linux; opened `PG-56` for unsupported host DNS setups and real-host `systemd-resolved` testing. Verification: passed on the lab VM.

Evidence: [P3-09 record](records/2026-12-28-P3-09-internal-dns.md).

## 2026-12-28: Round 89, key change, login again and single expired peer removal

- Added `RotateNodeKeyRequest` and `RotateNodeKeyResponse` on protocol `1.3` (`AgentMessage.rotate_node_key = 11`, `ControllerMessage.rotate_node_key_response = 14`; ADR-208). There is no `ReauthRequest` message and no operation ID on key rotation. Both node and disco keys always change together, expiry stays unchanged, expired/disabled/removed nodes cannot rotate, and the controller ends the stream after answering.
- Fixed `serve.EventLogger.ObserveChallenge` hiding `transport.KeyRotator`, which previously refused every key change (`TestObserveChallenge_KeepsKeyRotation`).
- Added Linux-only key staging and crash recovery (`keys.next`, `keys.commit`), `state.FileStore.AdoptNodeKey` (keeping `RevisionFloor`), `EnrollRequest`-based `Preparer.Reauth`, restart under the same `agent.lock` (brief tunnel interruption), single expired peer removal on protocol `1.3` (`PeerExpiryLead = 5 s`, `initial value`; older versions still close the whole gate at earliest expiry), `zedhub up --rotate-key` and `zedhub up --reauth`, `zedhub status` expiry fields, and `test/lab/join.sh` steps `step4a_rotate_a` and `step4b_reauth_a`.
- Keys change only by command, never automatically. Removed nodes still use `zedhubd --reset-identity` (ADR-162). The console login page remains planned for P4-02. Verification: local checks, the lab VM gate, `join.sh` and `acl.sh` passed.

Evidence: [round 89 record](records/2026-12-28-P3-08-round89-key-change-and-reauth.md).

## 2026-12-28: Round 88, join requests, approval and login with a code

- Added migration 15 (`join_requests`, 28 application tables total), `internal/joincode`, protocol `1.3` (`EnrollRequest.new_code`, `EnrollPendingState`, `EnrollPending`, `ControllerMessage.enroll_pending`), and `MaintainJoinRequests` (`24 h` closed-row retention, `initial value`).
- Added `POST /api/v1/enrollments/lookup`, `POST /api/v1/enrollments/confirm` (using `userCode` and `machineFingerprint`; `5/min` per-account limit), `GET /networks/{net}/nodes?state=pending`, `POST /networks/{net}/nodes/{node}/approve`, `POST /networks/{net}/nodes/{node}/reject` (`node:approve`; `DELETE` unchanged), `requireApproval` on network create/update, host commands `admin network update --require-approval` and `admin node pending|approve|reject`, and `zedhub up --login` (`20 s` polling, no held stream).
- Older agents (`1.0` to `1.2`) are refused in networks with `require_approval = true`; on `1.3`, a pre-auth key with the same tags renews an existing `active` or `expired` node at once without a second approval.
- Key rotation without a new login, `zedhub up --reauth`, and removal of a single expired peer remain planned for round 89. The console login page is planned for P4-02. Verification: local checks, the lab VM gate and `test/lab/join.sh` passed.
- A waiting device asks again every `20 s`, so that one of the four attempts of ADR-040 stays free for its first `AUTHENTICATE` (ADR-207).

Evidence: [round 88 record](records/2026-12-28-P3-08-round88-login-and-approval.md).

## 2026-12-28: Round 87, node owners, tags and expiry

- Nodes support owners (`owner_user_id`) and network-scoped tags (`tags`, `node_tags`, `preauth_credential_tags`), enforced as mutually exclusive in code and SQLite triggers (migration 14, ADR-205). Pre-auth keys carry optional immutable tags.
- The controller applies the 5-minute expiry margin uniformly, sweeps `active` nodes to `expired` (never `disabled`, ADR-206), and supports forced expiry (`POST /networks/{net}/nodes/{node}/expire`, `admin node expire`).
- Interactive login, manual approval, and re-authentication are not implemented yet (rounds 88 and 89). Until then, an expired node must be removed and enrolled anew.
- Local checks and the VM gate passed on `825a6b9`.

Evidence: [round 87 record](records/2026-12-28-P3-08-round87-owners-tags-expiry.md).

## 2026-12-27: Round 86, TCP and UDP rules

- Policies can allow TCP and UDP ports. Linux agents enforce them on every packet they receive, over relays and direct paths, for IPv4 and IPv6 (ADR-204). Agents now use protocol 1.2.
- **Before publishing TCP or UDP rules, update all agents.** An older agent loses all its peers, also for ping, as long as such a rule concerns it.
- Stop an older agent before the update as usual. If it was killed, its nftables table stays behind and the new agent does not start until the table is deleted or the host restarts.

Evidence: [round 86 record](records/2026-12-27-P3-07-round86-packet-filter.md).

## 2026-12-27: Round 85, compiled policies

- The controller compiles a published policy into the peers and the packet rules of each node, for ping, TCP and UDP. It can send them on the new protocol version 1.2 (ADR-202). No agent asks for 1.2 yet, so the behaviour of running networks does not change.
- Migration 13 adds a column to `nodes` (ADR-203). An older controller refuses the new database.

Evidence: [round 85 record](records/2026-12-27-P3-06-round85-compiled-policy.md).

## 2026-12-27: Round 84, ACL policies

- Administrators can check and publish a JSON policy for a network over the management API (ADR-197, ADR-201). It replaces the echo grants of that network. For now it can allow only ping; TCP and UDP rules follow with P3-06 and P3-07.
- Migration 12 adds the policy history. An older controller refuses the new database.
- The overlay lab counts lost pings after a controller restart for each agent (ADR-200).

Evidence: [round 84 record](records/2026-12-27-P3-05-round84-acl-policy.md).

## 2026-12-27: Round 83, management API with roles

- The controller serves REST routes for networks, nodes, pre-auth keys, users, role bindings, relays and health (ADR-198, ADR-199). Every request checks the role again in the transaction that reads or changes the data.
- Before this change only the host commands could manage these objects. The routes are off until the operator sets `--totp-key-file` and `--public-origin`.
- Migration 11 adds the records for `Idempotency-Key`. An older controller refuses the new database.

Evidence: [round 83 record](records/2026-12-27-P3-04-round83-management-api.md).

## 2026-12-27: Round 82, accounts and sessions

- The controller has local accounts with Argon2id passwords, TOTP, recovery codes and login limits (ADR-195). Root creates the first owner with `zedhub-controller admin user create-owner`.
- Browser sessions with CSRF protection exist (ADR-196). They are off until the operator sets `--totp-key-file` and `--public-origin`. No management route used them in that round.

Evidence: [round 82 record](records/2026-12-27-P3-01-P3-02-round82-accounts-and-sessions.md).

## 2026-12-27: Phase 2 closed

- The Phase 2 exit was accepted by delegation of the owner (ADR-194). Phase 3 starts. Rest work is in PG-53.

Evidence: [exit checklist](records/P2-exit-checklist.md).

## 2026-12-27: Round 81, NAT matrix and measurements

- A working direct path survives a restart of the controller (ADR-192). Before, traffic moved to the relay for 35 s or more.
- The controller delivers a change after many other changes without delay. After 245 new grants it took 10 s.
- The lab checks all 25 ordered NAT pairs, and measures relay cost, path changes and a controller with 250 nodes against the targets of ADR-126 and ADR-193.

Evidence: [round 81 record](records/2026-12-27-P2-11-round81-matrix-and-measurements.md).

## 2026-12-27: Round 80, netcheck and path diagnostics

- `zedhub netcheck` measures UDP reachability and relay latency on request, and reports the home relay and the router port mapping (ADR-191). Verified in the NAT lab only.
- `zedhub status` and `zedhub ping` say whether a peer uses a direct path or a relay.

Evidence: [round 80 record](records/2026-12-27-P2-10-round80-netcheck.md).

## 2026-12-23: Round 79, recovery after a network change

- Agents on Linux notice a changed address or default route, close the connections of the old network, and look for new paths (ADR-189). Verified in the NAT lab only.
- A new control stream of a node replaces its old one, after a valid machine-key proof (ADR-190). Before, the controller refused the new stream of a moved node for more than 100 s.
- A control or relay connection that stays silent for 90 s is closed.

Evidence: [round 79 record](records/2026-12-23-P2-09-round79-roaming.md).

## 2026-12-23: Round 78, router port mappings

- Agents ask the router to forward their WireGuard port with PCP, NAT-PMP or UPnP-IGD (ADR-187). `"portMapping": false` turns it off. Verified against a lab router only.
- Agents probe the address from which an authenticated ping arrived, so a direct path works in both directions behind routers that rewrite ports (ADR-188).

Evidence: [round 78 record](records/2026-12-23-P2-08-round78-router-port-mappings.md).

## 2026-12-23: Round 77, direct paths

- Traffic between two agents moves from the relay to a confirmed direct path, and back to the relay when that path fails (ADR-185). Verified in the NAT lab only.
- Fixed a case in which one agent kept sending into a dead path because its peer already used the relay (ADR-186).

Evidence: [round 77 record](records/2026-12-23-P2-07-round77-direct-paths.md).

## 2026-12-23: Round 76, agents use relays

- Agents choose a home relay, publish their candidate addresses and send traffic through relays. Direct paths are found and confirmed, but not used yet.
- Fixed old candidate addresses that stayed with peers after a reconnect, and a relay feed success that was logged as a failure.
- The owner accepted the relay for symmetric NAT with port-restricted NAT or CGNAT (ADR-184).

Evidence: [round 76 record](records/2026-12-23-P2-03-P2-06-round76-agent-paths.md).

## 2026-12-23: Round 75, building blocks for direct paths and the home relay

- The controller accepts a node's home relay and candidate addresses and shares them with authorized peers. No agent sends them yet.
- Added the home relay choice, batched relay token requests and the candidate prober. The agent does not run them yet.

Evidence: [round 75 record](records/2026-12-23-P2-03-P2-06-round75-path-building-blocks.md).

## 2026-12-23: Round 74, disco probes and relay forwarding

- The agent answers encrypted disco probes of authorized peers. It does not search for paths yet.
- The relay can forward packets over TCP/TLS for nodes that prove their machine key. The agent does not use it yet.
- Fixed a relay connection that ended without a reason when access was revoked during authentication.
- The owner settled the open decisions of P2-03 and P2-06 (ADR-180 to ADR-183).

Evidence: [round 74 record](records/2026-12-23-P2-02-P2-05-round74-disco-and-relay.md).

## 2026-12-22: Round 73, STUN discovery in the agent

- The agent runs STUN discovery beside the control session when it has a relay map. Candidates stay in memory; nothing publishes or uses them.
- Denied access to the agent's local socket now appears in the agent log.
- Fixed two limits of the relay state feed for relays that stop reading, and the small Phase 1 follow-ups PG-49 (c) to (f).
- Added specification drafts for P2-02 and P2-05. Both wait for owner decisions.

Evidence: [round 73 record](records/2026-12-22-P2-01-P2-04-round73-discovery-wiring.md).

## 2026-12-22: Round 72, agents use protocol 1.1

- Agents offer protocol 1.0 to 1.1 and keep the relay map in memory. Nothing uses the map yet, and no relay forwards traffic.
- ADR-171 accepted: the authorization digest leaves out the relay map, so an agent that changes version keeps its tunnel.

Evidence: [round 72 record](records/2026-12-22-P2-04-round72-agent-protocol-11.md).

## 2026-12-22: Round 71, token issuance and the relay state feed

- The controller serves protocol 1.0 and 1.1. On 1.1 it sends the relay map and issues relay tokens when `serve --relay-key-dir` is set.
- `zedhub-controller admin relay-key` creates, rotates and retires signing keys. `zedhub-relay` fetches keys and revocations from the controller.
- Agents still use 1.0, and no relay forwards traffic. The agent part waits for ADR-171 (proposed).

Evidence: [round 71 record](records/2026-12-22-P2-04-round71-controller-wiring.md).

## 2026-12-22: Round 70, STUN and relay token parts

- Added separately tested parts for P2-01 and P2-04: STUN codec, responder and client, relay tokens, relay storage (migration 8), relay admin commands, signing-key files, and the messages of protocol 1.1 and the relay state feed.
- The parts are not connected. Streams still select protocol 1.0, and no relay forwards traffic.

Evidence: [round 70 record](records/2026-12-22-P2-01-P2-04-round70-stun-and-relay-token-parts.md).

## 2026-12-22: Phase 2 decisions

- ADR-164 to ADR-166: relay tokens name one node pair and share one connection per relay, a new relay session needs a reachable controller, and the relay fetches keys and the block list from the controller.
- ADR-167: Phase 2 additions use protocol 1.1; 1.0 stays supported.
- ADR-168: Phase 2 builds the relay over TCP/TLS only. The UDP relay is PG-50.
- ADR-169, ADR-170: the administrator's endpoint stays as an extra candidate, and a stable direct path replaces the relay without a speed test.

Nothing is implemented. Specifications: [P2-01](specs/P2-01-stun-candidates.md), [P2-04](specs/P2-04-relay-tokens-and-map.md).

## 2026-12-22: Phase 1 exit accepted

- ADR-163: the owner accepted the Phase 1 exit. All Phase 1 cards are DONE, remaining work is in PG-49, and Phase 2 is the active phase.

## 2026-12-22: Round 69, identity reset

- ADR-162: `zedhubd --reset-identity` lets a stopped agent drop its identity and keys and enroll again as a new node (PG-48). The daemon refuses to start until an interrupted reset is repeated.
- The overlay lab covers a removed node whose daemon was killed, the reset and the new enrollment.

Evidence: [round 69 record](records/2026-12-22-P1-05-round69-identity-reset.md).

## 2026-12-22: Backup and restore decisions

- ADR-159: backup and restore are built in P5-03 and are not a Phase 1 exit condition. The restore drill is due before release 1.0.
- ADR-160: backups use the `age` format, the identity stays offline, and 14 daily copies are kept (initial value).
- ADR-161: a restore raises the history epoch and every policy revision, disables every node and revokes every credential. The administrator then enables nodes one by one. No audit record outside the database is needed.

Nothing is implemented. Specification: [P1-01b](specs/P1-01b-backup-restore.md).

## 2026-12-22: Round 68, tunnel run and stalled streams

- ADR-156: the coordinator ran the P1-14 tunnel test on `be62601`. Update delivery and the five-minute idle window passed. This is no claim about origin authentication (Phase 5).
- A client that stopped reading could hold controller goroutines after its stream slot was free (AB-05). The controller now resets the stream, or closes the connection when nothing can be written.
- The agent keeps the real cause of a failed dial, the controller refuses a client CA bundle with a damaged block, and `zedhub` refuses null list elements and replaces invisible format characters.
- ADR-157: a failed dial without a TLS cause reports `dial-failed` instead of `tls-error`. ADR-158 accepts the 2 s limit for a stalled stream.
- Parser limits are tested at the limit and one past it. Phase 1 exit still needs owner acceptance.

Evidence: [round 68 record](records/2026-12-22-P1-14-round68-tunnel-run-and-stalled-streams.md).

## 2026-12-22: Round 67, owner decisions and the live abandoning status

- ADR-152: `BUSY` exits `8`. ADR-153: failed removed-node maintenance is retried and never stops the controller. ADR-154 and ADR-155 accept the current netmap record, combined deltas and interface-only overlap warning.
- The overlay lab observed the live `abandoning` status (ADR-143) for the first time, on `a4ec6e4`.
- `zedhub` refuses daemon responses with repeated keys or damaged text, and `--json` keeps large integers exact. A clean controller stop is no longer logged as a failed maintenance pass, and the agent logs a refused certificate as `tls_error`.
- The tunnel scripts keep the hostname out of process arguments (AB-21). The operator run (ADR-147) is still outstanding, and Phase 1 exit is not established.

Evidence: [round 67 record](records/2026-12-22-P1-13-round67-owner-decisions-and-live-abandoning.md).

## 2026-12-15: Round 66, tests and specification status

- `TestAB01_AdminDuringServeCheckpoints` timed out only on an overloaded host; it now limits each admin command instead of the whole run.
- New tests: crash ordering of the protected record and installation, enrollment and address state after reopening the database, and an audit failure matrix over 13 admin writers. The keepalive counters are registered in the in-process metrics registry; no exporter exists yet (PG-27).
- Twelve Phase 1 specifications, the exit checklist and 17 backlog rows now describe the current code and the `9d8a211` evidence. No card changes status. Phase 1 exit is not established.

Evidence: [round 66 record](records/2026-12-15-P1-13-round66-tests-and-spec-status.md).

## 2026-12-15: Rounds 60 to 65, controller fixes and document consolidation

- Round 64 fixed two controller bugs found by the lab: an admin command could stop a running controller, and a clean stop could be reported as a failure.
- ADR-150: an early client close returns `Canceled`. ADR-151: `zedhub down` waits 25 s by default. ADR-149: Go 1.27.5.
- Rounds 60 to 63 added compatibility, failure-injection, regression and in-process integration tests. Round 64 made lab and build scripts fail when they cannot read their evidence. Round 65 reconciled the documents.
- On `9d8a211`, overlay run `202612141845291549411` passed S1 to S6, S8, the abandonment lifecycle and the P1-15 scenario, and the Linux race suite passed (54 packages). Phase 1 exit is not established.

Evidence: records of [round 60](records/2026-12-14-P1-13-round60-compatibility-versioning.md), [61](records/2026-12-14-P1-13-round61-failure-injection.md), [62](records/2026-12-14-P1-13-round62-regression-review.md), [63](records/2026-12-14-P1-13-round63-in-process-integration.md), [64](records/2026-12-14-P1-13-round64-lab-script-hygiene.md) and [65](records/2026-12-15-P1-13-round65-document-consolidation.md).

## 2026-12-08: Rounds 58 and 59, P1-15 lab scenario and `up` after restart

- Added an overlay lab scenario for `zedhub up --controller` without a configured `controllerURL` (`93cfb90`). It exposed `up` exiting 1 right after a daemon restart although the overlay had come up; fixed in `615a4b8`.
- On `615a4b8`, overlay run `202612081632501643145` passed S1 to S6, S8, abandonment lifecycle and the new scenario, and the Linux race suite passed (53 packages ok).

Evidence: [rounds 41 to 57 record, addendum](records/2026-12-08-P1-rounds41-57-adr141-148-and-lab.md).

## 2026-12-14: Netmap keepalive counters (P1-16)

- The controller counts sent and skipped netmap keepalives in process (`KeepaliveSent`, `KeepaliveSkipped`). No exporter is added; that waits for PG-27. Tests pass on Windows; Linux race, abuse and lab runs on this change are not recorded.

Evidence: [P1-16 keepalive counters record](records/2026-12-14-P1-16-keepalive-counters.md).

## 2026-12-08: Rounds 41 to 57, ADR-141 to ADR-148 and lab evidence

- Landed bounded-resource, removed-node retention/address-reservation, abandonment-status, stream-join, shutdown-containment, enrollment-refusal exit 5 and lab/specification follow-up work. ADR-141 to ADR-148 are Accepted.
- Shared lab VM on `ea60464`: overlay S1–S6 and S8 plus abandonment lifecycle passed (run `202612081549301423015`); S6 lost one reconnecting probe, within ADR-140. Transient `abandoning` status was not observed live; S7 remains in-process only (ADR-115). Host root routes, links and nftables ruleset were unchanged.
- `make build-all` and mapped root `make test-abuse` passed on `ea60464`; unprivileged abuse fails by design on root-only AB-20 skips. `make check` passed on `4ed4b45`; Linux race passed on that commit (53 packages ok, exit 0). Earlier race run on `c40ad94` passed (53 packages ok).
- Required operator tunnel run remains outstanding pending hostname/route confirmation. ADR-147 defers origin mTLS/SG-17 to Phase 5 and hidden TTY prompt/PG-33 to Phase 4. PG-41 (BUSY exit code) remains open. Phase 1 exit is not established; the owner accepts exit.

Evidence: [rounds 41 to 57 record](records/2026-12-08-P1-rounds41-57-adr141-148-and-lab.md).

## 2026-12-07: Rounds 36 to 40, hardening and audits

- Controller serve limits, runtime exit and control-attempt events, equal re-apply keeps live peers, audits (logs, goroutines, context, read bounds), fuzz seeds and abuse tests. Gate green on the lab VM. S6 still loses one probe; S5, S8 and the tunnel run are not done; backup is blocked on owner decisions.

Evidence: [rounds 36 to 40 record](records/2026-12-07-P1-rounds36-40-hardening-and-audits.md).

## 2026-12-06: First overlay lab run

- The real `zedhubd` and controller enroll three nodes, deliver the netmap and pass an IPv4 and IPv6 WireGuard ping in the lab (S1 to S3). Three defects found by the run were fixed. S4 to S8 are not passing yet. ADR-113 and P1-15 recorded.

Evidence: [round 29 record](records/2026-12-06-P1-round29-overlay-s1-s3.md).

## 2026-12-06: zedhubd process bootstrap

- Added the agent lock, bootstrap composition, Linux host constructors, `zedhubd` flags and exit codes, a systemd unit and process-level abuse tests (ADR-111, ADR-112). Nothing has run end to end yet.

Evidence: [round 28 record](records/2026-12-06-P1-round28-zedhubd-bootstrap.md).

## 2026-12-06: Enrollment preparer and bootstrap parts

- Added the enrollment preparer, `interfaceName`, network-aware `up`, `NOT_CONNECTED`, the close-only filter seam and a receiver check that refuses an older history epoch. `zedhubd` still cannot start an overlay (PG-38 open).

Evidence: [round 27 record](records/2026-12-06-P1-round27-bootstrap-wiring-parts.md).

## 2026-12-04: Bootstrap seams (P1-02 to P1-12)

- Added the echo header check in the packet filter, agent enrollment and pending enrollment state (ADR-105), accessors for peers, barrier state and handshakes, a managed up and down seam and a ping adapter. `zedhubd` still cannot start an overlay. ADR-104 to ADR-110 recorded; new gaps PG-38 and PG-39.

Evidence: [round 25 record](records/2026-12-04-P1-round25-bootstrap-seams.md).

## 2026-12-04: Daemon bootstrap parts (P1-05 to P1-13)

- Added node key handoff, the identity state file (ADR-101), the CA bundle loader (ADR-102), a lifecycle handler, ADR-099 status and ping payloads, the nftables version gate (ADR-100) and netmap poll recovery (ADR-103). Fixed agent reconnect, controller serve and daemon composition defects. `zedhubd` still cannot start an overlay. New gap PG-37.

Evidence: [round 24 record](records/2026-12-04-P1-round24-bootstrap-parts.md).

## 2026-12-04: Wiring and review round (P1-01 to P1-13)

- Fixed: expired-key enrollment replay, authentication deadline coverage, ADR-093 proxy format, nftables script injection through an IPv6 zone, and WireGuard route verification that could never pass on a real kernel.
- Added WireGuard backend packet tests and partial daemon composition. `zedhubd` still cannot start an overlay. New gaps PG-35 and PG-36.

Evidence: [round 23 record](records/2026-12-04-P1-round23-wiring-review.md).

## 2026-12-03: Agent runtime, local socket and CLI, partial (P1-08 to P1-12)

- Netmap and admission fixes, nftables packet tests, and first agent config, runtime, ping, local socket and CLI packages. `zedhubd` is not wired. P1-08 to P1-12 are WIP.
- Open defect in P1-06: the proxy file parser does not follow ADR-093. New gaps PG-32 to PG-34.

Evidence: [rounds 21 and 22 record](records/2026-12-03-P1-rounds21-22-agent-socket-cli.md).

## 2026-12-03: Exact filter read-back and unique node names (ADR-096)

- The nftables read-back check now rejects any ruleset that differs from the plan. Node names are unique per network. P1-08 and P1-09 stay WIP.

Evidence: [round 20 record](records/2026-12-03-P1-round20-readback-and-node-names.md).

## 2026-12-03: Netmap delivery and peer admission, partial (P1-08, P1-09)

- Both cards are WIP; the nftables read-back verification is not complete.

Evidence: [round 19 record](records/2026-12-03-P1-round19-netmap-and-admission-partial.md).

## 2026-12-03: Enrollment and machine-key authentication (P1-05, P1-07); ADR-088 to ADR-094

- Pre-auth keys, atomic enrollment and challenge authentication; both cards in REVIEW. A transport shutdown race was fixed.

Evidence: [round 18 record](records/2026-12-03-P1-round18-enrollment-and-challenge.md).

## 2026-12-03: Admin CLI, address allocation and control transport (P1-03, P1-04, P1-06)

- Owner decisions ADR-075 to ADR-087. Generated protocol code is committed and built with pinned local generators.
- Host admin CLI, IP allocation and the bounded TLS 1.3 control transport; all three cards in REVIEW.

Evidence: [round 17 record](records/2026-12-03-P1-round17-admin-ipam-control-transport.md).

## 2026-12-03: ADR-071 to ADR-074; bootstrap state and pre-auth key form

- Migration 2 adds the one-time `installation` state; `internal/preauthkey` implements the ADR-072 key form.

Evidence: [round 16 record](records/2026-12-03-P1-round16-bootstrap-state-and-preauth-form.md).

## 2026-12-03: First Phase 1 code (P1-01, P1-02) and the P1 control contract

- P1-01 SQLite repository with atomic audit; P1-02 node key storage. Both in REVIEW.
- The control protocol is one bidirectional `Connect` stream (ADR-067); lifecycle numbers (ADR-068); pool and admin CLI model (ADR-069, ADR-070).

Evidence:

- [P1-01 record](records/2026-12-03-P1-01-repository.md)
- [P1-02 record](records/2026-12-03-P1-02-node-keys.md)

## 2026-12-03: Phase 0 exit accepted; Phase 1 active

- The owner accepted the Phase 0 exit (ADR-063). Evidence from the shared VM counts for the exit. CI stays deferred. P0-09 closes as the release-integrity skeleton; SG-09 and PG-06 move to the release work.
- ADR-064: releases are signed by a dedicated GitHub account. ADR-065: the issue tracker is GitHub Issues.
- ADR-054 to ADR-062 settle the P1 contracts: the challenge transcript bytes, the nftables layout and `may_initiate_echo`, the echo state bounds, restart from a fresh snapshot only, the HMAC-protected state, socket creation, the admission budgets, and the SQLite schema with `echo_grants` and canonical UUID text. They are applied to the documents and to the P1 specifications.
- The SBOM is now derived from the shipped binaries. The NAT lab exchanges raw UDP between members through two different NATs, with 34 calibration assertions.

Evidence:

- [P0-06/P0-07 lab evidence at 868c528](records/2026-12-03-P0-06-P0-07-lab-evidence-868c528.md)
- [P0 phase summary](records/2026-12-03-P0-phase-summary.md)

## 2026-12-02: Go 1.27.4, sigstore-go verification, lab interruption cleanup

- ADR-053: Go 1.27.4. golangci-lint, staticcheck, gosec and govulncheck move to builds that work with Go 1.27; the old govulncheck v1.1.4 panicked.
- P0-09: release bundles are verified offline with sigstore-go v1.4.1. The tests use a real public-good bundle with one exact issuer and subject, plus negative cases.
- P0-06: `interrupt-test.sh` passes for all three interruption stages. Each run leaves the root namespace unchanged.
- ADR-042 to ADR-051 applied to the architecture and protocol documents and to the P1-01 and P1-05 to P1-09 specifications. New P1-13 specification.
- Defect found: the SBOM lists the whole module graph (390 modules), not the shipped binaries, which link none of them. A fix is in progress.

Evidence: [P0 evidence at d74a0be](records/2026-12-02-P0-evidence-d74a0be.md).

## 2026-12-02 — P0 exit evidence at 8b35bb5; ADR-048 to ADR-052

- Negative checks, unsupported-target failures, build manifest with static-link check, proto drift self-test, lab artifacts and preflight, release SBOM/manifest/reproducible checks: all recorded at commit 8b35bb5 on the lab VM.
- `.gitattributes` pins LF; Windows archives had broken every bash entry point with CRLF.
- `LICENSE` (Apache-2.0, ADR-022) added.
- ADR-048 (PG-08), ADR-049 (SG-17 mTLS origin), ADR-050 (PG-11 egress), ADR-051 (PG-09 netmap wire contract), ADR-052 (sigstore-go for release verification).
- P1 specifications P1-06, P1-10, P1-11, P1-12.

Evidence: [P0 exit evidence record](records/2026-12-02-P0-exit-evidence-8b35bb5.md).

## 2026-12-02 — Lab host evidence, owner decisions ADR-035 to ADR-041, rename to Zedhub

- **Rename (ADR-041):** the project is Zedhub; module `github.com/zed378/zedhub`, binaries `zedhubd`, `zedhub-controller`, `zedhub-relay`, `zedhub`, protobuf package `zedhub.control.v1`. Entries below keep the old name.
- **Owner decisions:** ADR-035 (P1 bootstrap by host OS administrator, PG-01), ADR-036 (embedded Goose migrations, PG-12), ADR-037 (encrypted volume and separately encrypted backups, SG-05), ADR-038 (owner-only key files on Linux, SG-10), ADR-039 (shared controller endpoint and relay ports, PG-07), ADR-040 (volatile challenge attempt ledger, SG-02).
- **P0-02, P0-03, P0-04 (DONE):** every `make` entry point exits 0 on the Linux lab VM; `buf breaking` self-test; AB-21 found and fixed a scanner false positive on redacted output.
- **P0-06, P0-07 (REVIEW):** the NAT lab asserts mapping and filtering for every profile (14 assertions); the bind conflict and the background-process kill defect are fixed. PG-24 details await the owner.
- **P1 specifications:** P1-04, P1-05, P1-08, P1-09 written with open items kept under their gap IDs.

Evidence: [lab host evidence record](records/2026-12-02-P0-02-to-P0-07-lab-host-evidence.md).

## 2026-12-02 — Owner answers to Q-01 to Q-13

- Owner answered Q-01 to Q-11 and Q-13; Q-12 partly (GitHub, no CI for now; tracker open). PG-02 (RBAC table) and the REST conventions accepted.
- ADR-004 and ADR-018 Accepted. New ADR-021 (controller behind Cloudflare Tunnel, relay on its own VPS), ADR-022 (Apache-2.0), ADR-023 (cosign keyless), ADR-024 (no HA for 1.0), ADR-025 (no CI for now), ADR-026 (RBAC and REST conventions).
- P5-01 and P5-02 DROPPED; P0-09 no longer waits on Q-13; P0-08 deferred. New security gap SG-17 (Cloudflare terminates TLS on the control path).

Evidence: [owner answers record](records/2026-12-02-DOC-owner-answers.md).

## 2026-12-02 — Phase 0 Foundation scaffolding (P0-01 to P0-04) and specs (P0-06, P0-09)

- **P0-05 (DONE):** Applied ADR-033 (`amd64`/`arm64` defaults for Windows/macOS) in `scripts/build-all.sh` and `docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md`; verified 28-target cross-compilation in PowerShell and `make build-all` (exit 0) on Linux VM `zed-research` (`7.0.0-38-generic`, `go1.26.9`, snapshot `d8a886a`). Compilation proves no runtime support.
- **Round 3 docs:** Applied ADR-027 (`docs/TESTING/01-NAT-LAB.md`, `MEMORY/specs/P0-06-nat-lab-topology.md`), ADR-028 (`docs/DEVOPS/01-CI-CD-AND-RELEASE.md`, `P5-08`), ADR-029/030/031 (`02-NETWORK-ACL-POLICY.md`, `01-NETMAP.md`, `07-ADDRESSING-AND-ROUTING.md`), and ADR-032/034 (`09-ENROLLMENT-AND-NODE-LIFECYCLE.md`, `00-IDENTITY-AND-SESSIONS.md`, `00-CONTROL-PROTOCOL.md`).
- **P0-01 (DONE):** Created `go.mod` (`github.com/zerohub/zerohub`, Go `1.26.5`), `.gitignore`, `internal/version`, `cmd/{zerohub-controller,zerohub-relay,zerohubd,zerohub}`, `internal/{controller,relay,agent,cli}`, `pkg/README.md`, `console/README.md`, `deploy/README.md`, and `test/lab/README.md`. Verified `go test -count=1 ./...` (28 passed), `go vet ./...`, and `go build ./cmd/...`.
- **P0-02 (REVIEW):** Created `Makefile` and `scripts/{setup,check,test-abuse,build-all}.sh`, `scripts/check.ps1`; verified Bash/PowerShell syntax and failure propagation. GNU `make` and `.tools/bin` pinned tools are not yet installed on this host.
- **P0-03 (REVIEW):** Created `.gitleaks.toml`, `internal/diag/redact.go`, `internal/diag/redact_test.go` (AB-21 harness), and `test/fixtures/{README.md,synthetic.json}`; `go test` and `go vet` pass for `./internal/diag`, `gitleaks` CLI not installed locally.
- **P0-04 (REVIEW):** Created `MEMORY/specs/P0-04-protobuf-generation.md` (22 sections), `proto/{buf.yaml,buf.gen.yaml}`, `proto/zerohub/control/v1/control.proto`, and `scripts/proto-check.{sh,ps1}`; `buf` execution pending `.tools/bin` install.
- **Backlog & specs:** Registered `PG-30` in `TASKS/BACKLOG.md` (Windows/macOS architecture matrix for `P0-05` / `Q-09`) and drafted `MEMORY/specs/P0-06-nat-lab-topology.md` (`PG-24`) and `MEMORY/specs/P0-09-release-signing-skeleton.md` (`Q-13`, `SG-09`). `P0-05` through `P0-09` are `BLOCKED` on open owner/gap decisions.

Evidence: [P0-01](records/2026-12-02-P0-01-repository-skeletons.md), [P0-02](records/2026-12-02-P0-02-local-dev-commands.md), [P0-03](records/2026-12-02-P0-03-secret-hygiene.md), [P0-04](records/2026-12-02-P0-04-protobuf-checks.md).

## 2026-12-02 — Baseline specification

- First version of the full specification: `docs/` (plan, architecture, protocol, API, database, security, authorization, observability, console, DevOps, engineering, testing, performance), `TASKS/` (66 cards in six phases, progress board, backlog), `MEMORY/` (ADR-001 to ADR-020, templates), `README.md`, `AGENTS.md`.
- ADR-004, ADR-018 and ADR-019 are Proposed; the rest are Accepted (specification).
- Open for the owner: Q-01 to Q-13, PG-01 to PG-29, SG-01 to SG-16. The RBAC permission table is a proposed default (PG-02).
- No implementation, test run, deployment, or measurement.

Evidence: [baseline change record](records/2026-12-02-DOC-baseline-specification.md).

## 2026-12-07 — Rounds 30 to 33

- History epoch counter (ADR-114), `up --controller` (ADR-113), `up --abandon-pending` (ADR-117), ping selector (ADR-116), teardown containment, tunnel test tooling. ADR-112 to ADR-119.
- Local gates green on the lab VM; overlay lab S4 to S8 and the real tunnel test not yet established.

Evidence: [round 30 to 33 record](records/2026-12-07-P1-rounds30-33-epoch-controller-abandon.md).

## 2026-12-07 — Rounds 34 and 35

- ADR-106 close-only call wired (U199), `up --abandon-pending` through the daemon (U201), documentation reconciliation (A55), controller event logger library (A56, not wired into live `serve`).
- Overlay lab S1 to S4(e1) pass; S4(e2) open; S5, S6, S8 not run; real tunnel test not run.

Evidence: [round 34 and 35 record](records/2026-12-07-P1-rounds34-35-version-refusal-abandon-lab.md).

## 2026-12-07: Rounds 36 and 37, and round 38 lab findings

- A58 reconciled ADR-120 through ADR-138 across 25 `docs/` files and `TASKS/BACKLOG.md`. U216 authored `MEMORY/specs/P1-01b-backup-restore.md` (needs owner decision on section 22 contracts; no implementation or restore drill).
- U203 wired `serve.Run` and `EventLogger` into `admin.runServe` for live `zedhub-controller serve` logs. U215 added `64 KiB` cert, CA, and companion-key file limits (ADR-121) and removed the forwarded-header source-attribution branch. U208 tightened `history_epoch` `MaxUint32` base exhaustion and added WAL hard-kill durability tests.
- U212 raised netlink dump ceilings to `256 KiB` and `16,384` headers (`initial value`, ADR-120). U213 added sanitized apply cancellation causes (`ErrCause*`). U214 added `FuzzLocalUpEnvelope` and `FuzzStreamObservation`, passing 30 s offline runs on all 11 runnable native Go fuzz targets (`FuzzAgentEventFields` is Linux-only and not yet run).
- U219 fixed `zedhub up` text output to preserve exit `5` for inactive nodes. U221 fixed active-session controller-only override checks in `internal/agent/runtime/managed.go`. R36 and R37 units also added `test/abuse` and admin surface tests (`U202`, `U204` to `U206`, `U210`, `U211`, `U220`), with Linux `-race` and root/ordinary-user validation pending. `runtime.Config.ExitObserver` and `EventLogger.RuntimeExit` (`runtime_exit`) were added without tests.
- Shared lab VM overlay runs: S1 to S4 (`S4(a)` through `S4(e3)`, including `S4(c)` and `S4(e2)`) pass once scripts wait for the installation barrier to finish. S6 failed on a script assumption (an ungranted node holds an older policy revision until the fresh snapshot) and is being rerun (`s6.sh` updated). S5 and S8 have not run; S7 stays `pending` in `result.txt` and in process only (ADR-115); real Cloudflare Tunnel testing (`test/lab/tunnel/`, ADR-119) has not run.

Evidence: commits `9b3ca4d` and `b4d2b0f`; `.codex-runs/R36/` and `.codex-runs/R37/` reports (no R36/R37 Linux `-race` full suite recorded yet).
