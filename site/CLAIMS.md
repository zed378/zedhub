# Claims of the landing page

Every statement on the page has an entry here, and `data-claim` in the HTML names it.
The tests refuse an unknown ID and every claim that is not `NOW` (ADR-224).

- `NOW` may appear. A limit marked "required" is in the same section as its claim.
- `RELEASE` may appear only after the named event.
- `NEVER` stays out.

A change that makes a `NOW` claim false updates this table and both pages in the same change.
"Round n" means the record of that round in [`MEMORY/records`](../MEMORY/records/).

The documentation pages have no IDs. Each names its source document, and `go test ./site` checks commands, options, settings and routes against the code. The words that are `NEVER` here stay out of them too.

| ID | Statement | Evidence | Status |
|---|---|---|---|
| C-01 | WireGuard encrypts traffic between devices | `docs/ARCHITECTURE/00`; AC-06 lab runs, `MEMORY/records/2026-12-27-P2-11-round81-matrix-and-measurements.md` | NOW |
| C-02 | You host the controller and relay; no hosted Zedhub service exists | `docs/PLAN/01` (exclusions), ADR-021 | NOW |
| C-03 | Linux devices behind NAT connect directly or through a relay | Round 81 record | NOW, with "in a lab" |
| C-04 | Traffic starts on the relay and moves to a direct path when one works | Rounds 76, 77 and 81 | NOW, with "in a lab" |
| C-05 | All 25 ordered NAT pairs connected: 20 direct, 5 by relay | Round 81; `test/lab/matrix.sh`; ADR-184 | NOW, with date, commit and "one Linux VM" |
| C-06 | Time to the direct path: 7.2 s at p95 over 20 pairs; target 10 s | Round 81; ADR-126 | NOW, as "measured in the lab" next to the target |
| C-07 | The relay cannot read the content | `MEMORY/records/P2-ab-coverage.md`, AB-09; `test/lab/relay.sh` step 6 | NOW |
| C-08 | The relay operator sees addresses, sizes, times and device pairs | Same file, AB-09 | NOW, required next to C-07 |
| C-09 | Private keys stay on the device that made them | `TestAB21_PrivateKeysStayOnTheNode`; Phase 3 evidence, AC-16 | NOW |
| C-10 | A device reaches nothing until a rule allows it; the receiver checks every packet | Phase 3 evidence, AC-15; ADR-204 | NOW, Linux |
| C-11 | The controller tells a device only about devices that share a rule with it | AC-15; ADR-029 (a one-way rule shows both ends to each other) | NOW |
| C-12 | Rules cover ping, TCP and UDP | Round 86 record | NOW, Linux |
| C-13 | Devices find each other by name | Rounds 90 and 91, ADR-209; `systemd-resolved` tested in containers, not on a real host (PG-56) | NOW, Linux lab, optional feature |
| C-14 | Subnet routes and exit nodes work after an administrator approves them | Rounds 95 and 97, ADR-214, ADR-216 | NOW, Linux lab |
| C-15 | An exit node can read what applications do not encrypt | Round 97 limits | NOW, required with C-14 |
| C-16 | The console covers every management function of the API | Round 98 record, `contract.test.ts` | NOW |
| C-17 | Automated browser tests check the console; no screen reader or released browser was used | Round 98; PG-59 | NOW, required with C-16 |
| C-18 | The Windows agent passed one run on one Windows 11 virtual machine; Windows 10 is not tested | Round 117 record, W-01 to W-08 | NOW |
| C-19 | The macOS agent is written but has never run on a Mac | Round 107 record, M-01 to M-10 open | NOW |
| C-20 | No release or download exists | GitHub and P5-08 TODO | NOW |
| C-21 | Not used in production | `AGENTS.md`, `TASKS/PROGRESS.md` | NOW |
| C-22 | The controller decides membership; whoever takes it over can add a device | AB-24; `docs/SECURITY/00` section 5 | NOW, required |
| C-23 | A service that ends TLS in front of the controller can read and change control traffic and read console passwords | ADR-034 | NOW, required |
| C-24 | Apache-2.0 | `LICENSE`, ADR-022 | NOW |
| C-25 | Devices need no public address or port forwarding, but every device must reach the controller and one relay | `docs/PLAN/01`; labs | NOW, both halves together |
| C-26 | No outside security review yet; one is planned before 1.0 | P5-07 TODO | NOW |
| C-27 | `zedhub netcheck` measures what a device can reach | Round 80 record | NOW, Linux |
| C-28 | No phone apps, no Ethernet bridging, no compatibility with clients of other VPN products | `docs/PLAN/01` (excluded capabilities) | NOW |
| C-29 | A network lock is proposed, not built | ADR-019 is Proposed | NOW, only with both words |
| C-30 | Install from deb, rpm, tarball or image | P4-09 in progress, ADR-222 (test artifacts are no releases) | RELEASE: P5-08 and first signed release |
| C-31 | Runs on Windows / macOS | W-01 to W-08 / M-01 to M-10 | RELEASE: those runs pass and a release ships |
| C-32 | Signed, reproducible downloads with a verifying updater | ADR-023, ADR-132, SG-09 open | RELEASE: P5-08. `zedhubd --update` exists and refuses every source until a signer is set. Tested with systemd in containers, with a synthetic signer |
| C-33 | Encrypted backup and a restore that was tested in containers | Round 117 record, `pair.sh restore` | NOW. "Tested" without "in containers" only after a drill on a real host |
| C-34 | Reviewed by an outside party | P5-07 TODO | RELEASE: report exists and may be cited |
| C-35 | Packages and images that you build yourself were installed in amd64 containers of Debian 13, Ubuntu 26.04 and Fedora 43 | Rounds 110 to 112; not on ARM, not on a real host | NOW, with these limits |
| C-36 | Devices look for a path with their own addresses, the address that the relay sees, and a port from the router | Rounds 76 to 78, ADR-188 | NOW, Linux lab |
| C-37 | A lost direct path goes back to the relay; without any path the connection fails and never continues in plain text | Rounds 77, 79 and 81, ADR-185; hard rule 3 of `AGENTS.md` | NOW, Linux lab |
| C-38 | Devices need Linux with systemd and nftables 1.1.3 or 1.1.6; the relay needs a public address | Round 111, ADR-227, PG-65; `docs/ARCHITECTURE/06` | NOW |
| C-39 | Traffic moves to a second direct path that stays 20% and 5 ms faster for 5 s | Round 115, `test/lab/multipath.sh` | NOW, Linux lab |
| C-46 | A search with live traffic found no key in logs, status reports and metrics | Round 116, `test/lab/redaction.sh` | NOW, with "in the lab" |
| C-48 | A device stops when its permission ends while the controller is away, and stays closed after a restart without it | Round 123, `test/lab/lease.sh` | NOW, Linux lab; the full 24 hours were not run |
| C-47 | 200 clients that stopped reading did not hold up another one | Round 116, `TestAB05_ControlTransport_ManyStalledSubscribers` | NOW, as a test on one machine |
| C-40 | "Works behind any NAT", "always direct", "zero configuration" | Round 81 used no real routers; an HTTP proxy ran only in the lab (PG-53) | NEVER |
| C-41 | "Military-grade", "unhackable", "zero trust", certifications | None | NEVER |
| C-42 | Relay over UDP | Deferred, ADR-168 and PG-50 | NEVER until built |
| C-43 | Network lock as protection | ADR-019 is Proposed | NEVER until built; may be named as "proposed, not built" |
| C-44 | Speed or capacity against other products | No such measurement | NEVER |
| C-45 | "Runs on phones", "CI passes" | Excluded in `docs/PLAN/01`; ADR-025 | NEVER |
