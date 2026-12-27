# Phase 2 exit checklist

**Closed: the Phase 2 exit was accepted on 2026-12-27 by delegation of the owner (ADR-194); open rest work is in PG-53. The table shows the review state at that decision.**

Sources: [Phase 2 cards](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md), [AC-09 to AC-12](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), [roadmap](../../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md), [global DoD](../../TASKS/00-TASK-CONVENTIONS.md), [round 70](2026-12-22-P2-01-P2-04-round70-stun-and-relay-token-parts.md) to [round 80](2026-12-27-P2-10-round80-netcheck.md), [abuse map](P2-ab-coverage.md), [decisions](../DECISIONS.md), [backlog](../../TASKS/BACKLOG.md), and [lab list](../../test/lab/README.md).

States: `evidence recorded` (a round record names a passing run), `partial` (some checks passed or a record is incomplete), `missing` (no passing run recorded).

## Obligation table

| Item | Obligation | Evidence | State |
|---|---|---|---|
| AC-09 | Every ordered lab NAT pair connects; direct except symmetric with symmetric, port-restricted or CGNAT (ADR-184) | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md): 25 of 25 pairs, 20 direct and 5 relay | `evidence recorded` |
| AC-09 | Relay works from first packet; working direct path replaces relay | [relay.sh](../../test/lab/relay.sh) ([round 76](2026-12-23-P2-03-P2-06-round76-agent-paths.md): 30 ms first answer); [upgrade.sh](../../test/lab/upgrade.sh) ([round 77](2026-12-23-P2-07-round77-direct-paths.md): 6.3 to 7.2 s, 0 lost pings; rerun in rounds 78 to 80) | `evidence recorded` |
| AC-09 | Direct setup compared with ADR-126 target (`<= 10 s` p95) | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md): p95 7.2 s over 20 pairs | `evidence recorded` |
| AC-10 | TCP/TLS relay on 443 forwards ciphertext by destination node key; UDP 3479 deferred (ADR-168) | [relay.sh](../../test/lab/relay.sh) ([round 76](2026-12-23-P2-03-P2-06-round76-agent-paths.md) to [round 80](2026-12-27-P2-10-round80-netcheck.md)); [round 74](2026-12-23-P2-02-P2-05-round74-disco-and-relay.md) | `evidence recorded` |
| AC-10 | Missing, invalid and expired relay tokens fail closed (AB-08) | [round 74](2026-12-23-P2-02-P2-05-round74-disco-and-relay.md), [round 76](2026-12-23-P2-03-P2-06-round76-agent-paths.md), [round 79](2026-12-23-P2-09-round79-roaming.md); tests mapped in [P2-ab-coverage.md](P2-ab-coverage.md) | `evidence recorded` |
| AC-10 | Framing and HTTP CONNECT proxy assumptions exercised in the lab | Unit/abuse coverage noted in [round 75](2026-12-23-P2-03-P2-06-round75-path-building-blocks.md) and [P2-ab-coverage.md](P2-ab-coverage.md) (`TestAB10_ControlTransport_HTTPConnectRejectsTLSInspectionAndFallback`); no live proxy lab run | `partial` |
| AC-11 | Node survives Linux lab address or router change within 15 s / 45 s (ADR-189) | [roam.sh](../../test/lab/roam.sh) passed twice on `fa9974a` ([round 79](2026-12-23-P2-09-round79-roaming.md): 0.0 to 1.9 s any path, 1.3 to 8.9 s direct) | `evidence recorded` |
| AC-11 | Roaming while controller is down | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md): direct 2.5 s to 11.9 s after the restart (3 runs) with ADR-192. No traffic to a moved node until the controller is back (ADR-190, accepted) | `evidence recorded` |
| AC-11 | UPnP-IGD, NAT-PMP and PCP attempted against fixtures without being required | [portmap.sh](../../test/lab/portmap.sh) ([round 78](2026-12-23-P2-08-round78-router-port-mappings.md); rerun in rounds 79 and 80) | `evidence recorded` |
| AC-11 | `zedhub netcheck` assertions on final commit | [round 80](2026-12-27-P2-10-round80-netcheck.md) and [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md) | `evidence recorded` |
| AC-12 | Relay loss exposes no plaintext, selects alternative or fails closed (AB-08, AB-10) | [relay.sh](../../test/lab/relay.sh) ([round 76](2026-12-23-P2-03-P2-06-round76-agent-paths.md): 17.2 s failover, total-loss fail-closed; rerun in rounds 77 to 80); [upgrade.sh](../../test/lab/upgrade.sh) | `evidence recorded` |
| AC-12 | Diagnostics disclose metadata limits without logging contents or secrets (AB-09, AB-21) | Log and capture scans in rounds 76 to 81; `TestAB09_WG_ChangedRelayPacketIsDropped` passed in [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md). The relay has no metrics yet (P4-08) | `evidence recorded` |
| P2-01 | STUN codec, all 5 lab NAT profiles including CGNAT, deterministic timeout | [stun.sh](../../test/lab/stun.sh) run `202612220932173819968` ([round 70](2026-12-22-P2-01-P2-04-round70-stun-and-relay-token-parts.md)) and [round 76](2026-12-23-P2-03-P2-06-round76-agent-paths.md) | `evidence recorded` |
| P2-01 | Agent-wired STUN against real relay map; timed fuzz run | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md): `netcheck.sh`, `stun.sh` and 60 s of fuzzing for each STUN parser | `evidence recorded` |
| P2-02 | Encrypted disco probes (ADR-172), forged/blocked checks (AB-06, AB-07, AB-10) | [disco.sh](../../test/lab/disco.sh) ([round 74](2026-12-23-P2-02-P2-05-round74-disco-and-relay.md); rerun in rounds 76, 78, 79, 80); [disco_key_test.go](../../internal/controller/store/sqlite/disco_key_test.go) | `evidence recorded` |
| P2-02 | Key distribution, restart with captured probe, running-tunnel probe items; longer fuzz run | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md): `candidates.sh`, `upgrade.sh` and `roam.sh` run `zedhubd` with a controller; 60 s of fuzzing for each disco parser | `evidence recorded` |
| P2-03 | Authorized candidate exchange, bounds, sink test, 45 unordered `ZHD1` pairs, no port spraying (AB-06, AB-07, AB-12) | [candidates.sh](../../test/lab/candidates.sh) ([round 76](2026-12-23-P2-03-P2-06-round76-agent-paths.md) to [round 80](2026-12-27-P2-10-round80-netcheck.md)); [prober_test.go](../../internal/agent/prober/prober_test.go); [candidateaddr_test.go](../../internal/candidateaddr/candidateaddr_test.go); [paths_test.go](../../internal/controller/netmap/paths_test.go) | `evidence recorded` |
| P2-03 | Restart `candidate_publish` log check and timed fuzz runs | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md): step 4 passed for 10 of 10 members; 60 s of fuzzing | `evidence recorded` |
| P2-04 | Token signing, verification, rotation, atomic audited relay map, protocol 1.1, feed (AB-08, AB-21) | [round 70](2026-12-22-P2-01-P2-04-round70-stun-and-relay-token-parts.md), [round 71](2026-12-22-P2-04-round71-controller-wiring.md), [round 72](2026-12-22-P2-04-round72-agent-protocol-11.md) (`TestAB10_ProtocolChangeAcrossRestartKeepsPersistedPolicy`), [round 73](2026-12-22-P2-01-P2-04-round73-discovery-wiring.md) | `evidence recorded` |
| P2-04 | `retire --force-no-signing` overlap behavior | [round 71](2026-12-22-P2-04-round71-controller-wiring.md) to [round 73](2026-12-22-P2-01-P2-04-round73-discovery-wiring.md) note an older key still signs until its 10-minute overlap ends | `partial` |
| P2-05 | TCP/TLS forwarding, machine-key TLS proof (ADR-176), revocation, bounds, no UDP 3479 (AB-08, AB-09, AB-10) | [round 74](2026-12-23-P2-02-P2-05-round74-disco-and-relay.md) (`TestRelayForward_CompromisedKeyEndsPair`); [relay.sh](../../test/lab/relay.sh) ([round 76](2026-12-23-P2-03-P2-06-round76-agent-paths.md) to [round 80](2026-12-27-P2-10-round80-netcheck.md)) | `evidence recorded` |
| P2-05 | Longer relay parser fuzz runs; co-hosted TCP 443 and live proxy test | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md): 60 s of fuzzing for each relay parser. No lab run through an HTTP proxy or with a relay beside the controller on one host | `partial` |
| P2-06 | Home relay selection, relay-first delivery, failover, total-loss fail-closed (AB-08, AB-09, AB-10) | [relay.sh](../../test/lab/relay.sh) ([round 76](2026-12-23-P2-03-P2-06-round76-agent-paths.md): 30 ms first answer, 17.2 s failover; rerun in rounds 77 to 80) | `evidence recorded` |
| P2-06 | Relay metrics and pair-absence sub-checks in `relay.sh` | [round 76](2026-12-23-P2-03-P2-06-round76-agent-paths.md) to [round 80](2026-12-27-P2-10-round80-netcheck.md) report two `SKIP` checks (no relay metrics or pair list exposed) | `missing` |
| P2-07 | Relay-to-direct upgrade, forged-path refusal, fallback, 30 s wait, no-path fail-closed (AB-03, AB-06, AB-07, AB-10) | [upgrade.sh](../../test/lab/upgrade.sh) ([round 77](2026-12-23-P2-07-round77-direct-paths.md); rerun in rounds 78 to 80); [roaming_test.go](../../internal/agent/wg/roaming_test.go) | `evidence recorded` |
| P2-07 | Direct fallback timing vs ADR-127 10 s value | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md): 10.3 s to 10.8 s, target 12 s (ADR-193) | `evidence recorded` |
| P2-07 | Switch between two direct paths on the wire | [round 77](2026-12-23-P2-07-round77-direct-paths.md): unit tests only | `missing` |
| P2-08 | PCP, NAT-PMP and UPnP-IGD against `portmapd`, refusal fallback, renewal, delete on stop, old-flow rule (ADR-188) | [portmap.sh](../../test/lab/portmap.sh) ([round 78](2026-12-23-P2-08-round78-router-port-mappings.md); rerun in rounds 79 and 80) | `evidence recorded` |
| P2-08 | Fuzz run on final `portmap` code | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md): 60 s for each target | `evidence recorded` |
| P2-09 | Linux address/router change, remove/return, stream replacement (ADR-190), relay-only peer unaffected | [roam.sh](../../test/lab/roam.sh) passed twice on `fa9974a` ([round 79](2026-12-23-P2-09-round79-roaming.md)) | `evidence recorded` |
| P2-09 | Move during controller outage; direct path recovery | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md): see AC-11 | `evidence recorded` |
| P2-10 | `netcheck`, `status`, `ping` labels, UDP-blocked termination, AB-07/09/20/21 | [round 80](2026-12-27-P2-10-round80-netcheck.md) and [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md) | `evidence recorded` |
| P2-11 | Ordered 25-pair NAT matrix | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md) | `evidence recorded` |
| P2-11 | Performance, relay overhead and TCP-only run | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md) | `evidence recorded` |
| P2-11 | Controller capacity and fan-out run | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md) | `evidence recorded` |
| P2-11 | Late direct path after controller outage (ADR-192) | ADR-192 accepted; [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md) | `evidence recorded` |
| P2-11 | AB-06 to AB-10 and P1 regressions on final commit; parser limit/fuzz list | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md); [abuse map](P2-ab-coverage.md) | `evidence recorded` |
| P2-12 | Exit review of commit, matrix, timings, regressions and owner acceptance | ADR-194 | `evidence recorded` |
| Roadmap | P2 gate: all lab pairs connect, direct except ADR-184, roaming target, P2 abuse tests | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md) | `evidence recorded` |
| Global DoD | Local checks (DoD 11, ADR-025), contracts/docs (DoD 3), diagnostics (DoD 10), labelled numbers (DoD 12), record sync (DoD 13 to 14) | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md): `make check` with `buf breaking`; targets in ADR-193 | `evidence recorded` |
| Global DoD | Atomic audit (DoD 4), secret handling, private keys on node, AllowedIPs (DoD 5 to 7) | [round 81](2026-12-27-P2-11-round81-matrix-and-measurements.md): full test suite and gitleaks on the final commit | `evidence recorded` |

## What the evidence does not show

- Real networks, real ISPs and real NATs outside the Linux nftables lab: [round 76](2026-12-23-P2-03-P2-06-round76-agent-paths.md) to [round 80](2026-12-27-P2-10-round80-netcheck.md), ADR-027, ADR-184.
- Real routers (only `portmapd` answered), IPv6 firewall openings and chained-NAT port mappings: [round 78](2026-12-23-P2-08-round78-router-port-mappings.md), ADR-187.
- Windows and macOS runtime behavior, gateway lookup for port mappings, roaming and `netcheck` clients (Phase 4): [round 78](2026-12-23-P2-08-round78-router-port-mappings.md), [round 79](2026-12-23-P2-09-round79-roaming.md), [round 80](2026-12-27-P2-10-round80-netcheck.md), ADR-187, ADR-189.
- Relay over UDP port 3479: deferred to PG-50 by ADR-168.
- Linux kernel WireGuard backend and path switching on it: Phase 1/2 use `wireguard-go` only ([round 77](2026-12-23-P2-07-round77-direct-paths.md), ADR-118).
- Switching between two direct paths on the wire: unit tests only ([round 77](2026-12-23-P2-07-round77-direct-paths.md)).
- Relay metrics and pair-absence inspection during `relay.sh`: skipped in [round 76](2026-12-23-P2-03-P2-06-round76-agent-paths.md) to [round 80](2026-12-27-P2-10-round80-netcheck.md).
- Suspend and resume, IPv6 roaming moves, IPv6 reachability outside the lab, and many nodes roaming together: [round 79](2026-12-23-P2-09-round79-roaming.md), [round 80](2026-12-27-P2-10-round80-netcheck.md).
- HTTP CONNECT proxy or TLS-inspection appliance in a live NAT lab run, and co-hosted controller/relay on TCP 443: no lab record covers them (PG-07, PG-11).
- Gain of ADR-188 learned addresses for symmetric NATs without a port mapping: [round 78](2026-12-23-P2-08-round78-router-port-mappings.md).
- Live lab run of S7 (lease expiry and clock skew): in-process only on the shared VM (ADR-115, ADR-163, PG-49).
- Relay session behavior after a controller outage longer than 5 minutes: new sessions fail closed until the controller returns (ADR-165, ADR-190).
- Production deployment, domain, certificates, relay fleet, origin mTLS (SG-17, ADR-147), and protection against a compromised controller (Proposed ADR-019): [backlog](../../TASKS/BACKLOG.md), ADR-021, ADR-163.
- That a relay operator does not retain metadata (source address, IDs in tokens, pairings, packet sizes and times): [P2-ab-coverage.md](P2-ab-coverage.md), AB-09.
- CI execution: no CI exists (ADR-025).

## Open backlog entries naming Phase 2 cards

None of them blocks the exit.

| Entry | Rest work | Where |
|---|---|---|
| PG-05 | Agent memory, larger scales | P5-06 |
| PG-07, PG-11 | A live run through an HTTP proxy; firewall and certificate tables | Deployment work, before release |
| PG-14, SG-13 | More kernels; protocols other than ICMP echo | P3-07, P4 |
| PG-19 | Longer fuzz campaigns | P5-05 |
| PG-50 | Relay over UDP | After Phase 2 (ADR-168) |
| SG-10 | Disco key rotation; key storage on Windows and macOS | P3-08, P4 |
| SG-04, SG-11 | None; the AB-06 to AB-08 tests passed in round 81 | Closed by P2-11 |
| P2-04 | A forced retirement leaves the old signing key in use until its overlap of 10 minutes ends | P3 or later |
| P2-06, P2-07 | Relay metrics and pair list; a switch between two direct paths on the wire | P4-08, P5-06 |

## Contradictions between documents

The contradictions found while this list was written are corrected in round 81. `docs/PLAN/` still has old pointers (NFR-01, NFR-03, NFR-05, NFR-23, and the gap numbers in AC-10 and AC-11). Changing the plan is a separate decision.
