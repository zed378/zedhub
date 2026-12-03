# 01 — NAT Lab

**Status:** Ready for implementation review except for the PG-24 open items listed below

This document specifies the Linux network-namespace and nftables lab required to test Zedhub traversal and relay behavior from the 2026-12-02 baseline. ADR-027 accepts explicit nftables profiles on a dedicated Linux VM; this document records that construction and the remaining PG-24 review items (ports and P2 model pairs settled in ADR-047; shared-VM P0 evidence accepted in ADR-063). The P0-06/P0-07 runner scripts live in `test/lab/`. Member nodes need no public IP, while the controller and at least one relay must remain reachable from every simulated member network.

## References

| Reference | Authority |
|---|---|
| [NAT traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md) | STUN, candidates, disco and path selection |
| [Relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md) | Authorized ciphertext forwarding |
| [Failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md) | Roaming and control/relay loss |
| [Test strategy](00-TEST-STRATEGY.md) | Phase gates and evidence format |
| [Local development](../ENGINEERING/04-LOCAL-DEVELOPMENT.md) | Planned `make test-lab` entry point |
| [Backlog](../../TASKS/BACKLOG.md) | Q-02, Q-03 and PG-24 model gap |

## Topology

```text
member A namespace -- NAT A namespace --+
                                       |
                          simulated reachable network
                          | controller | relay/STUN |
                                       |
member B namespace -- NAT B namespace --+

CGNAT case: member -- local NAT -- provider NAT -- reachable network
Reachable-peer case: member B joins reachable network directly
```

The P0-06/P0-07 runner scripts live under `test/lab/` (`run.sh`, `interrupt-test.sh`,
`negative-test.sh`, and `cmd/udpprobe`). Namespaces, veth pairs, routing and
nftables rules create isolated member and router boundaries (`zhlab-` prefixed).
The simulated reachable service namespace (`zhlab-*-svc`) needs no real public
allocation and is not a public relay. The topology must not connect test
forwarding to an unintended host interface.

In P0, `test/lab/run.sh` calibrates mapping and filtering across all five
profiles (including `symmetric` filtering and separate mapping/filtering
observations for both `cgnat` layers: `cgnat-local` port-restricted and
`cgnat-provider` restricted-cone), then performs a scoped rendezvous against
`zhlab-*-svc` and bidirectional member-to-member raw UDP delivery through both
NATs (`full-cone` <-> `port-restricted` and `symmetric` <-> `full-cone`,
including unprimed/wrong-port drops). `test/lab/negative-test.sh` checks
`ZHLAB_PREFLIGHT_ONLY=1` failure when `nft` or `ip` is absent from `PATH`, and
`test/lab/interrupt-test.sh` verifies `TERM` cleanup at three checkpoints.

## NAT behavior catalog

| Model | Approved profile construction (ADR-027) | Calibration evidence |
|---|---|---|
| Full-cone | Endpoint-independent SNAT mapping; inbound filtering permits returns independently of the contacted destination. | Same external mapping across destinations; probes from contacted and uncontacted sources are admitted. |
| Restricted-cone | Endpoint-independent SNAT mapping; inbound filtering permits a source address only after the member contacts that address. | Same mapping across destinations; an uncontacted source address is denied until contacted. |
| Port-restricted | Endpoint-independent SNAT mapping; inbound filtering permits a source address and port only after the member contacts that tuple. | Same mapping across destinations; an uncontacted source port is denied until contacted. |
| Symmetric | Destination-address-and-port-keyed SNAT map over controlled probe destinations, with restrictive return filtering. | External mapping changes with the remote tuple; an unrelated probe is denied. |
| CGNAT | Two separately configured, chained router namespaces; record each router's mapping and filtering rather than assigning one generic model. | Both translation layers and their mapping/filter behavior recorded. |

CGNAT describes deployment layering, not a unique NAT mapping algorithm.
Every CGNAT case must name its component behaviors. A test name or a generic
masquerade rule does not prove a cone or symmetric model.

ADR-027 fixes the profile construction above. Exact nftables/conntrack rules,
the numeric run-scoped port range, the supported kernel build, detailed
calibration acceptance parameters and the P2 model-pair list remain PG-24
review items. Ordinary Linux masquerading must not be labelled symmetric NAT
without demonstrating endpoint-dependent mapping.

### Calibration procedure and assertions (ADR-027)

Before any Zedhub test, open one fixed internal UDP socket and send probes to
several controlled remote IP/port tuples. Record the translated public IP and
port at each receiver. The three cone profiles must keep the same translated
mapping as the remote tuple changes; the symmetric profile must produce a
different mapping when the remote tuple changes. For CGNAT, capture the
translation at both chained routers and name the component behavior at each
layer.

Run filtering probes independently of the mapping probes: probe from the
source that was contacted, from an uncontacted source address, and from an
uncontacted source port. Assert this initial-value result matrix:

| Profile | Contacted source | Uncontacted source address | Uncontacted source port |
|---|---|---|---|
| Full-cone | Allow | Allow | Allow |
| Restricted-cone | Allow | Deny | Allow |
| Port-restricted | Allow | Deny | Deny |
| Symmetric | Allow for the contacted tuple | Deny | Deny |

Record the same allow/deny observations for each CGNAT layer. Exact probe
counts, timeout values and other acceptance thresholds remain PG-24 items
and must be approved before acceptance.

## Pair matrix and phase requirements

| Coverage | Required result | Phase |
|---|---|---|
| Different NAT models, raw UDP | Stand up member namespaces and demonstrate intended permitted UDP exchange | P0 |
| NATed member to reachable member | WireGuard traffic succeeds; restart controller without dropping established tunnel | P1 |
| Every ordered pair of catalog models | Secure connectivity through direct or authorized relay path | P2 |
| All combinations except symmetric-to-symmetric | Direct path required by the P2 exit criterion | P2 |
| Symmetric-to-symmetric | Relay path carries ciphertext; no insecure fallback | P2 |
| Roaming | Path reestablished after address/network change within labelled target | P2 |

The broad direct-path criterion is a target requiring calibration: hard-NAT
behavior depends on mapping, filtering and nested NAT conditions. PG-24 must
resolve the exact model combinations to which that criterion applies before
P2 can pass. Do not silently relax the gate or claim all real-world CGNAT
devices behave like a successful lab topology.

**Initial value proposals pending owner approval under PG-24:** allocate a
deterministic, non-overlapping UDP port range per run from an operator-
configured lab pool (the numeric bounds are still open); and use every ordered
pair of the five catalog profiles for P2, with direct paths for all pairs
except symmetric-to-symmetric, which uses the relay. The owner must approve
the numeric range and the exact treatment of the two CGNAT component profiles
before the P2 matrix is accepted.

## Test sequence

1. Allocate run-scoped namespace, interface and rule identifiers.
2. Validate topology isolation and reachable controller/relay endpoints.
3. Calibrate mapping and filtering independently of Zedhub.
4. Generate synthetic keys and enroll test members through the normal control path.
5. Observe relay availability from the first packet and authenticated candidate probes.
6. Exchange synthetic traffic and record direct or relay path selection.
7. Exercise network changes and failure cases, recording target comparisons.
8. Tear down only owned resources and verify host networking remains intact.

Raw UDP tests validate the lab's intended permitted paths; they do not
assert unsolicited inbound UDP works through every NAT. P0 does not require
Zedhub hole punching or relay implementation ahead of their phases.

## Failure and abuse scenarios

| Injection | Expected assertion | Case |
|---|---|---|
| Forged disco ping/pong | No path adoption from unauthenticated messages | AB-06 |
| Candidate naming third-party endpoint | Bounded authenticated probing; no uncontrolled reflection | AB-07 |
| Invalid/expired relay token | Relay refuses forwarding | AB-08 |
| Relay-side capture | Ciphertext and metadata boundary documented | AB-09 |
| Block direct UDP and interrupt relay | Fail closed; no plaintext or unauthenticated transport | AB-10 |
| Wrong tunnel source IP | Receiving WireGuard configuration rejects spoofed source | AB-03 |
| Controller loss | Established tunnel remains; fresh authority changes unavailable | AB-05 regression context |
| DNS/address change | New candidates and path recovery; no identity substitution | AB-06 regression context |

Also test stale candidates, idle mapping expiry, UDP blocked with TCP/TLS
relay available, relay loss, packet loss/reordering, MTU constraints and
port-mapping success/failure. Injection values and timing are labelled
initial values or targets in the approved test specification.

## Evidence and safe execution

| Record | Content |
|---|---|
| Reproduction manifest | Revision, OS image (currently Ubuntu 26.04.1 LTS), exact kernel build, nftables/conntrack versions, architecture, VM allocation and run seed |
| Model proof | Per-profile construction, mapping samples, filtering probes, routing and scoped rule summaries |
| Calibration result | Fixed-socket remote tuples, translated public IP/port observations, contacted/uncontacted source probes and expected/observed allow/deny assertions |
| Connectivity | Synthetic traffic results, selected path and recovery timing |
| Protocol | Netmap/candidate sequence observations and redacted errors |
| Security | Related AB-nn assertions, negative outcomes and bounded-resource evidence |
| Cleanup | Owned-resource inventory and teardown result |

Privileged execution belongs in a dedicated isolated Linux VM. Until P0-10, runs
use the shared owner VM (ADR-027 amendment), Ubuntu 26.04.1 LTS with kernel
7.0.0-38-generic, confined to `zhlab-` namespaces, links and tables; whether that
evidence is accepted, and the image for a dedicated VM, are decided at P0-10.
Never flush the host ruleset, reuse production keys or log test secrets.
Missing privileges produce an explicit skipped result, not a pass. Real-
network field evidence complements this reproducible lab and must state its
unmodelled conditions.
