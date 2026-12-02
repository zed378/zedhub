# 01 — NAT Lab

**Status:** Specified — needs owner decision

This document specifies the Linux network-namespace and nftables lab required to test Zerohub traversal and relay behavior from the 2026-12-02 baseline. It defines test topology, evidence and safety boundaries; no lab scripts currently exist. Member nodes need no public IP, while the controller and at least one relay must remain reachable from every simulated member network.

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

Planned scripts live under `test/lab/`. Namespaces, veth pairs, routing and
nftables rules create isolated member and router boundaries. The simulated
reachable network needs no real public allocation and is not a public relay.
The topology must not connect test forwarding to an unintended host interface.

## NAT behavior catalog

| Model | Mapping/filter behavior to demonstrate | Calibration evidence |
|---|---|---|
| Full-cone | Endpoint-independent mapping and filtering | Same external mapping across destinations; outside probe admitted |
| Restricted-cone | Endpoint-independent mapping, source-address-dependent filtering | Outside source admitted only after traffic to that address |
| Port-restricted | Endpoint-independent mapping, address-and-port-dependent filtering | Outside source admitted only after traffic to that tuple |
| Symmetric | Endpoint-dependent mapping with restrictive return filtering | External mapping changes with remote endpoint; unrelated probe denied |
| CGNAT | Nested subscriber/provider translations | Both translation layers and their mapping/filter behavior recorded |

CGNAT describes deployment layering, not a unique NAT mapping algorithm.
Every CGNAT case must name its component behaviors. A test name or a generic
masquerade rule does not prove a cone or symmetric model.

PG-24: exact nftables/conntrack construction, port allocation, model
calibration and supported kernel baseline require a reviewed lab design.
In particular, ordinary Linux masquerading must not be labelled symmetric
NAT without demonstrating endpoint-dependent mapping.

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

## Test sequence

1. Allocate run-scoped namespace, interface and rule identifiers.
2. Validate topology isolation and reachable controller/relay endpoints.
3. Calibrate mapping and filtering independently of Zerohub.
4. Generate synthetic keys and enroll test members through the normal control path.
5. Observe relay availability from the first packet and authenticated candidate probes.
6. Exchange synthetic traffic and record direct or relay path selection.
7. Exercise network changes and failure cases, recording target comparisons.
8. Tear down only owned resources and verify host networking remains intact.

Raw UDP tests validate the lab's intended permitted paths; they do not
assert unsolicited inbound UDP works through every NAT. P0 does not require
Zerohub hole punching or relay implementation ahead of their phases.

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
| Reproduction manifest | Revision, kernel, nftables/conntrack versions and run seed |
| Model proof | Mapping samples, filtering probes, routing and scoped rule summaries |
| Connectivity | Synthetic traffic results, selected path and recovery timing |
| Protocol | Netmap/candidate sequence observations and redacted errors |
| Security | Related AB-nn assertions, negative outcomes and bounded-resource evidence |
| Cleanup | Owned-resource inventory and teardown result |

Privileged execution belongs in an isolated Linux host/VM. Never flush the
host ruleset, reuse production keys or log test secrets. Missing privileges
produce an explicit skipped result, not a pass. Real-network field evidence
complements this reproducible lab and must state its unmodelled conditions.
