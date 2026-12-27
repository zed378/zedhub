# Phase 2 abuse-case coverage map

Written for P2-11 on 2026-12-27. It maps the test obligations of AB-06 to AB-10 in the [abuse catalog](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) to the tests that cover them. It is a source map; the round records hold the executed results. Phase 1 cases stay in the [Phase 1 map](P1-ab-coverage.md).

Tests without a file link are in `test/abuse`.

## AB-06: disco spoofing

| Obligation | Tests |
|---|---|
| Wrong disco key gives no path | `TestAB06_Disco_ForgedReplayedReflectedProbesConfirmNothing`, `TestAB06_DiscoKeyOfAnotherNodeRefused` ([store](../../internal/controller/store/sqlite/disco_key_test.go)) |
| Forged, reflected or replayed reply gives no path | `TestAB06_Disco_ForgedReplayedReflectedProbesConfirmNothing`, `TestAB06_CapturedPingFromAnotherAddressGivesNoPath` |
| Unsolicited nomination gives no path | `TestAB06_Prober_UnmatchedOrRemovedCandidateDropped` ([prober](../../internal/agent/prober/prober_test.go)), `TestAB06_PathSelect_ForgedConfirmationCannotRoam` |
| An old path needs a new answer after a move | `TestAB06_Roaming_OldPathNeedsANewAnswer` |
| WireGuard identity is needed on every path | `TestAB06_WG_PathManagedPeerNeverRoams`, `TestAB06_WG_ForgedPacketDoesNotMovePath` ([wg](../../internal/agent/wg/roaming_test.go)) |

## AB-07: candidate injection and reflection

| Obligation | Tests |
|---|---|
| Third-party address: bounded probes | `TestAB07_Prober_ThirdPartyRateBounded`, `TestAB07_Prober_DestRateTableFullNoReset`, `TestAB07_Prober_LearnedAddressesStayBounded` ([prober](../../internal/agent/prober/prober_test.go)) |
| Malformed or forbidden address is dropped | `TestAB07_CandidateAddr_AllowedAndRefusedRanges` ([candidateaddr](../../internal/candidateaddr/candidateaddr_test.go)), `TestAB07_ForbiddenCandidatesDropped` ([netmap](../../internal/controller/netmap/paths_test.go)), `TestAB07_RouterCannotInjectForbiddenCandidates` |
| Cross-network isolation | `TestAB12_NetmapCompile_MinimalReciprocalVisibilityAndCrossNetworkIsolation`, `TestAB12_CallMeMaybe_UniformDeniedResponse` |
| No use of a path without an authenticated answer | `TestAB07_PathSelect_InjectedCandidateNeverUsed`, `TestAB07_STUN_AgentRejectsHostileAndUnsolicitedResponses` |
| STUN and disco do not amplify | `TestAB07_STUN_ReflectionBoundAndSilentRefusal`, `TestAB07_STUN_RateLimitAndBoundedState`, `TestAB07_Disco_FloodBoundsAndAmplification` |
| Router protocols and diagnostics reach no chosen target | `TestAB07_UPnPStaysOnTheRouter`, `TestAB07_Netcheck_NoTargetAndOneAtATime` |

## AB-08: relay use without a valid token

| Obligation | Tests |
|---|---|
| Missing, changed, expired or wrong-scope token | `TestAB08_RelayToken_MissingForgedExpiredWrongScope`, `TestAB08_RelayToken_NodePairCrossPeerDenied`, `TestAB08_RelayForward_RefusesWrongTokens` |
| Stolen or reused token | `TestAB08_RelayForward_StolenTokenNeedsMachineKey`, `TestAB08_RelayToken_ReplaySingleUse` |
| Nothing is forwarded before authentication | `TestAB08_RelayForward_NoForwardingWithoutPair` |
| Active session ends at expiry or revocation | `TestAB08_RelayToken_RevokedListAndActiveSessionCutoff` |
| Signing key rotation and compromise | `TestAB08_RelayToken_RotationOverlapAndCompromiseZeroOverlap` |

The catalog names TCP/TLS and UDP. The relay forwards over TCP/TLS only, because UDP forwarding is deferred (ADR-168). A UDP transport needs the same tests before it ships.

## AB-09: relay operator

| Obligation | Tests |
|---|---|
| A capture at the relay holds no test plaintext | Step 6 of `test/lab/relay.sh` searches the packets of both relays for a marker sent inside the overlay |
| Relay output holds no payload and no identifiers | `TestAB09_RelayForward_NoPlaintextOrIdentifiers` |
| Changed ciphertext is rejected | `TestAB09_WG_ChangedRelayPacketIsDropped` ([wg](../../internal/agent/wg/roaming_test.go)), added in P2-11 |

What a relay operator can still see: the public address of each connected node, the machine, node and network identifiers in the tokens, which nodes are paired, and the size and time of each packet. No test can show that an operator does not store this.

## AB-10: downgrade or plaintext fallback

| Obligation | Tests |
|---|---|
| Direct UDP blocked | `TestAB10_PathSelect_NoFallbackWithoutAPath`, `TestAB10_STUN_FailureNeverBlocksOrDowngrades`, lab `netcheck.sh` and `upgrade.sh` |
| Relay lost | `TestAB10_RelayForward_NoDowngradeOrDirectFallback`, `TestAB10_Roaming_NoPathSendsNothing` |
| Bad certificate or old TLS version | `TestAB10_ControlTransport_NoTLS12OrPlaintextFallback`, `TestAB10_ControlTransport_HTTPConnectRejectsTLSInspectionAndFallback` |
| No unauthenticated disco | `TestAB10_Disco_NoUnauthenticatedOrPlaintextFallback` |

## Parsers (AB-04, hard rule 9)

`TestAB04_Phase2ParsersKeepFuzzTargetAndLimit` lists 20 parsers of Phase 2. It fails when one loses its fuzz target or the test of its size limit. When it was written, the limits of the STUN response, the disco envelope and the PCP and NAT-PMP answers were in the code, but only a fuzz target or an indirect test covered them. Each now has its own test.
