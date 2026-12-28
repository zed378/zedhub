# Phase 1 abuse-case coverage map

Source review: R40 / U253, 2026-12-07, shared working tree. This is a behavioral source map, **not a passing-test record**. No Go tests, race runs, fuzz campaigns, privileged packet tests or lab scenarios were executed by U253. Later parallel edits need reconciliation before using this map for exit review.

Updated by [round 69](2026-12-22-P1-05-round69-identity-reset.md) for the identity reset and by [round 68](2026-12-22-P1-14-round68-tunnel-run-and-stalled-streams.md) on 2026-12-22 for the tests changed in that round. Its record holds the executed results.

Authority: [abuse catalog](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [P1-13 specification](../specs/P1-13-integration-and-abuse-suite.md) sections 03, 05 and abuse matrix, [task cards](../../TASKS/PHASE-1-CORE-OVERLAY.md). P1-13 explicitly brings early AB-10/11/12/15 regressions and AB-13/22/24/06 boundaries into scope even where the catalog names a later phase. Names in the specification are target mappings; the names below are actual source declarations. A name match alone earns no coverage credit.

Layers: **unit** = parser, validator or policy object; **storage** = real SQLite transactions/files; **component** = real collaborating components, possibly with fake host/transport dependencies; **transport** = loopback TLS/gRPC or HTTP; **privileged** = real Linux identity/socket/network namespace; **lab** = full daemon topology. Fake-host assertions do not prove packet denial.

## Scope of all catalog cases

| Cases | Phase 1 disposition |
|---|---|
| AB-01, AB-02, AB-03, AB-04, AB-05, AB-20, AB-21 | Mandatory Phase 1 abuse gates; mapped below. |
| AB-10, AB-11, AB-12, AB-15 | Early Phase 1 regressions; only P1 transport, echo grants, visibility and host-admin boundaries are credited. |
| AB-13 | P1 lease/key expiry/restart/skew boundary; in-process S7 evidence only under ADR-115. |
| AB-06 | P1 must refuse unsupported disco/candidate authority; authenticated disco and traversal remain P2. No P1 path-authentication claim. |
| AB-22 | P1 credential-at-rest and database access boundary only. Encryption/restore drill is incomplete; SG-05/PG-22 format/budgets await owner decisions. |
| AB-24 | Controller authority is a known trust limit. No P1 prevention claim; ADR-019 remains Proposed, ADR-138 approves later design direction only. |
| AB-07, AB-08, AB-09 | P2 candidate reflection, relay authorization and relay-observer capture; not a Phase 1 implementation gap. |
| AB-14, AB-17, AB-25 | P3 sessions/CSRF, DNS, password/TOTP. Not implemented or certified by P1 host-admin tests. |
| AB-16, AB-18, AB-19 | P4 API tokens, subnet routing and exit nodes. P1 rejects wide prefixes; that does not test approval/withdrawal or token scope. |
| AB-23 | P5 updater/release; `TestAB23_ReleaseVerifierHarness` is not a shipped updater test. |

## AB-01 — enrollment credentials and atomic admission

Cards: P1-01, P1-03, P1-05, P1-07, P1-12, P1-15.

| Source and exact tests | Layer and behavior credited | Remaining limits |
|---|---|---|
| [ab01_p105_enrollment_test.go](../../test/abuse/ab01_p105_enrollment_test.go): `TestAB01_P105_Enrollment_BadRevokedExpiredAndOneShotPreAuthKey`, `TestAB01_P105_Enrollment_CrossNetworkRevokeDeniedNonDisclosing` | Transport + SQLite: unknown/revoked/expired/consumed and wrong-network keys denied; valid one-shot and reusable enrollment controls. | Does not model prevention of use of a still-valid stolen credential; that credential has its documented authority. |
| Same file: `TestAB01_P105_Enrollment_SameClientOpIDRetryDifferentMachineKeyRejected`, `TestAB01_P105_Enrollment_DisabledRemovedOrConflictMachineKeyRejected` | Transport + storage: exact retry retains node/address; changed machine or WireGuard key rejected; cross-network identity reuse and disabled/removed identity rejected. | WireGuard-key mismatch assertion uses repository directly. |
| [ab_enroll_gaps_test.go](../../test/abuse/ab_enroll_gaps_test.go): `TestAB01_PreAuthKey_SingleUseConcurrentRace` | Real TLS/gRPC + SQLite: 12 distinct identities race one key; exactly one success, one node and credential use count one. | Fresh Linux race execution still required. This is already a real test, not a missing enrollment-race case. |
| Same file: `TestAB01_PreAuthKey_ReusableRespectsExpiryAndRevocation`, `TestAB01_AuditFailureRollsBackMutation`, `TestAB01_PreAuthKey_IPAMExhaustionRollsBackAtomically`, `TestAB01_P105_EnrollRetryBoundaryAfterKeyExpiryDisabledRemovedAndRevoked` | Transport/storage coverage of reusable lifetime, rollback and retry eligibility. | Coordinator must attach fresh observed results and transaction outcomes; presence does not close the card. |
| [ab01_store_test.go](../../test/abuse/ab01_store_test.go): `TestAB01_PreAuthSingleUseRaceAndReplay`, `TestAB01_PreAuthExpiryRevocationWrongNetworkAndApproval` | Storage: one winner and consumed-key denial; expiry/revocation/network and unsupported approval checks. | Not transport or overlay tests. |
| [ab_p1_01_05_dod_test.go](../../test/abuse/ab_p1_01_05_dod_test.go): `TestAB01_AB03_P10105_DoD_RetryAndRevocationSurviveReopen` | SQLite reopen: stable identity/key/address ownership, single consumption, revoked retry rejection. | Not a hard-kill durability proof for every disk boundary. |
| [reset_linux_test.go](../../internal/agent/identityreset/reset_linux_test.go): `TestAB01_ResetRemovesIdentityAndNextStartCreatesNewKeys` | A reset leaves no old key or enrollment, and the next start creates new keys (ADR-162). | Root-only. The controller's refusal of old keys has its own tests. |

P1 does not implement manual pending approval/tag-scoped policy. `TestAB01_P105_Enrollment_ApprovalNetworkRefusesOldAgents` (named `TestAB01_P105_Enrollment_RequireApprovalRejectedAtGateAndCLI` before P3-08 round 88) covers, since round 68, a live enrollment RPC against a network that requires approval: it is refused, consumes no credential and creates no node. The storage approval test uses a credential of that same network. Full P3 approval traffic isolation remains deferred.

Bootstrap admission also has [ab01_bootstrap_test.go](../../test/abuse/ab01_bootstrap_test.go) `TestAB01_Bootstrap_OneTimeEnforced` (12 SQLite contenders, one installation and audit, sequential repeat refused) and [ab01_admin_test.go](../../test/abuse/ab01_admin_test.go) `TestAB01_AdminBootstrapCLI_OneTimeConcurrent` (eight CLI contenders, one success). Neither grants remote administrative authority.

## AB-02 — proof replay and context binding

Cards: P1-05, P1-06, P1-07, P1-08.

| Source and exact tests | Layer and behavior credited | Remaining limits |
|---|---|---|
| [ab02_p107_challenge_test.go](../../test/abuse/ab02_p107_challenge_test.go): `TestAB02_P107_Challenge_ReplayAttemptSingleUseEvenOnBadSigAndStreamBound`, `TestAB02_P107_Challenge_TamperedTranscriptDomainOrContextRejected`, `TestAB02_P107_Challenge_NonMatchingControllerIDAgentRejects` | Real transport/challenge handler: bad signature, foreign stream/replay and domain mismatch denied; agent refuses wrong controller. | A denial code alone is weaker than an explicit post-denial mutation/stream assertion. |
| [ab_p1_06_07_dod_test.go](../../test/abuse/ab_p1_06_07_dod_test.go): `TestAB02_P10607DoD_AlteredTranscriptSignature`, `TestAB02_P10607DoD_NodePrivateKeyCannotAuthenticate`, `TestAB02_P10607DoD_ProofAtAttemptExpiry`, `TestAB02_P10607DoD_SignedMembershipScope` | Transport: transcript-field mutations, wrong key type, expiry boundary and membership scope; denied proof returns no successful response. | Run current declarations rather than proposed names in the spec. |
| [ab_enroll_gaps_test.go](../../test/abuse/ab_enroll_gaps_test.go): `TestAB02_Challenge_ConcurrentSubmissionRace` | Handler + SQLite: concurrent ENROLL/AUTHENTICATE submissions on the same logical stream identity. | Direct handler calls, not simultaneous same-stream gRPC messages. |
| [ab_enroll_rpc_test.go](../../test/abuse/ab_enroll_rpc_test.go): `TestAB02_EnrollRPC_ConcurrentSiblingReplayCommitsOnce` | TLS/gRPC + SQLite: issuing stream succeeds, sibling-stream proof replay denied with no reply; exactly one node, credential consumption, enrollment audit and attempt consumption. | Sibling-stream race complements rather than duplicates same-attempt handler concurrency. |
| [ab02_control_transport_test.go](../../test/abuse/ab02_control_transport_test.go): `TestAB02_ControlTransport_StreamScopedSessionNotPortableAndEndsOnDisable`, `TestAB02_ControlStream_ForeignAttempt` | Same HTTP/2 connection cannot transfer proof authority to another stream; revocation ends admitted stream. | First test explicitly invokes stream revocation; full lifecycle transition is covered separately. |
| [ab_revocation_flow_test.go](../../test/abuse/ab_revocation_flow_test.go): `TestAB02_AB13_RevocationFlow` | Real SQLite, challenge handler, TLS/gRPC, hub and receiver; disable/remove revokes installed peer/grant and stream, denies reconnect; removed addresses stay reserved. | Host installer is a fake; no packet-level revocation proof. |
| [ab02_p107_challenge_test.go](../../test/abuse/ab02_p107_challenge_test.go): `TestAB10_P107_RestartInvalidatesBootEpochAndVolatileLedger` | Restarted handler/boot epoch rejects a validly signed proof for the old epoch, which the handler from before the restart still accepts. | AB-02 behavior credited despite AB-10 name. Not a real tunnel restart. |

## AB-03 — source spoofing and exact AllowedIPs

Cards: P1-04, P1-08, P1-09, P1-10, P1-13.

| Source and exact tests | Layer and behavior credited | Remaining limits |
|---|---|---|
| [ab_netmap_compile_test.go](../../test/abuse/ab_netmap_compile_test.go): `TestAB03_NetmapCompile_ExactHostAllowedIPsEndToEnd` | Hub/transport + validation: compiled self/peer/source addresses are exact dual-stack hosts; widened peer prefix and mismatched grant address rejected. | “EndToEnd” here stops at netmap validation; it does not send a forged WireGuard packet. |
| [ab_netmap_bounds_test.go](../../test/abuse/ab_netmap_bounds_test.go): `TestAB03_Netmap_RejectWideAllowedIPs`; [admission_test.go](../../internal/agent/admission/admission_test.go): `TestAB03AdmissionExactHosts` | Unit rejection of wide prefixes and admission host-set constraints. | No claim of actual cryptokey source filtering. |
| [ab_filter_test.go](../../test/abuse/ab_filter_test.go): `TestAB03_AB11_FilterPlanIPv4IPv6ParityAndFragments` | Filter-plan assertions for families/fragments. | Generated rule inspection is not packet delivery evidence. |
| [ab_revocation_flow_test.go](../../test/abuse/ab_revocation_flow_test.go): `TestAB02_AB13_RevocationFlow` | SQLite reserves removed-node addresses and checks replacement gets different addresses. | Relevant no-reuse behavior despite different AB prefix. |

Privileged sources: [netns_packet_linux_test.go](../../internal/agent/filter/netns_packet_linux_test.go) `TestAB03_AB10_AB11_AB12_NFTPackets` and [netns_packet_extra_linux_test.go](../../internal/agent/filter/netns_packet_extra_linux_test.go) `TestAB03_AB11_NFTPacketMatrix`. These execute real nftables on veth links in `zhlab-` namespaces. They cover real receiving-filter packets, fragments/error classes and live-state bounds; they explicitly do not use WireGuard. Both skip unless `ZEDHUB_TEST_NFT_PACKETS=1` and require root when enabled. Full actual WireGuard spoof injection and legitimate dual-stack controls require coordinator S4 evidence; admin-approved routes are P4, not P1 missing functionality.

## AB-04 — malformed input and bounded parsing

Cards: P1-05 through P1-11.

| Source and exact tests | Layer and behavior credited | Remaining limits |
|---|---|---|
| [ab04_control_transport_test.go](../../test/abuse/ab04_control_transport_test.go): `TestAB04_ControlTransport_OversizedMessageRejected`, `TestAB04_ControlTransport_CollectionLimitsEnforced`, `TestAB04_ControlTransport_MalformedTruncatedAndFuzzed`, `TestAB04_ControlStream_WrapperBounds` | Real oversized gRPC sends in both directions, malformed raw frames on a live stream with no handler call and no leaked stream, plus direct decoder tests: 1 MiB+1, delta 256 KiB+1, 50 peers, malformed/truncated protobuf, UTF-8 and wrapper refusal; wrapper checks challenge handler was never called. | The word “Fuzzed” denotes fixed inputs and a seeded mutation loop, not an observed fuzz campaign. |
| [ab02_p107_challenge_test.go](../../test/abuse/ab02_p107_challenge_test.go): `TestAB04_P107_TranscriptAndProof_OversizedAndFuzzBoundaries`; [ab01_p105_enrollment_test.go](../../test/abuse/ab01_p105_enrollment_test.go): `TestAB04_P105_PreAuthKey_MalformedOversizedParserBounded` | Unit transcript/token refusal and non-echoed invalid credential input. | No packet or database effect is exercised by parser-only calls. |
| [ab_netmap_bounds_test.go](../../test/abuse/ab_netmap_bounds_test.go): `TestAB04_Netmap_StrictContentBounds`; [ab_netmap_receiver_test.go](../../test/abuse/ab_netmap_receiver_test.go): `TestAB04_AB21_NetmapReceiver_RejectsUnknownContentWithoutEchoingInput` | Strict netmap fields, receiver unknown-content refusal and safe diagnostics. | Decoder and receiver coverage are distinct. |
| [ab_localsocket_test.go](../../test/abuse/ab_localsocket_test.go): `TestAB04_LocalSocket_OversizedMalformedAndFuzzedRequests`, `TestAB04_LocalSocket_NetworkSelectionIsCanonicalAndBounded`; [ab_localsocket_linux_test.go](../../test/abuse/ab_localsocket_linux_test.go): `TestAB04_LocalSocket_ConcurrentClientFloodBounded`, `TestAB04_LocalSocket_SlowClientDeadline` | First test checks only one oversized frame header; second checks canonical/oversized network fields with valid control; Linux tests cover real connection limit/deadline. | No malformed corpus or fuzz campaign credit from the first test despite its name. Linux privilege prerequisites and skips must be checked in run output. |
| [validate_test.go](../../internal/controlproto/validate_test.go): `TestDecodeAgentMessageBoundsAndUnknownFields`, `TestDecodeEnrollRequestValidation`, `TestDecodeNetmapEnvelopeBounds`, `TestADR090_StrictNetmapBoundsAndRepeatedFields`; fuzz targets `FuzzDecodeAgentMessage`, `FuzzDecodeControllerMessage`, `FuzzDecodeNetmapEnvelope`; [transcript_test.go](../../internal/controlproto/transcript_test.go): `FuzzParseChallengeTranscript` | Unit boundary/fuzz entry points. | Source presence and ordinary seed execution do not establish campaign duration, corpus quality or absence of resource exhaustion; U255 owns parser inventory expansion. |

## AB-05 — flooding, admission and progress

Cards: P1-06, P1-07, P1-08, P1-10.

| Source and exact tests | Layer and behavior credited | Remaining limits |
|---|---|---|
| [ab05_control_transport_test.go](../../test/abuse/ab05_control_transport_test.go): `TestAB05_ControlTransport_StreamAndQueueLimits` | Transport stream cap and duplicate-stream refusal; real hub queue overflow and subsequent healthy subscriber progress. | Queue section is a hub test. The stalled gRPC Send has its own tests below. |
| [ab05_stalled_send_test.go](../../test/abuse/ab05_stalled_send_test.go): `TestAB05_ControlTransport_StalledSend`; [ab05_stalled_socket_test.go](../../test/abuse/ab05_stalled_socket_test.go): `TestAB05_ControlTransport_StalledSocketIsClosed` | Real TLS/gRPC: an authenticated client that stops reading loses its stream, its workers end while the client stays connected, a healthy client progresses and a replacement stream is admitted. A client that stops reading the socket loses the connection. | One stalled client at a time. In the socket case the workers can outlive the 5 s join, because `crypto/tls` waits up to 5 s before it closes. |
| Same file: `TestAB05_ControlTransport_HandshakeAndUnaryDeadlines`, `TestAB05_ControlTransport_TLSAdmissionLimits`, `TestAB05_ControlTransport_VerificationPoolRateAndAttemptConsumption`, `TestAB05_ControlTransport_UntrustedSourceStillGloballyBounded` | Silent stream deadline, raw stalled TLS admissions, pool cap and consumption on exhaustion, global untrusted-source cap. | Test name does not by itself prove every unary RPC deadline; memory/RSS/CPU under sustained flood remains unmeasured. |
| [ab_netmap_flood_test.go](../../test/abuse/ab_netmap_flood_test.go): `TestAB05_Netmap_ConcurrentSubscriptionFlood`; [ab_netmap_recovery_test.go](../../test/abuse/ab_netmap_recovery_test.go): `TestAB05_AB12_Netmap_PollRecovery` | Duplicate subscriptions never reach publisher; outbox failure closes streams, refuses subscriptions, retains other service progress and recovers isolated snapshots. | Does not certify global fairness under sustained mixed-client saturation. |
| [ab02_p107_challenge_test.go](../../test/abuse/ab02_p107_challenge_test.go): `TestAB05_P107_AttemptLedger_BoundedCapsRetainedConsumedUntilTTL`; [ledger_test.go](../../internal/controller/challenge/ledger_test.go): `TestLedger_CapacityCapsAndNoLiveEviction` | Consumed attempt stays retained until TTL, cap refusal without live eviction. | Unit/handler limits require fresh race run. |
| [ab_enroll_rpc_test.go](../../test/abuse/ab_enroll_rpc_test.go): `TestAB05_EnrollRPC_RotatingHeadersCannotBypassDirectSourceCap` | Real challenge RPCs with rotating forwarding headers hit direct-source cap; challenge-only traffic creates no node. | Does not establish trusted Cloudflare source attribution (SG-17). |
| [ab_agent_reconnect_test.go](../../test/abuse/ab_agent_reconnect_test.go): `TestAB05_Agent_ReconnectBackoffAndSingleStreamUnderControllerChurn` | Agent reconnect integration fixture. | No claim that S6 packet continuity passes; R39 coordinator reports interruption. |

## AB-10 — no downgrade or insecure fallback

Cards: P1-06, P1-09, P1-10, P1-13, P1-14.

[ab10_control_transport_test.go](../../test/abuse/ab10_control_transport_test.go) declares `TestAB10_ControlTransport_NoTLS12OrPlaintextFallback`, `TestAB10_ControlTransport_VersionHelloNegotiationAndMismatch`, `TestAB10_ControlTransport_HTTPConnectRejectsTLSInspectionAndFallback`, and `TestAB10_ControlTransport_OriginMTLSAndTrustedClientHeader`. These are transport fixtures, not real Cloudflare deployment evidence. [ab_p1_06_07_dod_test.go](../../test/abuse/ab_p1_06_07_dod_test.go) `TestAB10_P10607DoD_ProxyRefusalNeverReachesDirectOrigin` explicitly checks the configured proxy is attempted and the reachable direct origin is not contacted on refusal.

Installer barrier/refusal tests, including [barrier_test.go](../../internal/agent/install/barrier_test.go) `TestAB10BarrierOrderingAndFailures` and `TestAB10RestartNeedsSnapshotAndDeltaDoesNotExtendLease`, cover fake-host failure containment. The tunnel stream ran in round 68; ADR-084/SG-17 remain open under ADR-119/121. P2 relay failure and encrypted path switching are outside this slice.

The caveat of round 40 about `TestAB10_ControlTransport_NoTLS12OrPlaintextFallback` (a DNS or connection failure could satisfy it) no longer holds. Round 67 made it require the exact verification error, and round 68 checks that the plaintext listener receives no application data.

Identity reset (ADR-162): [reset_linux_test.go](../../internal/agent/identityreset/reset_linux_test.go) `TestAB10_ResetInterruptedAtEachStepStaysPendingAndResumes` and [ab_identity_reset_test.go](../../test/abuse/ab_identity_reset_test.go) `TestAB10_IdentityResetRefusedWhileLocked` show that an interrupted reset stays pending until repeated and that a held `agent.lock` prevents any change. The interruptions are injected errors, not a real crash.

## AB-11 and AB-12 — receiving authority and minimal visibility

Cards: P1-03, P1-08, P1-09, P1-10.

| Source and exact tests | Layer and behavior credited | Remaining limits |
|---|---|---|
| [admission_test.go](../../internal/agent/admission/admission_test.go): `TestAB11AdmissionDefaultDeny`; [ab_filter_test.go](../../test/abuse/ab_filter_test.go): `TestAB11_FilterPlanEchoDirectionAndNoConntrack`, `TestAB10_AB11_FilterReadbackFailClosedAllBranches` | Unit/host-fake plan and readback failure assertions. | Full users/groups/tags/ports ACL matrix belongs to P3. |
| [ab_netmap_compile_test.go](../../test/abuse/ab_netmap_compile_test.go): `TestAB12_NetmapCompile_MinimalReciprocalVisibilityAndCrossNetworkIsolation` | SQLite/hub/transport: A sees B with initiation, B sees A without initiation and with inbound grant; unrelated C and other network see no peers. | Checks peer/grant structure; not exhaustive raw-wire sentinel searches for every forbidden key/name/endpoint. |
| [ab_netmap_delivery_test.go](../../test/abuse/ab_netmap_delivery_test.go): `TestAB12_Netmap_GrantRevocationRemovesPeerOnLiveStream`; [ab_netmap_receiver_test.go](../../test/abuse/ab_netmap_receiver_test.go): `TestAB12_NetmapReceiver_AppliesDeltaAndRejectsReplayAndGap`, `TestAB10_AB12_NetmapReceiver_RevisionFloorAndDigestConflict` | Live removal delta; exact delta replay is an idempotent no-op with no extra apply; gaps, revision rollback and conflicting authority digest are rejected. | Digest consistency is not a signature from an authority independent of the controller; do not call it malicious-controller prevention. |
| [apply_path_test.go](../../internal/agent/install/apply_path_test.go): `TestAB11_AB12_ApplyPathRevocation`, `TestAB12_ApplyPathVisibilityDoesNotGrantInitiation`; [peers_test.go](../../internal/agent/netmap/peers_test.go): `TestAB12_AuthorizedPeersRevocationAndRejection`, `TestAB12_AuthorizedPeersRecoverOnlyAfterFreshSnapshot` | Component installer/receiver peer authority and directionality. | Fake data plane cannot prove existing traffic stops. S5 actual revocation remains outstanding. |

## AB-13 — lease, expiry, restart and clock boundaries

Cards: P1-07 through P1-10; P1-13 S7.

[ab_runtime_test.go](../../test/abuse/ab_runtime_test.go) `TestAB13_Runtime_OutageValidLeaseThenExpiryClosesGate`, `TestAB13_Runtime_ManagedRestartDuringOutageRequiresFreshSnapshot`, `TestAB13_Runtime_WallClockJumpPastKeyCutoffClosesGate`; [ab_netmap_receiver_test.go](../../test/abuse/ab_netmap_receiver_test.go) `TestAB13_NetmapReceiver_LeaseExpiryAndClockSkewFailClosed`; [apply_path_test.go](../../internal/agent/install/apply_path_test.go) `TestAB13_ApplyPathLeaseAndRestart`, `TestAB13_ApplyPathSlowClockPeerKeyCutoff` cover injected clocks and component state/closure. [ab02_p107_challenge_test.go](../../test/abuse/ab02_p107_challenge_test.go) `TestAB13_P107_ClockSkewRejectsExpiredWallKeyAtZeroMargin` covers server authentication refusal at expiry. `TestAB02_AB13_RevocationFlow` adds real transport reconnect denial.

These are in-process evidence sources under ADR-115, not S7 lab passes. S7 remains pending in lab results; no shared-host clock mutation is appropriate. Missing evidence is fresh executed results plus explicit closure/authority assertions at the relevant boundaries, not a new production clock hook.

## AB-15 — management and cross-network scope

Cards: P1-01, P1-03, P1-05, P1-06.

[ab15_admin_remote_test.go](../../test/abuse/ab15_admin_remote_test.go) `TestAB15_RemoteManagementAPI_DeniedInP1` exercises GET/POST/PATCH/DELETE across five `/api/v1` paths over TLS, asserting 403, no-store, problem JSON and secret scan; health remains liveness-only. [ab15_control_transport_test.go](../../test/abuse/ab15_control_transport_test.go) `TestAB15_ControlTransport_SharedEndpointSurfaceIsolation` checks content-type/method routing and management refusal. [ab15_store_test.go](../../test/abuse/ab15_store_test.go) `TestAB15_StoreCrossNetworkGrantAndRollbackAtomicity` checks foreign-network grant rejection leaves both revisions and audit unchanged.

Not credited: `TestAB15_P105_ConcurrentEnrollmentUniqueDeterministicLowestFreeIP` checks unique assigned IPv4s, not caller authorization, cross-network IDOR or even which contender receives each lowest address. Full owner/admin/auditor/member route matrix remains P3. P1 host administrator is the authority boundary, not those future roles.

Additional host-admin transaction evidence: [admin_surface_test.go](../../internal/controller/admin/admin_surface_test.go) `TestAB01_AB21_AdminGrantSurfaceAndAuditRollback` checks audit failure leaves grant/revision unchanged, then successful grant create/list/revoke with committed audit counts. `TestAB01_AB21_AdminCredentialAuditRollback` checks failed credential mutation neither changes credentials nor creates an audit event or leaks success/secret output. [ab_admin_surface_test.go](../../test/abuse/ab_admin_surface_test.go) `TestAB20_AB21_AdminSurfaceDeniedBeforeInputAndStorage` checks authority denial precedes input/storage handling. These complement AB-01/15/20/21; they do not create P3 RBAC coverage.

## AB-20 — local privilege and host-admin boundaries

Cards: P1-02, P1-03, P1-10, P1-11, P1-12.

| Source and exact tests | Layer and behavior credited | Remaining limits |
|---|---|---|
| [ab_localsocket_linux_test.go](../../test/abuse/ab_localsocket_linux_test.go): `TestAB20_LocalSocket_UnprivilegedUserDenied`, `TestAB20_LocalSocket_PeerCredGateAndSanitizedDenialLog`, `TestAB20_CLI_UnauthorizedCallerDenied` | Real Linux listener + UID/GID 65534 child; relaxed socket DAC isolates independent peer-credential gate; actual CLI binary rejects operations before handler. | Root is needed to launch distinct UID. Do not credit a skipped invocation as ordinary-user proof. |
| Same file: `TestAB20_LocalSocket_FilesystemBoundary`, `TestAB20_LocalSocket_NoNetworkListener`, `TestAB20_LocalSocket_OperatorGroupAdmitted` | 0700 directory/0600 socket, lock conflict, symlink/world-write refusal; /proc socket inventory excludes network listener; delegated GID admitted. | Group lookup can skip. Group admission alone is not per-RPC least-authority proof. |
| [ab_localsocket_test.go](../../test/abuse/ab_localsocket_test.go): `TestAB20_LocalSocket_OperatorGroupAuthorizedOnlyForDefinedRPCs` | Unit refusal of undefined methods, including `export_keys`. | The real group principal is covered on Linux by `TestAB20_LocalSocket_OperatorGroupAdmitted`: allowed and refused operations with the group, and denial without it. It needs root. |
| [ab20_node_key_storage_test.go](../../test/abuse/ab20_node_key_storage_test.go): `TestAB20_KeyStorage_UnprivilegedUserDenied`, `TestAB20_KeyStorage_PermissiveOrWrongOwnerFailsClosed`, `TestAB20_KeyStorage_SymlinkAndHardlinkRejected` | Protected-file and distinct-user access boundary. | Unprivileged-user test explicitly skips without root; Linux execution required. |
| [ab20_admin_cli_linux_test.go](../../test/abuse/ab20_admin_cli_linux_test.go): `TestAB20_ControllerAdminCLI_UnprivilegedUserDenied`; [ab20_admin_cli_test.go](../../test/abuse/ab20_admin_cli_test.go): `TestAB20_AdminCLI_NonZeroEUIDDeniedBeforeDBAccess` | Linux real user boundary plus injected guard denial before DB access. | Real-UID test can skip without root. Fake EUID alone is insufficient OS proof. |
| [reset_linux_test.go](../../internal/agent/identityreset/reset_linux_test.go): `TestAB20_ResetRefusesUnsafeEntriesWithoutChange`; [ab_identity_reset_test.go](../../test/abuse/ab_identity_reset_test.go): `TestAB20_IdentityResetUnprivilegedChangesNothing` | Unsafe entries stop the reset before any change; an unprivileged process changes nothing. | The unprivileged process fails at the root-only configuration file, before the later root checks. |

S8 full-daemon CLI/privilege scenario remains unrun as reported by R39. Windows local transport repeats in P4; cross-compilation is not equivalent evidence.

The real-UID admin test also checks an unprivileged child cannot traverse the database directory or read DB/WAL/SHM paths, so it supplies a partial **AB-22** filesystem boundary. The parent closes SQLite before launching the child and conditionally chmods WAL/SHM only if present; denial through the directory does not prove live WAL/SHM file modes or that those files existed. A live database/WAL test with asserted file existence and independently checked permissions, plus the blocked backup/restore work, is still needed for the full AB-22 claim.

## AB-21 — secrets and diagnostics

Cards: all P1 security surfaces.

Behavioral canary sources include [ab_enroll_gaps_test.go](../../test/abuse/ab_enroll_gaps_test.go) `TestAB21_EnrollmentAndChallenge_CanariesNoSecretsInStorageLogsErrorsOrMetrics`; [ab01_p105_enrollment_test.go](../../test/abuse/ab01_p105_enrollment_test.go) `TestAB21_P105_PreAuthKey_UnprintableRedactedAndNeverLogged`; [ab21_node_key_diagnostics_test.go](../../test/abuse/ab21_node_key_diagnostics_test.go) `TestAB21_KeyDiagnostics_SuccessAndRestartNoSecretLeak`, `TestAB21_KeyDiagnostics_StartupAndPermissionFailureNoSecretLeak`, `TestAB21_KeyDiagnostics_MalformedInputAndReconnectNoSecretLeak`; [ab15_admin_remote_test.go](../../test/abuse/ab15_admin_remote_test.go) `TestAB21_AdminAndAPIDenial_NoSecretsOrInternalsInOutput`; [ab_log_hygiene_test.go](../../test/abuse/ab_log_hygiene_test.go) `TestAB21_LogHygieneLocalDependencies`, `TestAB21_LogHygieneProxyFormatting`, `TestAB21_LogHygieneFailureBoundaries`.

Layers span secret formatters, CLI/localclient injected dependency failures, real SQLite/audit, event sinks and transport status. The enrollment/challenge canary test formats metrics snapshots and scans a checkpointed DB; its panic section calls `diag.Redact` inside a test-local recovery, not a production recovery boundary. Since round 68 it also scans the live database, WAL and SHM files, except for `client_op_id`, which the database stores by design. `TestAB21_ControllerTransport_HTTPPanicLogRedactsSecret` covers the HTTP panic log of the controller, and `TestAB21_LocalSocket_ServerRedactsHandlerFailures` the local socket. No Prometheus endpoint exists. `TestAB21_DiagnosticHarness` is a P0 scanner harness, not production flow coverage. R39 U246 recorded reproduced diagnostic leaks and follow-up boundaries; new canaries are not evidence that every formatter, panic path or transport dependency has been exercised. Production panic handling, full lab artifacts and new metrics exposition need explicit canary checks and observed results. Authorized one-time credential output is functional output and must not be confused with incidental telemetry.

Identity reset (ADR-162): [ab_identity_reset_test.go](../../test/abuse/ab_identity_reset_test.go) `TestAB21_IdentityResetRemovesIdentityAndRedactsOutput` shows that the output contains no path and no state content. It needs root.

## AB-26 — keepalive

Cards: P1-06, P1-08, P1-16.

[ab26_control_keepalive_test.go](../../test/abuse/ab26_control_keepalive_test.go) checks over real TLS/gRPC the opt-in, the empty payload, the rate cap and order on the agent, the idle queue and deadline, and that a keepalive changes no state and is not logged per message. The other `TestAB26_*` tests in `test/abuse` and `internal` cover the send loop, the counters and unknown content. The five-minute idle window through the real tunnel passed in round 68.

## Ranked missing coverage or evidence

Ranking is a qualitative review priority, not a measured probability. Distinguish missing tests, pending execution, and deferred features.

1. **AB-10/05, deployment evidence:** origin authentication and source-attribution verification (Phase 5, ADR-147). The long-lived Cloudflare stream passed in round 68. Loopback mTLS fixtures do not close ADR-084/SG-17. ADR-119 permits a limited first stream test without proving origin mTLS.
2. **AB-11/12/13, full-process revocation evidence:** S5 real daemon/packet revocation and S8 privilege lifecycle have not passed/run in R39 evidence. In-process stream/receiver revocation exists; do not label the entire behavior untested or replace it with more fake-host tests.
3. **AB-05, many stalled clients:** round 68 covers one stalled client next to a healthy one and fixed the defect that test found. Many stalled clients at once and their memory use remain unmeasured.
4. **AB-20, execution portability:** round 68 added the matrix of allowed and refused operations for a real group member. Root and ordinary-user runs must identify which assertions actually execute. Existing distinct-UID/key/admin tests and operator-group lookup can skip. Add no-skip coverage without weakening the real OS boundary; retain root distinct-UID evidence.
5. **AB-04, assertion gap:** round 68 checks that malformed live frames reach no handler and leave no stream. Still open: expand malformed live ENROLL/control cases to inspect nodes, credential consumption, audit/outbox/revision and absence of admitted stream after denial. Wrapper and replay tests already make some such assertions; decoder-only rejection does not cover them all. U255 supplies separate fuzz inventory/seed work; campaigns remain an execution gate.
6. **AB-21, breadth gap:** fresh canaries for audit follow-up sinks, a panic in a local socket handler (the server does not recover it), metrics labels/exposition and sanitized lab captures. R39 diagnostic fixes still need executed follow-up evidence. Do not assert every telemetry surface is safe from formatter tests alone.
7. **AB-03/11, privileged evidence:** attach exact packet-test results plus S4 forged-source and permitted dual-stack controls; distinguish nftables injection from WireGuard cryptokey-routing injection. P1 wide-prefix refusal does not certify P4 approved routes.
8. **AB-22/24/06, explicit boundary evidence:** credential hashing/access tests do not complete database/WAL/backup theft or rogue-controller baseline demonstration; protocol feature refusal is not authenticated disco. Record these limits in exit review. Backup format/budgets remain owner-blocked; network lock/disco implementation belongs to its later phase.

AB-06 and baseline AB-24 have no behaviorally verified automated boundary test identified by this bounded review; they are not marked covered. AB-22 has the partial cross-labelled AB-20/21 evidence above, with live WAL/SHM and backup limits.

No primary P1 catalog case is safely declared to have zero real tests merely from the current names. The highest-risk remaining work is integration/assertion breadth and reproducible execution. R39 context: S1–S4 reported passing, S6 reported failing with lost probes after restart, S5/S8 not run; S7 in process only, tunnel not run. Those are coordinator reports, not results observed by U253, and R40 coordinator evidence may supersede them.
