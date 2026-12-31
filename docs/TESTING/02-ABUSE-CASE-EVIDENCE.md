# 02: Abuse-Case Evidence Map

Status: Drafted for P5-07 and P5-10 on 2026-12-31. No CI exists (ADR-025). All lab results come from a single shared Linux VM, not production deployments. The Windows agent ran W-01 to W-08 once, on one Windows 11 virtual machine ([record](../../MEMORY/records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md)); Windows 10 has no run. macOS runs (M-01 to M-10) do not exist.

This document maps `AB-01` through `AB-26` from [02-ATTACK-SURFACE-AND-SCENARIOS.md](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) to exact Go tests, lab scripts, and recorded runs. It is checked by `test/evidence/abuse_evidence_test.go`.

Verdicts:

- `tested`: the promise is covered by unit/integration tests and, where required, a recorded Linux lab run.
- `tested in part`: meaningful tests exist, but stated gaps, missing platforms, or unrun lab scenarios leave part of the promise unproven.
- `not tested`: no test covers the shipped capability.
- `accepted limit`: the design explicitly accepts the residual risk or defers mitigation past 1.0.

Format for machine checks: every case header is `## AB-nn: ...`, **Verdict:** holds one backticked verdict, **Tests:** lines cite `` `package/path:FuncName` ``, and **Lab scripts and last run:** lines cite backticked repository-relative paths under `test/lab/` and `MEMORY/records/`.

## AB-01: Rogue enrollment with a leaked or reused pre-auth key

- **Promise:** Only a valid, unexpired, unrevoked, network-scoped pre-auth key or confirmed login request can enroll a node, single-use keys admit at most one machine atomically, and pending nodes carry no overlay traffic.
- **Verdict:** `tested in part`
- **Tests:**
  - `test/abuse:TestAB01_P105_Enrollment_BadRevokedExpiredAndOneShotPreAuthKey`
  - `test/abuse:TestAB01_P105_Enrollment_SameClientOpIDRetryDifferentMachineKeyRejected`
  - `test/abuse:TestAB01_P105_Enrollment_DisabledRemovedOrConflictMachineKeyRejected`
  - `test/abuse:TestAB01_P105_Enrollment_ApprovalNetworkRefusesOldAgents`
  - `test/abuse:TestAB01_AuditFailureRollsBackMutation`
  - `test/runbooks:TestAB01_LeakedPreAuthKeyRunbookExercise`
- **Lab scripts and last run:**
  - `test/lab/join.sh` (`MEMORY/records/2026-12-28-P4-02-round96-console-foundation.md`)
  - `test/lab/overlay/p115.sh` (`MEMORY/records/2026-12-14-P1-13-round64-lab-script-hygiene.md`)
- **Not covered:** A still-valid stolen pre-auth key has its documented authority until revoked or expired. macOS enrollment runs do not exist (M-02); Windows enrolled in one run (W-02). Interactive login code tests and single-use concurrent race tests are cataloged in `MEMORY/records/P3-ab-coverage.md` and `MEMORY/records/P1-ab-coverage.md` but were not re-audited line by line in this pass.

## AB-02: Replay of the machine-key auth challenge

- **Promise:** Each machine-key challenge proof is single-use, fresh, bound to its control stream, controller ID, boot epoch, operation domain, and node key, and failed proofs grant no session or state mutation.
- **Verdict:** `tested in part`
- **Tests:**
  - `test/abuse:TestAB02_P107_Challenge_ReplayAttemptSingleUseEvenOnBadSigAndStreamBound`
  - `test/abuse:TestAB02_P107_Challenge_TamperedTranscriptDomainOrContextRejected`
  - `test/abuse:TestAB02_P107_Challenge_NonMatchingControllerIDAgentRejects`
  - `test/abuse:TestAB02_P107_Challenge_ExpiredOrDisabledOrRemovedNodeDenied`
- **Lab scripts and last run:**
  - None specific to replay injection; covered on Linux overlay startup by `test/lab/overlay/run.sh` (`MEMORY/records/2026-12-30-P4-08-round104-alert-exercise.md`).
- **Not covered:** Same-stream concurrent gRPC proof submission races are not exercised over the wire. No run on Windows or macOS attacks the authentication.

## AB-03: Node spoofs another node's tunnel IP

- **Promise:** Peer AllowedIPs are restricted to exact assigned host addresses plus admin-approved routes, and receiving agents drop forged sources and unauthorized packets per packet.
- **Verdict:** `tested in part`
- **Tests:**
  - `test/abuse:TestAB03_NetmapCompile_ExactHostAllowedIPsEndToEnd`
  - `internal/agent/filter:TestAB03_AB11_NFTServicePackets`
- **Lab scripts and last run:**
  - `test/lab/acl.sh` (`MEMORY/records/2026-12-29-P4-05-round97-exit-nodes.md`)
  - `test/lab/subnet.sh` (`MEMORY/records/2026-12-28-P4-04-round95-subnet-routes.md`)
  - `test/lab/exit.sh` (`MEMORY/records/2026-12-29-P4-05-round97-exit-nodes.md`)
- **Not covered:** One Windows 11 run dropped forged sources and showed the exact addresses and routes (W-03, W-05). macOS runs (M-03, M-05) do not exist.

## AB-04: Malformed / oversized control protocol message

- **Promise:** All protocol, local-socket, candidate, and archive parsers enforce size and collection limits before allocation, fail safely on malformed or truncated input, and make no state changes on rejected messages.
- **Verdict:** `tested in part`
- **Tests:**
  - `test/abuse:TestAB04_ControlTransport_OversizedMessageRejected`
  - `test/abuse:TestAB04_ControlTransport_CollectionLimitsEnforced`
  - `test/abuse:TestAB04_ControlTransport_MalformedTruncatedAndFuzzed`
  - `test/abuse:TestAB04_P107_TranscriptAndProof_OversizedAndFuzzBoundaries`
  - `test/abuse:TestAB04_NetmapCompile_SizeLimitsAndDeltaBounds`
  - `test/abuse:TestAB04_LocalSocket_OversizedMalformedAndFuzzedRequests`
  - `test/abuse:TestAB04_LocalSocket_NetworkSelectionIsCanonicalAndBounded`
  - `test/packages:TestArchiveReadersRejectTruncationAndOversize`
- **Lab scripts and last run:**
  - None dedicated to malformed wire frames.
- **Not covered:** Long-running Phase 5 fuzzing campaigns (P5-05) have not run; `TestAB04_ControlTransport_MalformedTruncatedAndFuzzed` and `TestAB04_LocalSocket_OversizedMalformedAndFuzzedRequests` use fixed-seed mutation loops rather than sustained fuzzing. Post-denial DB/outbox assertions for every malformed live ENROLL frame remain incomplete.

## AB-05: Reconnect storm / netmap subscription flood

- **Promise:** Controller streams, TLS handshakes, proof verifications, and outbound queues are strictly bounded so stalled or flooding peers cannot exhaust resources or block healthy subscribers.
- **Verdict:** `tested in part`
- **Tests:**
  - `test/abuse:TestAB05_ControlTransport_StreamAndQueueLimits`
  - `test/abuse:TestAB05_ControlTransport_HandshakeAndUnaryDeadlines`
  - `test/abuse:TestAB05_ControlTransport_TLSAdmissionLimits`
  - `test/abuse:TestAB05_ControlTransport_VerificationPoolRateAndAttemptConsumption`
  - `test/abuse:TestAB05_ControlTransport_UntrustedSourceStillGloballyBounded`
  - `test/abuse:TestAB05_ControlTransport_StalledSend`
  - `test/abuse:TestAB05_ControlTransport_StalledSocketIsClosed`
  - `test/abuse:TestAB05_P107_AttemptLedger_BoundedCapsRetainedConsumedUntilTTL`
- **Lab scripts and last run:**
  - `test/lab/capacity.sh` (`MEMORY/records/2026-12-27-P2-11-round81-matrix-and-measurements.md`)
- **Not covered:** Trusted Cloudflare source attribution (SG-17) is deferred to Phase 5. Sustained multi-client saturation beyond 200 stalled clients and real-network outage storms are unmeasured. `TestAB05_ControlTransport_ManyStalledSubscribers` is recorded in `MEMORY/records/2026-12-31-P2-P3-round116-stalled-clients-and-redaction-lab.md` but was not opened in this pass.

## AB-06: Disco spoofing to hijack a peer path

- **Promise:** Only authenticated disco replies bound to the peer's unique disco key and active probe context can confirm or move a direct path, and WireGuard identity remains required on every path.
- **Verdict:** `tested in part`
- **Tests:**
  - `internal/controller/store/sqlite:TestSetNodeDiscoKeyRegistersOnce`
  - `internal/controller/store/sqlite:TestSetNodeDiscoKeyRefusals`
  - `internal/controller/store/sqlite:TestAB06_DiscoKeyOfAnotherNodeRefused`
- **Lab scripts and last run:**
  - `test/lab/disco.sh` (`MEMORY/records/2026-12-23-P2-03-P2-06-round76-agent-paths.md`)
  - `test/lab/upgrade.sh` (`MEMORY/records/2026-12-27-P2-11-round81-matrix-and-measurements.md`)
- **Not covered:** One Windows 11 run used a direct path (W-04) without attacks on disco. macOS runs do not exist. Additional unit tests in `test/abuse` and `internal/agent/wg` are listed in `MEMORY/records/P2-ab-coverage.md` but were not re-read in this pass.

## AB-07: Candidate injection / reflection

- **Promise:** Forbidden, malformed, and cross-network candidates are rejected before publication or probing, probe rates and destination tables are strictly bounded, and no path is used without an authenticated response.
- **Verdict:** `tested in part`
- **Tests:**
  - `internal/candidateaddr:TestParse`
  - `internal/candidateaddr:TestAB07_CandidateAddr_AllowedAndRefusedRanges`
  - `internal/candidateaddr:FuzzParseCandidate`
- **Lab scripts and last run:**
  - `test/lab/candidates.sh` (`MEMORY/records/2026-12-23-P2-03-P2-06-round76-agent-paths.md`)
- **Not covered:** Real-network amplification and third-party reflection outside the synthetic Linux VM lab are untested. Windows and macOS runs do not exist.

## AB-08: Unauthenticated or expired-token relay use

- **Promise:** Relays reject missing, forged, expired, revoked, or wrong-scope tokens before forwarding anything, and active sessions terminate on expiry or revocation.
- **Verdict:** `tested in part`
- **Tests:**
  - Phase 2 tests were not opened in this pass; see `MEMORY/records/P2-ab-coverage.md` for the Phase 2 source map.
  - `test/runbooks:TestAB08_AB09_CompromisedRelayRunbookExercise`
- **Lab scripts and last run:**
  - `test/lab/relay.sh` (`MEMORY/records/2026-12-30-P4-08-round104-alert-exercise.md`)
  - `test/lab/alerts.sh` (`MEMORY/records/2026-12-30-P4-08-round104-alert-exercise.md`)
- **Not covered:** UDP relay forwarding is deferred (ADR-168); only TCP/TLS forwarding exists. Phase 2 token tests were not re-opened line by line here, so this verdict is conservative.

## AB-09: Relay operator traffic analysis

- **Promise:** Relays forward only WireGuard ciphertext with no plaintext user payload or node-identifying metric labels, while inherent metadata visibility (IPs, pairing, timing, sizes) is documented as a residual risk.
- **Verdict:** `accepted limit`
- **Tests:**
  - Phase 2 tests were not opened in this pass; see `MEMORY/records/P2-ab-coverage.md` for `TestAB09_RelayForward_NoPlaintextOrIdentifiers` and `TestAB09_WG_ChangedRelayPacketIsDropped`.
  - `test/runbooks:TestAB08_AB09_CompromisedRelayRunbookExercise`
- **Lab scripts and last run:**
  - `test/lab/relay.sh` (`MEMORY/records/2026-12-30-P4-08-round104-alert-exercise.md`)
  - `test/lab/exit.sh` (`MEMORY/records/2026-12-29-P4-05-round97-exit-nodes.md`)
- **Not covered:** A relay operator inherently sees peer public addresses, pairing, packet timing, and sizes. Covert logging by a malicious operator cannot be prevented by tests.

## AB-10: Downgrade or plaintext fallback

- **Promise:** Control, proxy, and overlay paths enforce TLS 1.3 and WireGuard encryption, negotiate supported protocol versions strictly, and fail closed without plaintext fallback when secure paths fail.
- **Verdict:** `tested in part`
- **Tests:**
  - `test/abuse:TestAB10_ControlTransport_NoTLS12OrPlaintextFallback`
  - `test/abuse:TestAB10_ControlTransport_VersionHelloNegotiationAndMismatch`
  - `test/abuse:TestAB10_ControlTransport_HTTPConnectRejectsTLSInspectionAndFallback`
  - `test/abuse:TestAB10_NetmapCompile_EndpointUpdatePreservesAuthDigestAndDeltaDeterminism`
  - `test/abuse:TestAB10_Runtime_FailedSetupLeavesNothingPermissive`
- **Lab scripts and last run:**
  - `test/lab/proxy.sh` (`MEMORY/records/2026-12-30-P2-P3-round114-proxy-lab-and-test-gaps.md`)
  - `test/lab/upgrade.sh` (`MEMORY/records/2026-12-27-P2-11-round81-matrix-and-measurements.md`)
  - `test/lab/multipath.sh` (`MEMORY/records/2026-12-30-P2-P3-round115-two-paths-and-test-gaps.md`)
- **Not covered:** Origin mTLS verification behind Cloudflare Tunnel (ADR-084, SG-17) is deferred to Phase 5. One Windows 11 run covers a lost network, a killed agent and a restart without the controller (W-04, W-07). macOS runs (M-03, M-04, M-07) do not exist.

## AB-11: ACL bypass through policy compilation

- **Promise:** Policies default to deny, compile strictly per node and direction, and are enforced on every packet by the receiving agent regardless of sender behavior.
- **Verdict:** `tested in part`
- **Tests:**
  - `internal/controller/policy:TestAB11_CompileViewDirections`
  - `internal/agent/filter:TestAB03_AB11_NFTServicePackets`
- **Lab scripts and last run:**
  - `test/lab/acl.sh` (`MEMORY/records/2026-12-29-P4-05-round97-exit-nodes.md`)
  - `test/lab/subnet.sh` (`MEMORY/records/2026-12-28-P4-04-round95-subnet-routes.md`)
  - `test/lab/exit.sh` (`MEMORY/records/2026-12-29-P4-05-round97-exit-nodes.md`)
- **Not covered:** Receiving-agent enforcement is verified on Linux, and in one Windows 11 run with a peer whose own filter was off (W-05). macOS runs (M-05) do not exist.

## AB-12: Unauthorized peer-list disclosure

- **Promise:** Snapshots, deltas, and DNS views contain only peers authorized by the recipient's compiled policy and network, and unrelated or cross-network peers remain absent.
- **Verdict:** `tested in part`
- **Tests:**
  - `test/abuse:TestAB12_NetmapCompile_MinimalReciprocalVisibilityAndCrossNetworkIsolation`
- **Lab scripts and last run:**
  - `test/lab/dns.sh` (`MEMORY/records/2026-12-29-P4-05-round97-exit-nodes.md`)
  - `test/lab/subnet.sh` (`MEMORY/records/2026-12-28-P4-04-round95-subnet-routes.md`)
- **Not covered:** A malicious peer cannot be made to forget peers it was previously allowed to see. Windows and macOS runs do not exist.

## AB-13: Node-key expiry bypass

- **Promise:** Expired node keys lose access after the configured expiry and lease cutoff during active traffic, reconnect, outage, restart, and clock skew without regaining access from cached state.
- **Verdict:** `tested in part`
- **Tests:**
  - `test/abuse:TestAB13_Runtime_OutageValidLeaseThenExpiryClosesGate`
  - `test/abuse:TestAB02_P107_Challenge_ExpiredOrDisabledOrRemovedNodeDenied`
  - `test/runbooks:TestAB13_CompromisedNodeRunbookExercise`
- **Lab scripts and last run:**
  - `test/lab/join.sh` (`MEMORY/records/2026-12-28-P4-02-round96-console-foundation.md`)
  - `test/lab/exit.sh` (`MEMORY/records/2026-12-29-P4-05-round97-exit-nodes.md`)
  - `test/lab/lease.sh` (`MEMORY/records/2026-12-31-P1-round123-lease-lab.md`)
- **Not covered:** A restart with a clock that was set back is tested in process only (ADR-115, PG-49). One Windows 11 run covers expiry, sign-in again and removal (W-07). macOS runs (M-07, M-09) do not exist.

## AB-14: Admin session theft / console CSRF

- **Promise:** Admin sessions use protected cookies with strict Origin and session-bound CSRF validation on state-changing requests and terminate immediately on logout, expiry, or credential/role changes.
- **Verdict:** `tested in part`
- **Tests:**
  - None re-opened in this pass; see `MEMORY/records/P3-ab-coverage.md` and `MEMORY/records/2026-12-28-phase-3-exit-evidence.md` for `TestAB14_HostileOriginAndCSRF` and `TestAB14_ChangesEndAllSessions`.
- **Lab scripts and last run:**
  - None; browser suite ran locally against a local controller (`MEMORY/records/2026-12-29-P4-03-round98-console-administration.md`).
- **Not covered:** A stolen valid session remains usable until expiry or revocation (ADR-196). Real-time expiry, screen reader, released browsers, and console access through Cloudflare Tunnel remain open (PG-59).

## AB-15: Cross-network management API IDOR

- **Promise:** Every management API request enforces caller role, network scope, and resource ownership atomically, returning non-disclosing denials with no state change on cross-network access attempts.
- **Verdict:** `tested in part`
- **Tests:**
  - `internal/controller/store:TestAB15_RBACPermissionCells`
  - `internal/controller/store:TestAB15_RBACRolesDoNotMixAcrossNetworks`
  - `internal/controller/store:TestAB15_RBACGrantCeiling`
  - `internal/controller/httpapi:TestAB15_RBACRouteMatrix`
  - `internal/controller/httpapi:TestAB15_CrossTenantIDOR_User`
  - `test/abuse:TestAB15_RemoteManagementAPI_DeniedInP1`
  - `test/abuse:TestAB15_Network_CrossScopeAndNonEmptyDeleteRejected`
- **Lab scripts and last run:**
  - None; exercised via `httpapi`, `store`, and console Playwright tests (`MEMORY/records/2026-12-29-P4-03-round98-console-administration.md`).
- **Not covered:** Console runs on the lab VM use the placeholder build only (no Node on the VM). The two tests between networks cover every management route.

## AB-16: API token leakage / scope escalation

- **Promise:** API tokens are stored as hashes only, never logged, bounded to their issuer's network and roles at creation and use, and cannot mint stronger credentials or outlive role revocation.
- **Verdict:** `tested in part`
- **Tests:**
  - `internal/controller/httpapi:TestAB16_TokenScopeAndNetwork`
  - `internal/controller/httpapi:TestAB16_TokenRouteMatrix`
  - `internal/controller/httpapi:TestAB15_CrossTenantIDOR_APIToken`
  - `test/restore:TestAB13_AB15_AB22_RestoredControllerOneProcess`
  - `internal/controller/store/sqlite:TestAB16_TokenIsLimitedToItsMaker`
  - `internal/controller/store/sqlite:TestAB16_RoleChangesNeverWidenAToken`
- **Lab scripts and last run:**
  - None; agents do not use management API tokens (`MEMORY/records/2026-12-28-P4-01-round94-api-tokens.md`).
- **Not covered:** A stolen valid token can be used until expiry or revocation without source-address restriction.

## AB-17: DNS hijack through agent resolver

- **Promise:** Split-DNS routes cannot shadow the base domain or reserved zones, private and hidden names never leak upstream, and host resolver configuration is restored cleanly without overwriting external edits.
- **Verdict:** `tested in part`
- **Tests:**
  - `internal/dnsconf:TestAB17_SplitShadowRejected`
  - `internal/agent/hostdns:TestAB17_ResolvConfRestoreAndExternalEdit`
- **Lab scripts and last run:**
  - `test/lab/dns.sh` (`MEMORY/records/2026-12-29-P4-05-round97-exit-nodes.md`)
  - `test/packages/install/install.sh` (`MEMORY/records/2026-12-30-P4-09-round111-agent-from-packages.md`)
- **Not covered:** Plain `/etc/resolv.conf` in a namespace and single-node container `systemd-resolved` runs exist, but no real host with NetworkManager or systemd-networkd has run (PG-56). One Windows 11 run covers NRPT, split DNS and a crash (W-08). macOS `/etc/resolver` (M-08) runs do not exist.

## AB-18: Unapproved subnet advertisement

- **Promise:** Advertised subnet prefixes do not forward traffic or enter peer AllowedIPs until explicitly approved by an administrator for that exact prefix and permitted by policy, and overlaps are rejected.
- **Verdict:** `tested in part`
- **Tests:**
  - `test/abuse:TestAB18_AB19_RouteNeedsApprovalOfExactPrefix`
- **Lab scripts and last run:**
  - `test/lab/subnet.sh` (`MEMORY/records/2026-12-28-P4-04-round95-subnet-routes.md`)
- **Not covered:** Linux only. Windows and macOS do not support advertising subnet routes (PG-62) and have no client-side runtime runs.

## AB-19: Exit-node abuse

- **Promise:** Default routes (`0.0.0.0/0`, `::/0`) never install without per-family admin approval, policy allowance, and explicit client selection, and approved exit traffic fails closed if the exit disappears.
- **Verdict:** `tested in part`
- **Tests:**
  - `test/abuse:TestAB18_AB19_ExitNeedsApprovalPerFamily`
- **Lab scripts and last run:**
  - `test/lab/exit.sh` (`MEMORY/records/2026-12-29-P4-05-round97-exit-nodes.md`)
- **Not covered:** An approved exit node inherently sees plaintext traffic not encrypted by applications. Traffic between boot and agent start is not blocked. Windows and macOS exit support is absent (PG-62) and unrun.

## AB-20: Local socket privilege escalation

- **Promise:** The agent local control socket, key storage, staging files, and host admin CLI admit only root/Administrators and explicitly delegated operator groups, reject unsafe symlinks/modes, and expose no key-export operations.
- **Verdict:** `tested in part`
- **Tests:**
  - `test/abuse:TestAB20_LocalSocket_NoNetworkListener`
  - `test/abuse:TestAB20_CLI_UnauthorizedCallerDenied`
  - `test/abuse:TestAB20_LocalSocket_FilesystemBoundary`
  - `test/abuse:TestAB20_LocalSocket_UnprivilegedUserDenied`
  - `test/abuse:TestAB20_LocalSocket_PeerCredGateAndSanitizedDenialLog`
  - `test/abuse:TestAB20_LocalSocket_OperatorGroupAuthorizedOnlyForDefinedRPCs`
  - `test/abuse:TestAB20_ControllerAdminCLI_UnprivilegedUserDenied`
  - `test/abuse:TestAB20_AdminCLI_NonZeroEUIDDeniedBeforeDBAccess`
  - `test/abuse:TestAB20_KeyStorage_UnprivilegedUserDenied`
  - `test/abuse:TestAB20_KeyStorage_PermissiveOrWrongOwnerFailsClosed`
  - `test/abuse:TestAB20_KeyStorage_SymlinkAndHardlinkRejected`
  - `test/packages:TestAB20_ComposeHardening`
  - `test/abuse:TestAB20_LiveWALSHM_ProtectedWhileOpen`
- **Lab scripts and last run:**
  - `test/lab/overlay/run.sh` (`MEMORY/records/2026-12-30-P4-08-round104-alert-exercise.md`)
- **Not covered:** One Windows 11 run refused a normal user and a non-elevated administrator, admitted an operator, and refused a second server of the pipe (W-06). macOS `LOCAL_PEERCRED` runs on a Mac (M-06) do not exist. Non-root test runs skip the distinct-UID assertions.

## AB-21: Secrets in telemetry

- **Promise:** Private keys, pre-auth keys, API tokens, session cookies, passwords, and TOTP secrets never appear in logs, errors, metrics, responses, or packaged artifacts.
- **Verdict:** `tested in part`
- **Tests:**
  - `test/abuse:TestAB21_AdminAndAPIDenial_NoSecretsOrInternalsInOutput`
  - `test/abuse:TestAB21_LocalSocket_SecretsRedactedInResponsesErrorsAndLogs`
  - `test/abuse:TestAB21_LocalSocket_ADR099PayloadsExposeOnlyOperationalFields`
  - `test/abuse:TestAB21_PrivateKeysStayOnTheNode`
  - `test/packages:TestAB21_PackagesExcludePrivateKeyMaterial`
  - `test/abuse:TestAB21_KeyRotation_PrivateKeysNeverLeaveNode`
  - `test/abuse:TestAB21_KeyRotation_ScannerDetectsAllEncodings`
- **Lab scripts and last run:**
  - `test/lab/redaction.sh` (`MEMORY/records/2026-12-31-P2-P3-round116-stalled-clients-and-redaction-lab.md`)
- **Not covered:** Windows and macOS live telemetry redaction runs do not exist. The two tests of private keys scan enrollment and key rotation. Traffic of a long control stream is scanned in the lab only.

## AB-22: Controller database theft

- **Promise:** Live controller databases, WAL/SHM files, and encrypted backups restrict OS access, contain no node private keys or raw API tokens, separate keys from pepper, and restore safely under ADR-232.
- **Verdict:** `tested in part`
- **Tests:**
  - `internal/controller/serve:TestAB22_TOTPKeyMustDifferFromPepper`
  - `internal/controller/admin:TestAB22_BackupAndRestoreCommands`
  - `internal/controller/admin:TestRestoreOnCleanHostFromStandardInput`
  - `internal/controller/admin:TestRestoreRefusals`
  - `internal/controller/backup:TestReplaceCrashAfterEveryStepAndResume`
  - `internal/controller/backup:TestDecryptRejectsTamperingAndLimits`
  - `test/packages:TestAB22_BackupUnits`
  - `test/restore:TestAB13_AB15_AB22_RestoredControllerOneProcess`
  - `test/runbooks:TestAB22_StolenDatabaseRunbookExercise`
  - `test/abuse:TestAB20_ControllerAdminCLI_UnprivilegedUserDenied`
  - `test/abuse:TestAB20_LiveWALSHM_ProtectedWhileOpen`
- **Lab scripts and last run:**
  - `test/packages/install/pair.sh` with `restore`, in containers (`MEMORY/records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md`)
- **Not covered:** No restore on a real host. The response to a stolen database is exercised in process only; new files for the pepper and the TOTP key are not part of it. The test of live WAL and SHM files runs on Linux only.

## AB-23: Malicious update / unsigned binary

- **Promise:** Release artifacts are reproducible and signed, and the updater rejects unsigned, tampered, or wrong-key artifacts before installation.
- **Verdict:** `tested in part`
- **Tests:**
  - `internal/update:TestVerifyReleaseRefusesSignedOlderRelease`
  - `internal/update:TestVerifyReleaseRefusesManifestOfAnotherTarget`
  - `internal/update:TestVerifyReleaseRefusesBundleOfSameVersionDifferentDigest`
  - `internal/update/install:TestRunDefaultPolicyRefusesWithoutWriting`
  - `internal/update/install:TestRunTamperedFileLeavesTargetUnchanged`
  - `internal/update/install:TestRunCrashRecoveryAllPoints`
  - `internal/update/install:TestRunUnsignedManifestNeverParsed`
  - `test/packages:TestAB23_ChecksumRefusesChangedByte`
  - `test/packages:TestNFPMBuildsReproduciblePackages`
  - `test/runbooks:TestAB23_LeakedReleaseIdentityRunbookExercise`
- **Lab scripts and last run:**
  - `test/packages/install/update.sh`, in containers (`MEMORY/records/2026-12-31-P5-round119-incident-drills-and-updater-host-run.md`)
- **Not covered:** Signer identity custody (SG-09) is still open, and no signed release exists (P5-08, ADR-234). The updater ran with a real systemd service in containers and with synthetic signers only, not on a real host. Checksums alone do not authenticate a release against a supply-chain attacker.

## AB-24: Compromised controller admits a rogue node

- **Promise:** A compromised controller can invent membership and policy in 1.0 because offline-admin network lock is not part of 1.0 (ADR-233).
- **Verdict:** `accepted limit`
- **Tests:**
  - None; ADR-019 remains Proposed and ADR-233 explicitly defers network lock past 1.0.
- **Lab scripts and last run:**
  - None.
- **Not covered:** Controller compromise grants rogue membership and policy authority. Host hardening, backup custody, and audit review are the baseline mitigations.

## AB-25: Password / TOTP brute force

- **Promise:** Local accounts use bounded Argon2id hashing, mandatory TOTP for administrators, single-use TOTP/recovery codes, uniform failure responses, and rate limits/lockouts that survive restart.
- **Verdict:** `tested in part`
- **Tests:**
  - `internal/controller/serve:TestAB25_LoginThroughTheControllerListener`
  - `internal/controller/auth/loginlimit:TestAB25_LoginAttemptsAreLimited`
  - `internal/controller/auth/loginlimit:TestSlidingWindowAndClockRollback`
  - `internal/controller/auth/loginlimit:TestSourcePrefix`
- **Lab scripts and last run:**
  - None; exercised via controller listener and browser tests (`MEMORY/records/2026-12-28-phase-3-exit-evidence.md`).
- **Not covered:** Someone who knows a username can keep that account locked, and unattributed login floods can occupy password slots until trusted source attribution is resolved in Phase 5 (SG-17, ADR-195). Additional TOTP/recovery tests listed in `MEMORY/records/P3-ab-coverage.md` were not re-opened line by line in this pass.

## AB-26: Idle control stream keepalive abuse

- **Promise:** Keepalives are opt-in only after authentication, empty-payload, bounded by rate and queue/write deadlines, and malformed or agent-sent keepalive frames are rejected without state change.
- **Verdict:** `tested`
- **Tests:**
  - `test/abuse:TestAB26_ControlKeepalive_EmptyPayloadAndWrapperBounds_Wire`
  - `test/abuse:TestAB26_ControlKeepalive_AgentRateCapAndOrdering_Wire`
- **Lab scripts and last run:**
  - `test/lab/overlay/run.sh` (`MEMORY/records/2026-12-22-P1-14-round68-tunnel-run-and-stalled-streams.md`)
- **Not covered:** Windows and macOS agent keepalive runs do not exist.

## Findings: tests whose names suggest broader coverage than they provide

1. `test/abuse:TestAB15_RemoteManagementAPI_DeniedInP1` tests the unconfigured `httpapi.NewHandler()` handler returning 403 for all `/api/v1` paths. `TestAB15_CrossTenantIDOR_User` does that for every route.
2. `test/abuse:TestAB15_Network_CrossScopeAndNonEmptyDeleteRejected` tests frozen-network delete/update, uppercase UUID refusal, and missing-network delete through the host `admin` CLI. Two networks with an authenticated caller are covered by `TestAB15_CrossTenantIDOR_User`.
3. `test/abuse:TestAB04_ControlTransport_MalformedTruncatedAndFuzzed` uses fixed malformed inputs and a seeded mutation loop, not a sustained fuzz campaign.
4. `test/abuse:TestAB04_LocalSocket_OversizedMalformedAndFuzzedRequests` uses fixed malformed inputs and a 2,500-iteration fixed-seed mutation loop, not a sustained fuzz campaign. (Note: `MEMORY/records/P1-ab-coverage.md` still contains an older remark saying it checks only one oversized frame header.)
5. `test/packages:TestAB23_ChecksumRefusesChangedByte` checks SHA-256 tamper detection on a synthetic file, not cryptographic release-signature verification or updater refusal of unsigned binaries.
6. `test/abuse:TestAB20_ControllerAdminCLI_UnprivilegedUserDenied` closes SQLite before launching the unprivileged child, so it does not verify permissions on live WAL/SHM files created during active database use.
7. `test/abuse:TestAB18_AB19_RouteNeedsApprovalOfExactPrefix` and `test/abuse:TestAB18_AB19_ExitNeedsApprovalPerFamily` are store-level approval tests only; kernel packet enforcement is covered separately by `test/lab/subnet.sh` and `test/lab/exit.sh`.
