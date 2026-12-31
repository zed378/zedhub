# 04: Acceptance Evidence Map

Status: Drafted for P5-10 on 2026-12-31. **This document is not a release decision.** No CI pipeline exists (ADR-025), so do not treat any entry as a CI pass. Lab results come from a single shared Linux VM. The Windows agent ran W-01 to W-08 once on one Windows 11 Pro VM (build 26200, amd64) without sleep and resume; Windows 10 has no run. macOS runs (M-01 to M-10) do not exist.

This document maps `AC-01` through `AC-30` from [06-ACCEPTANCE-CRITERIA.md](../PLAN/06-ACCEPTANCE-CRITERIA.md) to exact Go tests, lab scripts, and recorded runs. It is checked by `test/evidence/acceptance_evidence_test.go`.

Verdicts (closed list):

- `met in the tested scope`: recorded runs and named tests satisfy the condition inside the explicitly named environment and design scope.
- `met in part`: meaningful recorded evidence exists, but missing platforms, unrun checks, open gaps, deferred CI, or missing external review leave part of the condition unproven.
- `not met`: no recorded passing run satisfies the required condition, or required work has not been finished and is not excluded from 1.0 by decision.
- `not in 1.0 by decision`: an accepted owner or delegated decision explicitly excludes the conditional or optional criterion from 1.0.

## Summary

| ID | Verdict | Main missing item |
|---|---|---|
| AC-01 | `met in part` | No CI pipeline exists (ADR-025, P0-08 blocked). |
| AC-02 | `met in the tested scope` | Shared Linux VM only; not a dedicated host (accepted for P0 by ADR-063). |
| AC-03 | `met in part` | Protobuf and `buf breaking` checks do not run in CI (ADR-025). |
| AC-04 | `met in the tested scope` | Phase 1 Linux controller/SQLite scope only. |
| AC-05 | `met in part` | Origin mTLS and trusted source headers (SG-17, ADR-084) deferred to Phase 5; macOS unrun. |
| AC-06 | `met in the tested scope` | Userspace `wireguard-go` on Linux lab only (ADR-118). |
| AC-07 | `met in part` | Live-tunnel S7 offline expiry and clock rewind have no lab run (ADR-115, PG-49(a), PG-57(a)). |
| AC-08 | `met in part` | macOS `LOCAL_PEERCRED` (M-06) and Windows 10 have no runs. |
| AC-09 | `met in the tested scope` | Shared Linux VM lab matrix only; real networks untested. |
| AC-10 | `met in part` | UDP relay deferred (ADR-168, PG-50); proxy lab uses a minimal test proxy only. |
| AC-11 | `met in part` | Real networks/routers, Windows sleep/resume, Windows 10, and macOS (M-04) are unrun. |
| AC-12 | `met in the tested scope` | Linux lab scope; relay metadata visibility is accepted under AB-09. |
| AC-13 | `met in part` | Trusted source attribution behind Cloudflare Tunnel is open (SG-17); optional OIDC (P3-03) unbuilt. |
| AC-14 | `met in part` | PG-59 open: released browsers, screen reader, real-time expiry, and Cloudflare Tunnel console access unrun. |
| AC-15 | `met in part` | macOS (M-05) and Windows 10 receiving-agent runs do not exist. |
| AC-16 | `met in part` | Live-tunnel S7 unrun (PG-49(a)); macOS (M-07, M-09) and Windows 10 unrun. |
| AC-17 | `met in part` | No real Linux NetworkManager/systemd-networkd host (PG-56); macOS (M-08) and Windows 10 unrun. |
| AC-18 | `met in the tested scope` | Phase 3 SQLite/API scope; rollback and export limits closed in rounds 113 to 115. |
| AC-19 | `met in part` | Round 94 records no commit; full reopened fault matrix for every admin operation and token source restriction absent. |
| AC-20 | `met in part` | PG-59 open; final browser-tested commits not recorded; VM runs use the placeholder console build. |
| AC-21 | `met in part` | Linux only; Windows and macOS cannot advertise routes/exits or use an exit (PG-62). |
| AC-22 | `met in part` | Windows 10, Windows sleep/resume, Windows arm64 Wintun (PG-30), all macOS (M-01 to M-10), and mixed-OS E2E unrun. |
| AC-23 | `met in part` | Four alerts promtool-only; ARM install, real hosts, host-network Compose, MSI, and pkg unrun; Ubuntu 24.04 refused (PG-65). |
| AC-24 | `met in part` | Drill ran in containers on a tiny DB; no real-host restore. |
| AC-25 | `not in 1.0 by decision` | PostgreSQL and HA excluded from 1.0 (Q-04, Q-11, ADR-024; P5-01 and P5-02 dropped). |
| AC-26 | `not in 1.0 by decision` | Network lock excluded from 1.0 (ADR-019 Proposed, ADR-233; P5-04 dropped). |
| AC-27 | `met in part` | No signed release or signer custody (SG-09); updater ran only with a synthetic signer, in containers; no CI build (ADR-025). |
| AC-28 | `not met` | No external security review has happened. The fuzz campaign ran for 60 s per target. |
| AC-29 | `met in part` | One shared Linux VM with synthetic clients only; no Windows/macOS memory target or measurement. |
| AC-30 | `not met` | P5-09 is in progress; Phase 4 exit is still open; incident drills ran in process only. |

## AC-01: Repository module, pinned toolchain, and automated checks

- **Condition:** The repository has one Go module with a pinned toolchain, planned component entry points, and CI running lint, vet, staticcheck, gosec, govulncheck, and automated checks.
- **Verdict:** `met in part`
- **Evidence:**
  - `go.mod`
  - `MEMORY/records/2026-12-03-P0-phase-summary.md` (P0-01, P0-02, P0-05, P0-10; latest P0 lab commit `868c528`)
  - `MEMORY/records/2026-12-02-P0-05-build-matrix.md` (commit `d8a886a`, compilation only)
  - `MEMORY/DECISIONS.md` (ADR-025, ADR-063)
- **Missing:** No CI pipeline exists (ADR-025); P0-08 remains `BLOCKED` on that decision. Only local and shared-VM runs of `make check`, `make test`, and `make build-all` are recorded.

## AC-02: Reproducible NAT lab topology and raw UDP test

- **Condition:** The lab creates two isolated Linux nodes behind different NAT types, passes a raw UDP test, and defines reproducible full-cone, restricted-cone, port-restricted, symmetric, and CGNAT configs.
- **Verdict:** `met in the tested scope`
- **Evidence:**
  - `test/lab/run.sh`
  - `MEMORY/records/2026-12-03-P0-06-P0-07-lab-evidence-868c528.md` (commit `868c528`, 34 calibration assertions and two-member raw UDP)
  - `MEMORY/records/2026-12-03-P0-phase-summary.md`
- **Missing:** Runs used a shared Linux VM rather than a dedicated host; accepted for P0 exit by ADR-063.

## AC-03: Protobuf compatibility checks and signing skeleton

- **Condition:** Protobuf lint and `buf breaking` checks run in CI, reject a deliberate incompatible fixture change, and the signing skeleton does not claim a production release key exists.
- **Verdict:** `met in part`
- **Evidence:**
  - `scripts/proto-check.sh`
  - `test/packages:TestAB23_ChecksumRefusesChangedByte`
  - `MEMORY/records/2026-12-02-P0-04-protobuf-checks.md`
  - `MEMORY/records/2026-12-02-P0-09-release-signing.md`
  - `MEMORY/records/2026-12-03-P0-phase-summary.md`
- **Missing:** Protobuf lint and `buf breaking` do not run in CI (ADR-025). Checks run locally and on the lab VM through `make check` only.

## AC-04: Persistence across restart and enrollment key enforcement

- **Condition:** Networks, nodes, pre-auth keys, and stable per-node addresses persist across controller restart, invalid/expired/consumed single-use keys are rejected, and reusable-key behavior matches scope and expiry.
- **Verdict:** `met in the tested scope`
- **Evidence:**
  - `test/abuse:TestAB01_P105_Enrollment_BadRevokedExpiredAndOneShotPreAuthKey`
  - `test/abuse:TestAB01_P105_Enrollment_SameClientOpIDRetryDifferentMachineKeyRejected`
  - `test/abuse:TestAB01_P105_Enrollment_DisabledRemovedOrConflictMachineKeyRejected`
  - `test/abuse:TestAB01_PreAuthSingleUseRaceAndReplay`
  - `test/abuse:TestAB01_PreAuthExpiryRevocationWrongNetworkAndApproval`
  - `test/abuse:TestAB01_PreAuthKey_ReusableRespectsExpiryAndRevocation`
  - `test/abuse:TestAB03_IPAM_ConcurrentLowestFreeAndNoReuseAfterRemoval`
  - `test/lab/overlay/run.sh`
  - `MEMORY/records/2026-12-14-P1-13-round64-lab-script-hygiene.md` (commit `9d8a211`)
  - `MEMORY/records/2026-12-15-P1-13-round66-tests-and-spec-status.md`
  - `MEMORY/records/P1-exit-checklist.md` (Phase 1 exit accepted by ADR-163)
- **Missing:** Covered for the Linux controller/SQLite scope only.

## AC-05: Outbound TLS 1.3 control session and machine-key challenge auth

- **Condition:** `zedhubd` opens an outbound TLS 1.3 gRPC control session on controller port 443, proves machine-key identity with a server nonce, receives a netmap, reconnects with bounded backoff, and rejects replay and invalid authentication.
- **Verdict:** `met in part`
- **Evidence:**
  - `test/abuse:TestAB02_P107_Challenge_ReplayAttemptSingleUseEvenOnBadSigAndStreamBound`
  - `test/abuse:TestAB02_P107_Challenge_TamperedTranscriptDomainOrContextRejected`
  - `test/abuse:TestAB02_P107_Challenge_NonMatchingControllerIDAgentRejects`
  - `test/abuse:TestAB02_EnrollRPC_ConcurrentSiblingReplayCommitsOnce`
  - `test/abuse:TestAB05_Agent_ReconnectBackoffAndSingleStreamUnderControllerChurn`
  - `test/abuse:TestAB10_ControlTransport_NoTLS12OrPlaintextFallback`
  - `test/abuse:TestAB26_ControlKeepalive_EmptyPayloadAndWrapperBounds_Wire`
  - `test/lab/overlay/run.sh`
  - `MEMORY/records/2026-12-22-P1-14-round68-tunnel-run-and-stalled-streams.md` (commit `be62601`, real tunnel run under ADR-156)
  - `MEMORY/records/P1-exit-checklist.md`
- **Missing:** Origin mTLS verification and trusted source attribution behind Cloudflare Tunnel (SG-17, ADR-084) are deferred to Phase 5 (ADR-147). Same-stream concurrent gRPC proof races and macOS runs are missing.

## AC-06: Linux pair WireGuard IPv4/IPv6 overlay via CLI

- **Condition:** A target Linux lab pair, one behind NAT and one reachable, exchanges IPv4 and IPv6 traffic over WireGuard through CLI `up`, while `status`, `ping`, and `down` report or enact the corresponding state.
- **Verdict:** `met in the tested scope`
- **Evidence:**
  - `test/abuse:TestAB03_NetmapCompile_ExactHostAllowedIPsEndToEnd`
  - `internal/agent/filter:TestAB03_AB11_NFTServicePackets`
  - `test/lab/overlay/run.sh`
  - `MEMORY/records/2026-12-06-P1-round29-overlay-s1-s3.md`
  - `MEMORY/records/2026-12-14-P1-13-round64-lab-script-hygiene.md` (commit `9d8a211`)
  - `MEMORY/records/P1-exit-checklist.md`
- **Missing:** Tested with userspace `wireguard-go` on Linux only (ADR-118); kernel WireGuard backend is out of scope.

## AC-07: Controller restart continuity and SG-01 expiry boundaries

- **Condition:** Restarting the controller preserves established authorized tunnels on the last netmap, reconnection reconciles state without widening permissions, and expiry/revocation boundaries match the SG-01 contract.
- **Verdict:** `met in part`
- **Evidence:**
  - `test/abuse:TestAB13_Runtime_OutageValidLeaseThenExpiryClosesGate`
  - `test/abuse:TestAB13_Runtime_ManagedRestartDuringOutageRequiresFreshSnapshot`
  - `test/abuse:TestAB13_Runtime_WallClockJumpPastKeyCutoffClosesGate`
  - `test/abuse:TestAB13_NetmapReceiver_LeaseExpiryAndClockSkewFailClosed`
  - `test/lab/overlay/run.sh`
  - `MEMORY/records/2026-12-14-P1-13-round64-lab-script-hygiene.md` (commit `9d8a211`)
  - `MEMORY/records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md` (ADR-231 S6 update)
  - `MEMORY/records/P1-exit-checklist.md`
- **Missing:** Lab scenario S7 (offline lease expiry and backward clock rewind) has in-process evidence only under ADR-115; no live-tunnel S7 run exists (PG-49(a), PG-57(a)).

## AC-08: Local control socket permissions and secret redaction

- **Condition:** The local socket permits only root/Administrators and an explicitly configured operator group, unauthorized local callers cannot change privileged state, and diagnostics expose no credentials or private keys.
- **Verdict:** `met in part`
- **Evidence:**
  - `test/abuse:TestAB20_LocalSocket_NoNetworkListener`
  - `test/abuse:TestAB20_LocalSocket_UnprivilegedUserDenied`
  - `test/abuse:TestAB20_LocalSocket_OperatorGroupAuthorizedOnlyForDefinedRPCs`
  - `test/abuse:TestAB20_KeyStorage_UnprivilegedUserDenied`
  - `test/abuse:TestAB21_LocalSocket_SecretsRedactedInResponsesErrorsAndLogs`
  - `test/abuse:TestAB21_CLI_OutputAndErrorsRedactSecrets`
  - `test/abuse:TestAB21_PrivateKeysStayOnTheNode`
  - `test/lab/redaction.sh`
  - `MEMORY/records/2026-12-31-P2-P3-round116-stalled-clients-and-redaction-lab.md`
  - `MEMORY/records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md` (W-06 on Windows 11)
- **Missing:** macOS `LOCAL_PEERCRED` run (M-06) and Windows 10 runs do not exist. Non-root test runs skip the distinct-UID assertions.

## AC-09: Lab NAT pairing matrix and relay-to-direct upgrade

- **Condition:** Each defined lab NAT pairing connects through a secure path, direct except symmetric with symmetric, port-restricted, or CGNAT (ADR-184), with relay available from the first packet and later upgrade to a measured direct path.
- **Verdict:** `met in the tested scope`
- **Evidence:**
  - `test/lab/matrix.sh`
  - `test/lab/relay.sh`
  - `test/lab/upgrade.sh`
  - `MEMORY/records/2026-12-27-P2-11-round81-matrix-and-measurements.md` (commit `be7d487`, 25 of 25 ordered pairs: 20 direct, 5 relay; p95 direct setup 7.2 s vs 10 s target)
  - `MEMORY/records/P2-exit-checklist.md` (Phase 2 exit accepted by delegation, ADR-194)
- **Missing:** Shared Linux VM lab only; real ISPs and real NAT routers are untested.

## AC-10: TCP/TLS relay forwarding and token enforcement

- **Condition:** Relay TCP/TLS on port 443 transports ciphertext by destination node key (UDP deferred, ADR-168), and unknown, invalid, or expired relay tokens fail closed.
- **Verdict:** `met in part`
- **Evidence:**
  - `test/abuse:TestAB10_ControlTransport_HTTPConnectRejectsTLSInspectionAndFallback`
  - `test/lab/relay.sh`
  - `test/lab/proxy.sh`
  - `MEMORY/records/2026-12-23-P2-02-P2-05-round74-disco-and-relay.md`
  - `MEMORY/records/2026-12-30-P2-P3-round114-proxy-lab-and-test-gaps.md` (commit `a1db577`)
  - `MEMORY/records/2026-12-30-P4-08-round104-alert-exercise.md` (commit `f7773ef`)
  - `MEMORY/records/P2-exit-checklist.md`
- **Missing:** UDP relay forwarding is deferred to PG-50 (ADR-168). The proxy lab uses a minimal test proxy, not third-party proxy products or real networks (PG-53(e)).

## AC-11: Roaming recovery and router port-mapping protocols

- **Condition:** A node survives a lab network/IP change within the approved recovery-time target, and UPnP-IGD, NAT-PMP, and PCP are attempted when offered without being required for enrollment.
- **Verdict:** `met in part`
- **Evidence:**
  - `test/lab/roam.sh`
  - `test/lab/portmap.sh`
  - `test/lab/multipath.sh`
  - `MEMORY/records/2026-12-27-P2-11-round81-matrix-and-measurements.md` (commit `be7d487`)
  - `MEMORY/records/2026-12-30-P2-P3-round115-two-paths-and-test-gaps.md` (commit `a1db577`)
  - `MEMORY/records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md` (W-04 without sleep and resume)
  - `MEMORY/records/P2-exit-checklist.md`
- **Missing:** Lab fixtures only with no real routers or real networks (PG-53(e)). Windows sleep/resume did not run in W-04; Windows 10 and macOS (M-04) have no runs.

## AC-12: Relay loss fail-closed and safe diagnostics

- **Condition:** Loss of a relay exposes no plaintext or authentication bypass, selects an alternative when available or fails securely, and relay diagnostics disclose metadata limits without logging contents or secrets.
- **Verdict:** `met in the tested scope`
- **Evidence:**
  - `test/lab/relay.sh`
  - `test/lab/alerts.sh`
  - `test/lab/redaction.sh`
  - `MEMORY/records/2026-12-27-P2-11-round81-matrix-and-measurements.md` (commit `be7d487`)
  - `MEMORY/records/2026-12-30-P4-08-round104-alert-exercise.md` (commit `f7773ef`)
  - `MEMORY/records/2026-12-31-P2-P3-round116-stalled-clients-and-redaction-lab.md`
  - `MEMORY/records/P2-exit-checklist.md`
- **Missing:** Linux lab scope; inherent relay metadata visibility is an accepted residual risk under AB-09.

## AC-13: Local accounts, Argon2id, mandatory TOTP, and optional OIDC

- **Condition:** Local account passwords use Argon2id, global admins require TOTP, password/TOTP brute-force attempts meet the defense contract, and optional OIDC (if selected under Q-05) is tested.
- **Verdict:** `met in part`
- **Evidence:**
  - `internal/controller/serve:TestAB25_LoginThroughTheControllerListener`
  - `internal/controller/auth/loginlimit:TestAB25_LoginAttemptsAreLimited`
  - `internal/controller/auth/password:TestAB25_PasswordWorkIsBounded`
  - `internal/controller/httpapi:TestAB25_RequiredTOTPEnforcedNoBypass`
  - `internal/controller/httpapi:TestAB25_NetworkAdminNeedsTheSecondFactor`
  - `internal/controller/httpapi:TestAB25_FailuresLookTheSameAndLockTheAccount`
  - `internal/controller/httpapi:TestAB25_WrongCodesAreLimited`
  - `internal/controller/store/sqlite:TestAB25_TOTPStepAndRecoveryCodeAreSingleUse`
  - `MEMORY/records/2026-12-28-phase-3-exit-evidence.md` (commit `caedf4e`)
- **Missing:** Trusted source attribution behind Cloudflare Tunnel (SG-17) is still open, so unattributed login floods can occupy password slots. Optional OIDC (P3-03) is unbuilt under Q-05.

## AC-14: Sessions, CSRF, and management API RBAC

- **Condition:** Browser sessions and state-changing requests enforce the session and CSRF contract, and every management request enforces global/network role and network ownership without trusting UI visibility or caller-supplied network IDs.
- **Verdict:** `met in part`
- **Evidence:**
  - `internal/controller/httpapi:TestAB14_HostileOriginAndCSRF`
  - `internal/controller/httpapi:TestAB14_SessionTokenAndExactLimits`
  - `internal/controller/httpapi:TestAB15_RBACRouteMatrix`
  - `internal/controller/httpapi:TestAB15_CrossTenantIDOR_User`
  - `internal/controller/store:TestAB15_RBACPermissionCells`
  - `internal/controller/store:TestAB15_RBACRolesDoNotMixAcrossNetworks`
  - `MEMORY/records/2026-12-28-phase-3-exit-evidence.md` (commit `caedf4e`)
  - `MEMORY/records/2026-12-29-P4-03-round98-console-administration.md`
  - `MEMORY/records/2026-12-31-P5-round118-updater-loads-and-abuse-tests.md`
- **Missing:** PG-59 remains open: real-time session expiry, released browsers, screen reader pass, and console access through Cloudflare Tunnel are unrun.

## AC-15: Versioned JSON ACL policy and receiving-agent enforcement

- **Condition:** Versioned JSON ACL policy is parsed, validated, and checked against its assertions before activation, every receiving agent enforces the compiled inbound filter on every packet, and denied peers are absent from that node's netmap.
- **Verdict:** `met in part`
- **Evidence:**
  - `internal/controller/policy:TestPolicyParserRefusals`
  - `internal/controller/policy:TestAB04_PolicyParserBounds`
  - `internal/controller/policy:TestAB11_CompileViewDirections`
  - `internal/controller/policy:TestAB12_CompileViewHidesUnrelated`
  - `internal/controller/store/sqlite:TestPolicyPublishAtomicAfterReopen`
  - `internal/agent/filter:TestAB03_AB11_NFTServicePackets`
  - `test/abuse:TestAB03_NetmapCompile_ExactHostAllowedIPsEndToEnd`
  - `test/abuse:TestAB12_NetmapCompile_MinimalReciprocalVisibilityAndCrossNetworkIsolation`
  - `test/lab/acl.sh`
  - `MEMORY/records/2026-12-28-phase-3-exit-evidence.md` (commit `caedf4e`)
  - `MEMORY/records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md` (W-05 on Windows 11)
- **Missing:** Receiving-agent enforcement has not run on macOS (M-05) or Windows 10.

## AC-16: Node lifecycle states, key expiry, and private-key locality

- **Condition:** Pending, active, expired, disabled, and removed states follow the lifecycle contract, approval and key expiry cannot be bypassed, and private machine, node, and disco keys remain on their generating node.
- **Verdict:** `met in part`
- **Evidence:**
  - `internal/controller/challenge:TestAB01_LoginNeedsAConfirmedCode`
  - `internal/controller/challenge:TestAB02_RotationNeedsTheMachineOfTheNode`
  - `internal/controller/store/sqlite:TestAB13_ExpiryMarginAndSweep`
  - `internal/controller/store/sqlite:TestAB13_RotateNodeKey_KeepsExpiry`
  - `test/abuse:TestAB13_Runtime_OutageValidLeaseThenExpiryClosesGate`
  - `test/abuse:TestAB21_PrivateKeysStayOnTheNode`
  - `test/abuse:TestAB21_KeyRotation_PrivateKeysNeverLeaveNode`
  - `test/lab/join.sh`
  - `MEMORY/records/2026-12-28-phase-3-exit-evidence.md` (commit `caedf4e`)
  - `MEMORY/records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md` (W-07 on Windows 11)
- **Missing:** Live-tunnel S7 offline expiry has no lab run (PG-49(a), PG-57(a)). macOS (M-07, M-09) and Windows 10 have no runs.

## AC-17: Local internal DNS and split DNS

- **Condition:** The local resolver answers authorized internal names under `<node>.<network>.<base-domain>`, supports configured split DNS, and forwards other queries to the previous host resolver without unauthorized DNS policy changes.
- **Verdict:** `met in part`
- **Evidence:**
  - `internal/dnsconf:TestAB17_SplitShadowRejected`
  - `internal/agent/dns:TestDNSInternalResolution_AAAAPTR`
  - `internal/agent/dns:TestAB17_SplitFailureNoFallback`
  - `internal/agent/dns:TestAB17_PrivateNamesNeverForwarded`
  - `internal/agent/hostdns:TestAB17_ResolvConfRestoreAndExternalEdit`
  - `test/lab/dns.sh`
  - `test/packages/install/install.sh`
  - `MEMORY/records/2026-12-28-phase-3-exit-evidence.md` (commit `caedf4e`)
  - `MEMORY/records/2026-12-30-P4-09-round111-agent-from-packages.md`
  - `MEMORY/records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md` (W-08 on Windows 11)
- **Missing:** No real Linux host with NetworkManager or systemd-networkd has run (PG-56). macOS `/etc/resolver` (M-08) and Windows 10 have no runs.

## AC-18: Transactional audit events and scoped audit API

- **Condition:** Every state-changing admin action records an audit event in the same transaction as its persistent mutation, P3 audit API access respects roles and network scope, and failures roll back consistently.
- **Verdict:** `met in the tested scope`
- **Evidence:**
  - `internal/controller/store:TestAuditCatalog_AllMutationsCovered`
  - `internal/controller/store/sqlite:TestSQLite_AuditFaultMatrixAfterReopen`
  - `internal/controller/store/sqlite:TestSQLite_RollbackMatrixAfterReopen`
  - `internal/controller/httpapi:TestAuditAPI_MutationRouteMatrix`
  - `internal/controller/httpapi:TestAB15_AuditAPI_ScopeMatrix`
  - `internal/controller/httpapi:TestAB15_RefusalsChangeNoRow`
  - `MEMORY/records/2026-12-28-phase-3-exit-evidence.md` (commit `caedf4e`)
  - `MEMORY/records/2026-12-30-P2-P3-round114-proxy-lab-and-test-gaps.md`
  - `MEMORY/records/2026-12-30-P2-P3-round115-two-paths-and-test-gaps.md`
- **Missing:** Covered for the Phase 3 SQLite/API scope; rollback matrices and export limits closed in rounds 113 to 115.

## AC-19: Scoped management API tokens

- **Condition:** API tokens respect explicit scopes, role/network limits, and lifecycle controls, while plaintext token values are excluded from persisted hashes, diagnostics, and test output.
- **Verdict:** `met in part`
- **Evidence:**
  - `internal/controller/httpapi:TestAB16_TokenScopeAndNetwork`
  - `internal/controller/httpapi:TestAB16_TokenRouteMatrix`
  - `internal/controller/httpapi:TestAB15_CrossTenantIDOR_APIToken`
  - `internal/controller/store/sqlite:TestAB16_TokenIsLimitedToItsMaker`
  - `internal/controller/store/sqlite:TestAB16_RoleChangesNeverWidenAToken`
  - `internal/controller/store/sqlite:TestAB16_TokenLifecycle`
  - `MEMORY/records/2026-12-28-P4-01-round94-api-tokens.md`
  - `MEMORY/records/draft-phase-4-exit-evidence.md`
  - `MEMORY/records/2026-12-31-P5-round118-updater-loads-and-abuse-tests.md`
- **Missing:** Round 94 does not record a tested commit. A full reopened fault matrix for every admin operation and source-address restriction on tokens are absent.

## AC-20: Embedded web console API parity and accessibility

- **Condition:** The embedded console covers every admin capability of the REST API, every console action has an API equivalent, and loading, empty, denied, failure states, and the accessibility baseline are verified.
- **Verdict:** `met in part`
- **Evidence:**
  - `internal/controller/serve:TestConsole_SharesTheListenerWithoutHidingOtherServices`
  - `console/src/lib/contract.test.ts`
  - `MEMORY/records/2026-12-28-P4-02-round96-console-foundation.md` (commit `802061e`, VM placeholder only)
  - `MEMORY/records/2026-12-29-P4-03-round98-console-administration.md` (commit `7815470`, VM placeholder only)
  - `MEMORY/records/draft-phase-4-exit-evidence.md`
- **Missing:** PG-59 remains open: screen reader pass, released Chrome/Firefox/Safari/Edge, real-time session expiry, and console access behind Cloudflare Tunnel are unrun. Final browser-tested commits are not recorded; VM runs use the placeholder build.

## AC-21: Approved subnet routes and exit nodes

- **Condition:** A node cannot install an advertised LAN prefix or default exit route without admin approval and applicable ACL authorization, and AllowedIPs contain exactly peer addresses plus approved routes.
- **Verdict:** `met in part`
- **Evidence:**
  - `test/abuse:TestAB18_AB19_RouteNeedsApprovalOfExactPrefix`
  - `test/abuse:TestAB18_AB19_ExitNeedsApprovalPerFamily`
  - `test/lab/subnet.sh`
  - `test/lab/exit.sh`
  - `MEMORY/records/2026-12-28-P4-04-round95-subnet-routes.md` (commit `aa837b8`)
  - `MEMORY/records/2026-12-29-P4-05-round97-exit-nodes.md` (commits `0c52fc1` and `e4cf6ef`)
  - `MEMORY/records/draft-phase-4-exit-evidence.md`
- **Missing:** Linux lab only. Windows and macOS do not support advertising subnet routes or exits and cannot use an exit (PG-62).

## AC-22: Cross-platform E2E suite and architecture build matrix

- **Condition:** Linux, Windows, and macOS agents pass the cross-platform E2E suite using Wintun and utun, with builds covering ADR-016 architectures and controller/relay limited to Linux amd64/arm64.
- **Verdict:** `met in part`
- **Evidence:**
  - `MEMORY/records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md` (W-01 to W-08 on Windows 11 Pro build 26200, without sleep and resume)
  - `MEMORY/records/2026-12-30-P4-07-round107-macos-tunnel.md` (compiled only)
  - `MEMORY/records/2026-12-30-P4-09-round109-program-version.md`
  - `MEMORY/records/draft-phase-4-exit-evidence.md`
- **Missing:** Windows 10, Windows sleep and resume, Windows arm64 Wintun verification (PG-30), all macOS runs (M-01 to M-10), and mixed-OS E2E runs are unrun.

## AC-23: Packages, container images, metrics, logs, and alerts

- **Condition:** Planned packages, container images, and Compose/systemd deployment paths are exercised, and metrics, logs, and alerts expose operational failure without disclosing secrets or creating unbounded cardinality.
- **Verdict:** `met in part`
- **Evidence:**
  - `test/packages:TestAB20_PackagePathsModesOwnersAndMetadata`
  - `test/packages:TestAB20_ImageContentsAndConfig`
  - `test/packages:TestAB20_ComposeHardening`
  - `test/packages:TestAB21_ImagesExcludeSecrets`
  - `internal/obs/metrics:TestAB05_CardinalityRefusalIsAtomic`
  - `internal/obs/metrics:TestAB21_OnlyAllowlistedLabelsReachExposition`
  - `internal/relay/relaymetrics:TestAB09_PairCountDoesNotChangeSeries`
  - `test/lab/alerts.sh`
  - `test/packages/install/install.sh`
  - `test/packages/install/images.sh`
  - `MEMORY/records/2026-12-30-P4-08-round102-metrics-and-alerts.md` (commit `716e182`)
  - `MEMORY/records/2026-12-30-P4-08-round104-alert-exercise.md` (commit `f7773ef`)
  - `MEMORY/records/2026-12-30-P4-09-round110-installation-tests.md`
  - `MEMORY/records/2026-12-30-P4-09-round111-agent-from-packages.md`
  - `MEMORY/records/2026-12-30-P4-09-round112-two-nodes-from-packages.md`
- **Missing:** Four of eleven alerts remain promtool-only. ARM installation, clean real hosts, host-network Compose, Windows MSI, and macOS pkg are unrun. Ubuntu 24.04 nftables 1.0.9 is refused (PG-65).

## AC-24: Controller backup and restore drill

- **Condition:** A protected controller backup restores membership, public keys, policy, accounts, and audit state into an isolated deployment, prevents accidental reintroduction of revoked access, and has approved retention and recovery objectives.
- **Verdict:** `met in part`
- **Evidence:**
  - `internal/controller/admin:TestAB22_BackupAndRestoreCommands`
  - `internal/controller/admin:TestRestoreOnCleanHostFromStandardInput`
  - `internal/controller/admin:TestRestoreRefusals`
  - `internal/controller/backup:TestReplaceCrashAfterEveryStepAndResume`
  - `internal/controller/backup:TestDecryptRejectsTamperingAndLimits`
  - `test/restore:TestAB13_AB15_AB22_RestoredControllerOneProcess`
  - `test/runbooks:TestAB22_StolenDatabaseRunbookExercise`
  - `test/packages/install/pair.sh`
  - `MEMORY/records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md` (commit `80f1de7`, 110 s container drill on 1 network and 2 nodes)
  - `MEMORY/records/2026-12-31-P5-round118-updater-loads-and-abuse-tests.md`
- **Missing:** No restore on a real host or on a larger database. The stolen-database exercise ran in process only, without rotating pepper and TOTP key files.

## AC-25: Conditional PostgreSQL backend and HA failover

- **Condition:** If Q-04/Q-11 approve PostgreSQL and HA, both backends pass the same repository suite and HA failover preserves invariants; otherwise record the owner-approved single-controller scope.
- **Verdict:** `not in 1.0 by decision`
- **Evidence:**
  - `MEMORY/DECISIONS.md` (ADR-004, ADR-024)
  - `TASKS/BACKLOG.md` (Q-04, Q-11, PG-20 closed)
  - `TASKS/PROGRESS.md` (P5-01 and P5-02 DROPPED)
- **Missing:** Excluded from 1.0 by owner decision (Q-11, ADR-024); 1.0 ships a single SQLite controller with encrypted backup and restore.

## AC-26: Optional network lock

- **Condition:** If ADR-019 network lock is approved and enabled, agents reject peers without the required trusted admin signature; otherwise documentation explicitly states the controller is fully trusted for membership.
- **Verdict:** `not in 1.0 by decision`
- **Evidence:**
  - `MEMORY/DECISIONS.md` (ADR-019 Proposed, ADR-233)
  - `TASKS/BACKLOG.md` (SG-08)
  - `TASKS/PROGRESS.md` (P5-04 DROPPED)
- **Missing:** Deferred past 1.0 by ADR-233. The controller remains fully trusted for membership, and AB-24 is documented as an accepted limit.

## AC-27: Reproducible signed releases and updater verification

- **Condition:** Release artifacts are reproducible from tagged source, signed under the Q-13 custody decision, accompanied by an SBOM and license disposition, and the updater rejects unsigned or tampered artifacts before installation.
- **Verdict:** `met in part`
- **Evidence:**
  - `internal/update:TestVerifyReleaseRefusesSignedOlderRelease`
  - `internal/update:TestVerifyReleaseRefusesManifestOfAnotherTarget`
  - `internal/update:TestVerifyReleaseRefusesBundleOfSameVersionDifferentDigest`
  - `internal/update/install:TestRunDefaultPolicyRefusesWithoutWriting`
  - `internal/update/install:TestRunTamperedFileLeavesTargetUnchanged`
  - `internal/update/install:TestRunCrashRecoveryAllPoints`
  - `internal/update/install:TestRunUnsignedManifestNeverParsed`
  - `test/packages:TestAB23_ChecksumRefusesChangedByte`
  - `test/packages:TestNFPMBuildsReproduciblePackages`
  - `test/packages/install/update.sh`
  - `MEMORY/records/2026-12-31-P5-round119-incident-drills-and-updater-host-run.md`
  - `MEMORY/records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md` (commit `0af5a7b`)
  - `MEMORY/records/2026-12-31-P5-round118-updater-loads-and-abuse-tests.md`
- **Missing:** Signer identity custody (SG-09) is open and no signed release exists. The updater refuses every source by default, and is tested with synthetic signers only. It ran with a real systemd service in containers of Debian 13 and Fedora 43, not on a real host. No CI builds exist (ADR-025).

## AC-28: Parser fuzzing campaign and external security review

- **Condition:** Every network parser has a size limit and fuzz evidence from its introducing phase, the P5 campaign exercises malformed and oversized inputs without unbounded reads, and an external security review leaves no open critical or high finding.
- **Verdict:** `not met`
- **Evidence:**
  - `docs/TESTING/03-PARSER-INVENTORY.md`
  - `scripts/fuzz.sh`
  - `test/abuse:TestAB04_ControlTransport_OversizedMessageRejected`
  - `test/abuse:TestAB04_ControlTransport_CollectionLimitsEnforced`
  - `test/abuse:TestAB04_ControlTransport_MalformedTruncatedAndFuzzed`
  - `MEMORY/records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md`
  - `MEMORY/records/2026-12-31-P5-round118-updater-loads-and-abuse-tests.md`
- **Missing:** No external security review has happened. The fuzz campaign ran once, for 60 s per target; 175 of the 198 targets ran on the code of round 118.

## AC-29: Performance, memory, and capacity measurements

- **Condition:** Direct setup, relay overhead, netmap fan-out, agent memory, controller capacity, and recovery measurements meet the approved target profile with the full environment and failures reported.
- **Verdict:** `met in part`
- **Evidence:**
  - `test/lab/perf.sh`
  - `test/lab/capacity.sh`
  - `test/lab/memory.sh`
  - `MEMORY/records/2026-12-27-P2-11-round81-matrix-and-measurements.md` (commit `be7d487`)
  - `MEMORY/records/2026-12-31-P5-round118-updater-loads-and-abuse-tests.md` (commit `31d0822`, ADR-236)
- **Missing:** All measurements come from one shared Linux VM with synthetic clients in one process and zero-delay links. Windows and macOS agent memory have no targets or measurements, and scales above Q-02 have no targets.

## AC-30: Operator procedures, disclosures, and phase gate closure

- **Condition:** Operator and user procedures match tested behavior, disclose reachable-infrastructure and controller-trust limits, cover enrollment, policy, diagnostics, backup, and incidents, and all earlier required phase gates are satisfied.
- **Verdict:** `not met`
- **Evidence:**
  - `test/runbooks:TestRunbookCommandsExist`
  - `test/runbooks:TestAB22_StolenDatabaseRunbookExercise`
  - `test/runbooks:TestAB01_LeakedPreAuthKeyRunbookExercise`
  - `test/runbooks:TestAB13_CompromisedNodeRunbookExercise`
  - `test/runbooks:TestAB08_AB09_CompromisedRelayRunbookExercise`
  - `test/runbooks:TestAB23_LeakedReleaseIdentityRunbookExercise`
  - `MEMORY/records/2026-12-31-P5-round118-updater-loads-and-abuse-tests.md`
  - `MEMORY/records/2026-12-31-P5-round119-incident-drills-and-updater-host-run.md`
- **Missing:** P5-09 is in progress. Phase 4 exit is still open pending hardware and checks. The drills for a leaked pre-auth key, a compromised node, a compromised relay, a stolen database and a leaked release identity ran in process only, not with people and real hosts.
