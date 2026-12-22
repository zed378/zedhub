# Phase 1 exit checklist mapped to evidence

**Closed: the owner accepted the Phase 1 exit on 2026-12-22 (ADR-163); open rest work is in PG-49. The text below is the review state before that decision.** Working document for owner review. Prepared by R39/U244, updated by R57/U572 and reconciled by R66/U564 on 2026-12-15. Phase 1 exit is not established. [R64](2026-12-14-P1-13-round64-lab-script-hygiene.md) and [PROGRESS](../../TASKS/PROGRESS.md) identify `9d8a211` as the tested revision. [R65](2026-12-15-P1-13-round65-document-consolidation.md) changed documentation only. R67 observed the live `abandoning` status on `a4ec6e4`. [R68](2026-12-22-P1-14-round68-tunnel-run-and-stalled-streams.md) ran the P1-14 tunnel test on `be62601` (ADR-156); both modes passed. S7 stays in process only.

## Authority and evidence rules

- [Roadmap](../../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md): Linux NATed/reachable pair exchanges WireGuard traffic; controller restart preserves the tunnel; P1 abuse tests pass.
- [Acceptance criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md): AC-04–AC-08 and the P1 part of AC-18.
- [P1 cards](../../TASKS/PHASE-1-CORE-OVERLAY.md), [global DoD](../../TASKS/00-TASK-CONVENTIONS.md), and [P1-13 evidence specification](../specs/P1-13-integration-and-abuse-suite.md) supply additional review obligations.
- [Decision log](../DECISIONS.md): ADR-063 accepts the shared VM for P0, not P1 completion; ADR-025 requires local evidence rather than CI; ADR-085 requires a real tunnel stream before P1 exit; ADR-119 permits that first stream experiment without origin mTLS but does not satisfy ADR-084/SG-17. ADR-115 accepts injected-clock S7 evidence; ADR-118 limits P1 to userspace WireGuard.
- ADR-140 permits at most one lost reconnecting probe, never two consecutive (initial value). ADR-141 to ADR-148 are Accepted (2026-12-08); ADR-147 assigns the required tunnel run to the operator, defers ADR-084/SG-17 to Phase 5 release acceptance and PG-33 to Phase 4. Deferral is not verification.

## Latest local gate inventory

The [R60](2026-12-14-P1-13-round60-compatibility-versioning.md) (`9b31e29`), [R61](2026-12-14-P1-13-round61-failure-injection.md) (`ddbd382`) and [R62](2026-12-14-P1-13-round62-regression-review.md) records report passing VM checks, race, root abuse and agent tests and overlay runs. [R63](2026-12-14-P1-13-round63-in-process-integration.md) reports check, root and overlay passes on `cb65e21`. Its race run failed in a shutdown fake and passed after the test fix on `e977e62`.

| R64 check on `9d8a211` | Recorded result and scope |
|---|---|
| Shared Linux VM, Go 1.27.5 | `make check`, `go test -race ./...` (54 packages), root `test/abuse` and agent tests passed. The record gives aggregate results without individual test logs or a `make build-all` result. |
| Overlay `202612141845291549411` | S1 to S6, S8, `abandon_pending_lifecycle` and P1-15 passed on rerun after the initial S2 timeout and controller fixes. Host routes, links and nftables ruleset were unchanged. |
| Privileged script tests | Negative, regression and interruption checks passed, including the overlay negative and interruption checks. |
| Windows | `go test ./...` passed. Windows and Linux golangci-lint checks reported no issues. |

### Historical [R57 gates](2026-12-08-P1-rounds41-57-adr141-148-and-lab.md)

Reported on 2026-12-08, shared lab VM, root except the explicitly unprivileged run. Exact raw output and numeric exit codes were not supplied to U572.

| Check | Revision | Observed result / limit |
|---|---|---|
| `sudo bash test/lab/overlay/run.sh` | `ea60464` | Run `202612081549301423015`: `controller_serve`, `s1_admin_setup`, `s1_cli_absent_daemon`, `s1_daemon_process_contract`, `s1_enroll`, `s2`, `s3`, `s4`, `s5` (`grant_revoke`, `node_revocation`, `revocation`), `s6_controller_restart`, `s8_teardown`, `abandon_pending_lifecycle` passed. `abandon_pending_status` pending; S7 in-process only (ADR-115). Host root IPv4/IPv6 routes, links and nftables ruleset unchanged. |
| S6 probe budget, same run | `ea60464` | `reconnecting_lost=1`, `max_consecutive_lost=1`; passes ADR-140. |
| `make build-all` | `ea60464` | Passed; compilation evidence only. |
| `make test-abuse` as root | `ea60464` | Passed for mapped AB-nn tests only; unimplemented cases remain incomplete. |
| `make test-abuse` as unprivileged `infra` | `ea60464` | Fails by design: root-only AB-20 socket tests skip, and the gate rejects skips. |
| `make check` | `4ed4b45` | Passed: pinned Go 1.27.4 gofmt, golangci-lint, vet, staticcheck, gosec, govulncheck, gitleaks, proto lint/drift and buf breaking against main's `proto/` via `BUF_BREAKING_AGAINST`. |
| Linux `go test -race ./...` | `4ed4b45` | Passed: 53 packages ok, exit 0 |
| Linux `go test -race ./...` | `615a4b8` | Passed: 53 packages ok, exit 0 |
| Earlier Linux `go test -race ./...` | `c40ad94` | Passed: 53 packages ok; does not prove the later revision. |

These results cover different revisions. No final-revision full-suite or Phase 1 acceptance claim follows.

## Exit criteria

| Criterion | Existing evidence and execution surface | Missing evidence / status | Owner |
|---|---|---|---|
| Linux pair exchanges WireGuard traffic (roadmap, AC-06) | R64 S1 to S4 and S8 passed. R29 records dual-stack userspace WireGuard over direct TLS control. | Retain capture and lifecycle assertions for the reviewed revision. | P1-09 to P1-13, coordinator |
| Controller restart preserves established tunnel (roadmap, AC-07) | R64 S5 and S6 passed within ADR-140. | Retain the restart trace. R64 gives no exact loss counts. | P1-08/P1-10/P1-13, coordinator |
| P1 abuse cases pass (roadmap, AC-04 to AC-08) | R64 root abuse and Linux race suites passed. | Check individual results, skips and unmapped cases. | P1-13, coordinator |
| Persistent networks/nodes/keys/addresses and invalid enrollment (AC-04) | R64 S1 and S6 passed alongside the repository and abuse suites. | Tie reopen, retry and invalid/expired/consumed/reusable-key assertions to individual results on one revision. Round 66 added `TestAB01_DistinctEnrollmentRefusedAfterReopen`, `TestAB01_ReusableExpirySurvivesReopen` and `TestAB03_RemovedAddressesAndPolicyRevisionSurviveReopen`. | P1-01/P1-04/P1-05, coordinator |
| TLS 1.3 outbound challenge/netmap/reconnect and replay refusal (AC-05) | R64 S1/S2 and S6 passed. The December 7 tunnel runs below demonstrate transport and update receipt. | The exit tunnel run passed ([R68](2026-12-22-P1-14-round68-tunnel-run-and-stalled-streams.md)). Review load, replay and fuzz evidence separately. | P1-06/P1-07/P1-08/P1-14, coordinator |
| Restricted socket and safe diagnostics (AC-08) | R64 root abuse tests passed. R57 records the unprivileged AB-20 skips. | Review permission and canary output. Windows Administrators runtime enforcement is P4. | P1-02/P1-11/P1-12, coordinator |
| Administrative mutation + audit atomicity (AC-18, P1 part) | R64 race and root abuse suites passed. | Retain transaction-fault output by operation, including rollback after reopen. Round 66 added `TestSQLite_AuditFaultMatrixAfterReopen` (13 writers). P3 audit API/RBAC is outside P1 acceptance. | P1-01/P1-03/P1-05, coordinator |
| Real Cloudflare Tunnel stream (ADR-085/119/147) | [2026-12-07 addenda](2026-12-07-P1-rounds36-40-hardening-and-audits.md): five-minute idle window passed twice after ADR-139 and update delivery verified twice through the real tunnel; transport evidence only. Exit run on `be62601`, 2026-12-22: enrollment, grant create and revoke, verified update delivery and a five-minute idle window passed ([R68](2026-12-22-P1-14-round68-tunnel-run-and-stalled-streams.md)). | None for the stream run. The coordinator ran it under ADR-156. | P1-14; coordinator |
| Origin authentication / trusted source metadata (ADR-084; SG-17) | Direct TLS/private-CA code/tests do not establish cloudflared client-certificate presentation. | **Deferred to Phase 5 release acceptance (ADR-147).** No trusted `CF-Connecting-IP` or origin-authentication claim permitted. | Product owner/operator; P1-06/P1-14 |

## Historical evidence index: rounds 27–38

These are statements in retained records/reports, not independently repeated results. The working tree was inspected at HEAD `c571c8522f2358c544ebc7b10b901f251d431aa0` on branch `wip/round-30` per the assignment. That SHA identifies this review's reference point, **not** the tested revision of every historical run. Each final bundle must identify its own exact tested revision; the round records below do not consistently provide one.

| Evidence source | Where it ran and observed result recorded there | Limits |
|---|---|---|
| [R27 bootstrap parts](2026-12-06-P1-round27-bootstrap-wiring-parts.md) | Shared Linux VM: `make check` 0; race tests 1517 pass / 44 skip; root abuse 321 pass / 0 skip; build-all 0; lab 42 assertions; nft packets 31 / matrix 61; root agent 988 pass / 4 skip. Four 60 s fuzz targets passed. | One epoch failure and lint issue were fixed and affected gates rerun; record explicitly says other gates were not rerun after those edits. No process bootstrap or S1–S8 run then. |
| [R28 bootstrap](2026-12-06-P1-round28-zedhubd-bootstrap.md) | Shared VM: check 0; race 1621 pass / 44 skip; root abuse 0; build-all 0; lab 42; nft 31 / 61; wg packets 3; root agent 1035 pass / 4 skip. Two bootstrap/view 60 s fuzz targets passed. | No S1–S8 execution, real enrollment or systemd service execution then. Shutdown deviation recorded for owner confirmation. |
| [R29 first overlay](2026-12-06-P1-round29-overlay-s1-s3.md) | Shared VM: race 1666 pass / 44 skip; root abuse zero skips; check/build 0; lab 42; nft 31 / 61; wg 3. First live controller/agent S1/S2/S3 pass, dual-stack direct WireGuard, TLS 1.3 without Cloudflare. | S4 failed then; S5–S8 not established. Component fuzz gaps explicitly retained. |
| [R30–33 epoch/controller/abandon](2026-12-07-P1-rounds30-33-epoch-controller-abandon.md) | Shared VM: check 0; race 1784 pass / 47 skip; root abuse 0; build 0; lab 42; nft 31 / 61; wg 3; root agent 1109 pass / 4 skip. | No accepted S5/S6/S8 or tunnel run. Later evidence supersedes earlier S4 failures. |
| [R34–35 close-only and S4](2026-12-07-P1-rounds34-35-version-refusal-abandon-lab.md) | Shared VM: check 0; race 1807 pass / 47 skip; root abuse 0; build 0; lab 42; nft 31 / 61; wg 3. Root control flake fixed and rerun ten times with race. S1–S3/S4(a–d)/S4(e1) pass. | S4(e2) failed then; latest R39 coordinator facts supersede this with S4(e1–e3) passing after barrier-aware waits. Record does not prove the current revision. |
| R36–37 [phase verification table](../../TASKS/PHASE-1-CORE-OVERLAY.md) and local reports in `.codex-runs/R37/` | Partial Windows tests, Linux cross-compilation and native fuzz checks were recorded; U213/U214/U215/U219/U221 add containment/parser/serve/socket/binding evidence. | Historical U244 inventory only; latest revision-specific Linux gates are above. A Linux test binary built on Windows is not a Linux execution. |
| R38 `.codex-runs/R38/U222.md`–`U231.md` | Reviews of runtime exit, tunnel tooling, metrics specification, netmap/admission/lifecycle/transport/storage/CLI DoDs, and platform stubs. U222 reports native runtime/bootstrap package passes; U231 reports six-target builds and targeted Windows passes. | U223 real execution refused; U224 is specification only. U225–U230 report pending test processes and/or shared-tree build failures; U226/U228 specifically report compile failures. U231 full vet matrix was incomplete. No current full-suite pass follows from these reports. |

R27 U146/U149/U150 and R25c U138 reports were read as historical component/planning evidence: they do not establish integrated operation. ADR-107–112 and later bootstrap records supersede several of their then-open composition questions. Earlier cleanup reports are historical; R57 supplies S8 and unchanged host root IPv4/IPv6 routes, links and nftables ruleset on `ea60464`.

## Overlay and tunnel scenario checklist

The scenario contract is [P1-13 sections 05, 20 and 21](../specs/P1-13-integration-and-abuse-suite.md). A scenario pass refers only to the supplied run, not every negative case mentioned by the specification.

| Scenario / obligation | Evidence available | What remains / owner |
|---|---|---|
| S1 enrollment and identity-bound retry | R64 S1, abandonment lifecycle and P1-15 omitted `controllerURL` passed. | Retain retry and rejection assertions. `abandon_pending_status` passed in R67 on `a4ec6e4` (ADR-143). |
| S2 netmap and minimal visibility | R64 S2 passed on rerun. R29 records ungranted C hidden from A/B. | Retain snapshot, delta, revision and visibility assertions for P1-08. |
| S3 allowed IPv4/IPv6 echo over WireGuard | R64 S3 passed. R29 covers NATed A and reachable B with userspace WireGuard (ADR-118). | Retain encrypted-underlay capture and CLI assertions for this pair. |
| S4 denial, spoof/fragment/protocol/reply rules and install failure | R64 S4 passed. R39 records S4(a) to S4(e3) including peer removal and barrier-aware waits. | Attach sanitized assertion output alongside the R64 race result. |
| S5 grant and node revocation | R64 S5 passed. R57 lists `grant_revoke`, `node_revocation` and `revocation`. | Retain the individual revocation assertions for review. |
| S6 controller restart and new history epoch | R64 S6 passed with the ADR-140 budget and checks for failed or early-ended workers and unclassified probes. | Retain the epoch, sequence and gate trace. The budget permits at most one lost reconnecting probe, never two consecutive. |
| S7 outage lease, key expiry and clock rewind | Injected-clock AB-13 cases appear below. R64 reports aggregate race and root suite passes. | Keep lab `result.txt` pending under ADR-115. Attach the in-process cutoff assertions without changing the shared VM clock. |
| S8 down, signals, interruption and cleanup | R64 S8 and interruption checks passed. Host routes, links and nftables ruleset were unchanged. | Retain lifecycle and cleanup assertions for run `202612141845291549411`. |
| Real tunnel long-lived stream and grant change | [2026-12-07 addenda](2026-12-07-P1-rounds36-40-hardening-and-audits.md): five-minute idle window passed twice after ADR-139 and update delivery verified twice through the real tunnel; transport evidence only. Both modes passed on `be62601` on 2026-12-22 ([R68](2026-12-22-P1-14-round68-tunnel-run-and-stalled-streams.md)). | None. Update receipt was verified, not only publication. The probe is a test client; packets between agents did not use the tunnel. |
| Origin mTLS and source attribution | ADR-084 defines private-CA origin/client certificates. | Deferred to Phase 5 release acceptance by ADR-147; SG-17 remains unresolved. Required tunnel evidence makes no origin-authentication or trusted source-header claim. |

## Named automated evidence to attach to the final run

R66/U564 matched all 31 named tests below to Go declarations. Attach individual results and platform skips alongside the R64 suite results. A declaration alone provides no execution evidence.

| Mapping | Concrete test inventory | Required execution / missing evidence owner |
|---|---|---|
| AC-04 / AB-01 | `TestAB01_PreAuthSingleUseRaceAndReplay`, `TestAB01_PreAuthExpiryRevocationWrongNetworkAndApproval` in [ab01_store_test.go](../../test/abuse/ab01_store_test.go), `TestAB01_P105_Enrollment_BadRevokedExpiredAndOneShotPreAuthKey` in [ab01_p105_enrollment_test.go](../../test/abuse/ab01_p105_enrollment_test.go), `TestAB01_PreAuthKey_ReusableRespectsExpiryAndRevocation` in [ab_enroll_gaps_test.go](../../test/abuse/ab_enroll_gaps_test.go). | Attach reopen, concurrent-write and live S1/S6 state assertions alongside R64 results. |
| AC-04 / AB-03 stable address ownership | `TestAB03_IPAM_ConcurrentLowestFreeAndNoReuseAfterRemoval` in [ab03_ipam_test.go](../../test/abuse/ab03_ipam_test.go). | Repository/concurrency evidence plus live exact-address assertions; P1-04/coordinator. |
| AC-05 / AB-02 replay and binding | `TestAB02_P107_Challenge_ReplayAttemptSingleUseEvenOnBadSigAndStreamBound` in [ab02_p107_challenge_test.go](../../test/abuse/ab02_p107_challenge_test.go); `TestAB02_EnrollRPC_ConcurrentSiblingReplayCommitsOnce` in [ab_enroll_rpc_test.go](../../test/abuse/ab_enroll_rpc_test.go). | Current Linux race and negative-auth output; live tunnel replay/auth requirements remain separate; P1-05/P1-07/coordinator. |
| AC-05 / AB-04 bounded parsers | [ab04_control_transport_test.go](../../test/abuse/ab04_control_transport_test.go) and `TestAB04_P105_PreAuthKey_MalformedOversizedParserBounded` in the P1-05 enrollment tests above. | See the [parser and fuzz inventory](#parser-and-fuzz-inventory). Attach target-specific campaign results and boundary assertions for the reviewed revision. |
| AC-05 / AB-05 bounded churn and source handling | `TestAB05_Agent_ReconnectBackoffAndSingleStreamUnderControllerChurn` in [ab_agent_reconnect_test.go](../../test/abuse/ab_agent_reconnect_test.go), `TestAB05_Netmap_ConcurrentSubscriptionFlood` in [ab_netmap_flood_test.go](../../test/abuse/ab_netmap_flood_test.go), `TestAB05_Challenge_UntrustedSourceHeadersIgnored` in enrollment gap tests above. | Attach churn and load assertions alongside R64 S6. Rejecting untrusted headers does not establish trusted source attribution. |
| AC-05 / AB-05 client that stops reading | `TestAB05_ControlTransport_StalledSend` in [ab05_stalled_send_test.go](../../test/abuse/ab05_stalled_send_test.go), `TestAB05_ControlTransport_StalledSocketIsClosed` in [ab05_stalled_socket_test.go](../../test/abuse/ab05_stalled_socket_test.go). | Passed in R68. ADR-158 accepts the 2 s limit. |
| AC-05 / AB-26 keepalive | `TestAB26_ControlKeepalive_*_Wire` and `TestAB26_ControlKeepalive_OptInIdleQueueAndDeadline` in [ab26_control_keepalive_test.go](../../test/abuse/ab26_control_keepalive_test.go), with the existing `TestAB26_*` tests. | Passed in R68. The five-minute idle window passed through the tunnel. |
| AC-06 / AB-03 and early AB-10/11/12 | `TestAB03AdmissionExactHosts`, `TestAB03AdmissionRejectsWideAllowedIPs`, `TestAB03_AB10_AB11_AB12_NFTPackets`, `TestAB03_AB11_NFTPacketMatrix`, `TestAB11_AB12_ApplyPathRevocation`. | Pair privileged nft/WG packet and admission assertions with R64 root agent, abuse and S3 to S5 results. |
| AC-07 / S7 / AB-13 boundary | `TestAB13_Runtime_OutageValidLeaseThenExpiryClosesGate`, `TestAB13_Runtime_ManagedRestartDuringOutageRequiresFreshSnapshot`, `TestAB13_Runtime_WallClockJumpPastKeyCutoffClosesGate` in [ab_runtime_test.go](../../test/abuse/ab_runtime_test.go); `TestAB13_NetmapReceiver_LeaseExpiryAndClockSkewFailClosed` in [ab_netmap_receiver_test.go](../../test/abuse/ab_netmap_receiver_test.go); `TestAB13_AdaptersEndOnLeaseAndKeyCutoff` in [ab_adapters_test.go](../../test/abuse/ab_adapters_test.go) (monotonic deadline only). | Injected-clock component/abuse results under ADR-045/115; coordinator must retain latest output and cutoff assertions. These do not prove live S6 continuity. |
| AC-08 / AB-20 | `TestAB20_KeyStorage_UnprivilegedUserDenied` in [ab20_node_key_storage_test.go](../../test/abuse/ab20_node_key_storage_test.go), `TestAB20_ControllerAdminCLI_UnprivilegedUserDenied` in [ab20_admin_cli_linux_test.go](../../test/abuse/ab20_admin_cli_linux_test.go), `TestAB20_LocalSocket_UnprivilegedUserDenied` in [ab_localsocket_linux_test.go](../../test/abuse/ab_localsocket_linux_test.go). | R64 reports a root abuse pass. R57 records the unprivileged gate failure on root-only socket skips. Retain per-test Linux permission results. |
| AC-08 / AB-21 | `TestAB21_Runtime_NoSecretsInErrorsAcrossLifecycleFailures` in runtime tests above; `TestAB21_LocalSocket_SecretsRedactedInResponsesErrorsAndLogs` in [ab_localsocket_test.go](../../test/abuse/ab_localsocket_test.go); `TestAB21_CLI_OutputAndErrorsRedactSecrets` in [ab_cli_test.go](../../test/abuse/ab_cli_test.go); `TestAB21_Agent_ControlClientDiagnosticsRedactAllSecrets` in reconnect tests above. | Full failure-path canaries and sanitized evidence scan remain review obligations; root mapped abuse result is scoped above. No raw-error exception is authorized. |
| AC-18 / AB-15, AB-21 | `TestAB01_AdminMutation_AuditFailureRollsBack` in [ab01_admin_test.go](../../test/abuse/ab01_admin_test.go); `TestAB01_AuditFailureRollsBackMutation` in enrollment gap tests above; `TestAB21_AdminAndAPIDenial_NoSecretsOrInternalsInOutput` in [ab15_admin_remote_test.go](../../test/abuse/ab15_admin_remote_test.go). | Real repository/admin transaction fault injection and no-success-on-rollback assertions; P1-01/P1-03/coordinator. P3 audit API access remains outside this P1 evidence. |

## Parser and fuzz inventory

R66/U564 found 104 Go `Fuzz*` declarations across the repository and R67 added five, including Linux-only files, tools and property tests. Package paths are relative to the module root. The bounds below are code limits. R27 and R28 record selected 60 s campaigns. R60 to R65 give no per-target campaign results for `9d8a211`. Ordinary test runs exercise seeds and cannot establish campaign duration or coverage.

| Package | Input or property and selected bounds | Functions |
|---|---|---|
| `internal/controlproto` | Control messages up to 1 MiB, serialized deltas up to 256 KiB, 49 peers per view, challenge transcripts and UUIDs | `FuzzDecodeAgentMessage`, `FuzzDecodeControllerMessage`, `FuzzDecodeSubscribeNetmapRequest`, `FuzzDecodeNetmapEnvelope`, `FuzzDecodeControlEnvelope`, `FuzzBoundedCodec`, `FuzzParseChallengeTranscript`, `FuzzParseChallengeTranscriptRaw`, `FuzzValidateCanonicalUUID` |
| `internal/netmapdigest` | Netmap digests | `FuzzNetmapDigests` |
| `internal/preauthkey` | Enrollment key syntax and round trip | `FuzzParse`, `FuzzGeneratedKeyRoundTrip` |
| `internal/agent/control` | Controller URL, proxy JSON (4 KiB), credentials (1 KiB), CONNECT response (16 KiB) | `FuzzParseControllerURL`, `FuzzControllerURLNormalization`, `FuzzParseProxyConfig`, `FuzzProxyJSON`, `FuzzProxyCredentials`, `FuzzProxyCredentialRoundTrip`, `FuzzParseHTTPConnectResponse`, `FuzzHTTPConnectReadBoundary` |
| `internal/agent/netmap` | Envelope decode, delta application and lease | `FuzzDecodeAndHandleNetmapEnvelope`, `FuzzNetmapDeltaProperties`, `FuzzNetmapLeaseBounds` |
| `internal/agent/admission` | Peer prefixes and gate lifetime | `FuzzAdmissionPrefixes`, `FuzzGateTTLMonotonic` |
| `internal/agent/install` | Receipt deadline | `FuzzAB13_ReceiptDeadlineSurvivesConversion` |
| `internal/agent/ping` | Address family and ICMP replies | `FuzzParseFamily`, `FuzzParseReply`, `FuzzReplyRoundTrip` |
| `internal/agent/wg` | UAPI handshake (64 KiB), netlink dump (256 KiB), attributes (64 KiB), headers and payloads | `FuzzHandshakeUAPI`, `FuzzHandshakeUAPIRoundTrip`, `FuzzHandshakeNetlink`, `FuzzHandshakeFamily`, `FuzzNetlinkDump`, `FuzzParseNetlinkPackets`, `FuzzParseAttrs`, `FuzzNetlinkPayloads`, `FuzzNetlinkAttributeRoundTrip`, `FuzzRawNetlinkAttributes`, `FuzzNetlinkHeaderRoundTrip`, `FuzzHandshakeNetlinkRoundTrip`, `FuzzAllowedIPReadbackRoundTrip` |
| `internal/agent/filter` | nft version, identifiers and table JSON (1 MiB) | `FuzzParseNFTVersion`, `FuzzFilterIdentifiers`, `FuzzTableReadback` |
| `internal/agent/localapi` | Frame and request JSON (64 KiB), peer selector (256 bytes), controller URL (2048 bytes), pre-auth key (128 bytes) | `FuzzLocalFrameHeader`, `FuzzLocalSocketDecode`, `FuzzLocalPingPayload`, `FuzzLocalUpEnvelope` |
| `internal/agent/lifecycle` | Local method payloads | `FuzzUpPayload`, `FuzzLocalPayloadDecoders` |
| `internal/agent/adapters` | Peer selection | `FuzzResolvePeerSelector` |
| `internal/agent/bootstrap` | Event fields and views | `FuzzAgentEventFields`, `FuzzBootstrapViewMaterialization` |
| `internal/agent/daemon` | View conversion | `FuzzViewAdapter` |
| `internal/agent/enrollflow` | Controller selection and binding | `FuzzResolveControllerURL`, `FuzzControllerBindingAgreement` |
| `internal/agent/config` | Agent JSON (4 KiB) | `FuzzParse` |
| `internal/agent/cafile` | CA bundle (64 KiB) | `FuzzBundle` |
| `internal/agent/identity` | Identity and pending JSON (4096 bytes) | `FuzzParse`, `FuzzParsePending` |
| `internal/agent/keys` | Key records (64 KiB file limit) and formatting | `FuzzKeyRecords`, `FuzzIdentityFormatting` |
| `internal/agent/state` | Protected record (`MaxRecordBytes`), UUID and boot ID | `FuzzProtectedRecord`, `FuzzUUIDDecoders` |
| `internal/cli/localclient` | Daemon response frame and envelope (1 MiB) | `FuzzLocalClientResponse` |
| `internal/strictjson` | Strict JSON check at both ends of the local socket (32 levels) | `FuzzCheck` |
| `internal/cli` | Up, down, status and ping results, secret input, arguments and URL | `FuzzUpOperationResult`, `FuzzDownOperationResult`, `FuzzCLIResult`, `FuzzCLISecretInput`, `FuzzCommandParsing`, `FuzzNormalizeController` |
| `internal/controller/admin` | Names, credential state, paths, and TLS certificate, key and client CA contents | `FuzzNetworkName`, `FuzzCredentialStateMonotonic`, `FuzzStoragePathNormalization`, `FuzzParseTLSKeyPairPEM`, `FuzzParseOriginClientCAPEM` |
| `internal/controller/challenge` | Challenge issue fields | `FuzzValidateIssueInput` |
| `internal/controller/httpapi` | HTTP requests | `FuzzHTTPBoundary` |
| `internal/controller/ipam` | IPv4 and IPv6 prefix validation | `FuzzValidateIPv4Prefix`, `FuzzValidateIPv6ULAPrefix` |
| `internal/controller/pepper` | Pepper file and secret copying | `FuzzPepperFile`, `FuzzSecretCopy` |
| `internal/controller/serve` | Serve options and TLS file reads (64 KiB each) | `FuzzServeConfiguration`, `FuzzServeArguments`, `FuzzServeOriginConfiguration`, `FuzzTLSFileRead`, `FuzzTLSReadFailureErasesBuffer` |
| `internal/controller/store` | IDs, metadata and page limits | `FuzzParseID`, `FuzzAuditInputValidateMetadata`, `FuzzPageRequestNormalizeLimitProperties` |
| `internal/controller/store/sqlite` | Endpoint, cursor and fixed-width fields | `FuzzNormalizeNumericEndpoint`, `FuzzDecodeTimeIDCursor`, `FuzzSQLiteFixedWidthDecoders` |
| `internal/controller/transport` | Source header | `FuzzParseCFConnectingIP` |
| `internal/diag` | Diagnostic text | `FuzzRedact`, `FuzzScanForSecretPatterns` |
| `internal/obs/metrics` | Counter updates | `FuzzCounterUpdates` |
| `cmd/zedhub-controller` | Serve argument output | `FuzzControllerServeArgumentOutput` |
| `cmd/zedhub-relay` | Argument handling | `FuzzRelayArguments` |
| `test/abuse` | Deployment unit files and netmap input | `FuzzDeployUnitParser`, `FuzzNetmapReceiverInput` |
| `test/lab/cmd/udpprobe` | Probe packet and endpoint | `FuzzDecode`, `FuzzEndpoint` |
| `test/lab/overlay/cmd/labtls` | Lab CA pool | `FuzzLabTLSLoadPool` |
| `test/lab/overlay/inject` | Capture and injection inputs | `FuzzLabCaptureParsers`, `FuzzLabInjectParsers` |
| `test/lab/tunnel/cmd/streamprobe` | Stream observations | `FuzzStreamObservation` |

### Phase 1 inputs without a matching target found

None known. R66 listed two: the `up` and `down` results in [Runner.render](../../internal/cli/output.go) and the TLS file contents in [controller startup](../../internal/controller/admin/admin.go). R67 added targets for both. The first one found a defect: the CLI accepted repeated keys and damaged text that the agent refuses ([record](2026-12-22-P1-13-round67-owner-decisions-and-live-abandoning.md)).

These are source coverage observations. They do not establish exhaustive branch coverage. For final review, pair each applicable parser with boundary rejection evidence and record the campaign revision, platform, target, duration and result.

## Card and global DoD review

| Obligation | Current evidence / required action | Owner |
|---|---|---|
| All P1 cards satisfied | Preserve existing WIP/REVIEW states; do not promote cards from this checklist. The tunnel run passed (ADR-156). Phase 1 exit belongs to the owner. | Coordinator/reviewer |
| P1-01/03/04/05 state, IPAM, enrollment, audit | Retain per-test admin/credential/reopen/rollback output alongside the scoped gate inventory. Backup and restore are P5-03 work and no Phase 1 exit condition (ADR-159). | Card owners/coordinator/product owner |
| P1-02 keys and storage | Historical root/ordinary-user AB-20/21 and fuzz evidence; R38 non-Linux stubs/builds are compile/refusal evidence only. Private-key locality/no-secrets assertions must stay in latest regression run. | P1-02/coordinator |
| P1-06/07 transport and identity | Direct TLS/challenge evidence and scoped gates above; retain per-test serve/bounds/source assertions. The passed tunnel run and Phase 5 origin-trust obligations remain distinct. | P1-06/P1-07/P1-14 |
| P1-08/09/10 netmap, admission, lifecycle | R64 S1 to S6 and S8 passed within the S6 budget. Retain AllowedIPs, default deny, receiving filter, gate/barrier and release-last assertions. ADR-154 settles PG-43. | Card owners/coordinator |
| P1-11/12/15 socket, CLI, controller selection | R64 S1, abandonment lifecycle and omitted `controllerURL` passed. The live `abandoning` status passed in R67. ADR-147 defers PG-33 to Phase 4. ADR-152 settles PG-41. | Card owners/coordinator |
| P1-16 keepalive | PROGRESS records in-process counters, R64 race, root abuse and lab passes, and December 7 transport evidence. Export waits for PG-27. The idle window passed again in R68. | P1-16/P1-14 |
| Tests and regression layers (global DoD 1 to 2) | R64 records check, race (54 packages), root tests and overlay passes on `9d8a211`. Preserve the R57 build and unprivileged abuse results with their original revisions. | P1-13/coordinator |
| Contract compatibility and migration (DoD 3, 9) | R64 records a `make check` pass. Retain migration, epoch and durability assertions separately from the aggregate gate. | Coordinator |
| Atomic audit (DoD 4) | AC-18 table above; state-changing admin operations must roll back audit/outbox/mutation together. | Controller card owners/coordinator |
| Secret handling and trust (DoD 5–7) | Canary/diagnostic scans, private-key locality, encrypted underlay and no unauthenticated/plaintext fallback remain required. Origin mTLS/SG-17 deferred to Phase 5 (ADR-147); no origin/source-identity claim. | P1-09/P1-14; owner |
| Parser bounds/fuzz (DoD 8) | Use the inventory above to index one-byte-over-limit refusal tests and campaign results. R67 added targets for the two input paths that had none. | P1-13/coordinator |
| Diagnostics and operations (DoD 10) | Fixed-category logging latest canaries; runtime observer shutdown and systemd cleanup evidence. R38 U224 metrics specification is not an exporter or metrics pass. | P1-10; U235/U246/U247/U248/coordinator |
| Quality/build checks (DoD 11; ADR-025) | Local host/toolchain/commit plus exact commands/exits, no CI claim. Linux privileged/race work not available to this Windows documentation unit. | Coordinator |
| Numeric claims (DoD 12) | ADR-098/110 budgets remain initial values; ADR-126 setup/fan-out/memory figures are targets. S6 loss is a coordinator-reported observation, not a measured performance acceptance campaign. | Coordinator/reviewer |
| Records/status/review consistency (DoD 13 to 14) | R65 identifies the task board as current. Keep P1-13 WIP and P1-14 TODO pending owner review. | Coordinator/product owner |
| Release/update obligations (DoD 15) | P0 signing skeleton disposition is ADR-063; no signed release/updater proof follows. Apply release checks if those surfaces change; do not expand P1 into future updater work. | Release owner/coordinator |

## Open items and evidence handoff

1. The **coordinator** should retain the reviewed revision, sanitized commands, exits, fixtures, tree status, CPU/RAM allocation, run ID and seed. R64 used Go 1.27.5 (ADR-149). Include actual OS, kernel, nftables, gcc, iproute2 and userspace WireGuard versions with the run. Keep the per-case AB/AC index, secret-pattern scan, encrypted-underlay summary, root route/link/firewall hashes and interruption cleanup output per P1-13 section 21.
2. The **coordinator** should retain S5/S6/S8 evidence for `9d8a211`, run `202612141845291549411`, including the outage, reconnect, epoch and sequence trace. Keep the observed one-probe loss attributed to R57 only.
3. **Coordinator:** preserve root/ordinary-user abuse distinction, incomplete unmapped cases and revision-specific limits. Attach any further parser/socket/systemd evidence without inheriting an old aggregate pass. P0 calibration is not overlay acceptance; root-network changes remain forbidden.
4. Done in [R68](2026-12-22-P1-14-round68-tunnel-run-and-stalled-streams.md): the coordinator ran the tunnel stream and update-receipt procedure (ADR-119, ADR-156). A later run follows the same rule: the hostname never enters the repository, logs or evidence.
5. **Product owner/operator:** carry ADR-084 origin mTLS and SG-17 to Phase 5 release acceptance (ADR-147), without claiming origin authentication or trusted `CF-Connecting-IP` in Phase 1.
6. The **coordinator and owner** should track the R65 open items, including PG-44 and name and machine-key reuse after pruning (ADR-142). PG-44 concerns P3-04. PG-33 is deferred to Phase 4. Report `abandon_pending_status` separately from the abandonment lifecycle, and S7 as in process only (ADR-115). Backup and restore moved to P5-03 (ADR-159).
7. **P1-14 reviewer/product owner:** review all above results and explicit unresolved-gap dispositions, then record the phase outcome. This checklist grants no P2 entry. Relay, arbitrary NAT traversal, DNS, accounts/full ACL compiler, console, updater and network lock remain later-phase obligations; ADR-019 stays Proposed.

U564 checked retained records, Go declarations and parser entry points offline. Execution results belong to the cited runs. The owner decides Phase 1 exit.
