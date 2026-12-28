# Round 88: join requests, approval and login with a code (P3-08)

Date: 2026-12-28. Decisions: ADR-205, ADR-206 and ADR-207, made by delegation of the owner, who can reopen them.

## What changed

- Migration 15 (`internal/controller/store/sqlite/migrations/00015_join_requests.sql`) is registered in `laterApplicationTables` (`migrations.go`), bringing the schema to 28 application tables. It creates `join_requests` (`STRICT`), partial unique indexes `join_requests_open_machine`, `join_requests_open_node_pubkey`, and `join_requests_code_hmac`, lookup/sweep indexes, and cross-table triggers `join_requests_no_existing_machine` and `nodes_no_open_enroll_machine`.
- `internal/joincode/joincode.go` generates and parses canonical 8-character login codes (`XXXX-XXXX`, 32-symbol alphabet, 40 bits CSPRNG, `initial value`), computes peppered HMAC-SHA-256 (`zedhub/join-code/v1\x00`), and computes the 128-bit dash-grouped machine fingerprint (`zedhub/machine-fingerprint/v1\x00`).
- Control protocol `1.3` (`proto/zedhub/control/v1/control.proto`, `internal/controlproto/{enroll,limits,validate,prescan}.go`): raises `MaxSupportedProtocolMinor` to `3`, adds `EnrollRequest.new_code`, `EnrollPendingState`, `EnrollPending`, and `ControllerMessage.enroll_pending` (max `512` wire bytes). `new_code` is allowed only on `1.3` with an empty `preauth_key`.
- Controller challenge and stream (`internal/controller/challenge/handler.go`, `internal/controller/transport/stream.go`, `internal/controller/serve/serve.go`): logins require configured accounts and `--public-origin` (`LoginOrigin`). The controller sends the code once when `new_code` is true and keeps no copy; `new_code` replaces an open code at most every `30 s` (`initial value`). A waiting device receives `EnrollPending`, holds no stream, and sends the same `EnrollRequest` again every `20 s` (`initial value`, `controlproto.EnrollPollInterval`).
- Repository (`internal/controller/store/joinrequests.go`, `internal/controller/store/sqlite/{repo_join,repo_enrollment,repo_accounts,repo_networks}.go`): adds `CreateJoinRequest`, `FindJoinRequestByCode`, `ConfirmJoinRequest`, `ApproveJoinRequest`, `RejectJoinRequest`, `GetJoinRequest`, `ListJoinRequests`, and `MaintainJoinRequests`. Limits (`initial values`): `16` `awaiting_user` per network, `256` total, `50` `awaiting_approval` per network, `10 min` code lifetime, `24 h` approval wait, `24 h` closed-row retention, `30 s` replace interval.
- Older agents (`1.0` to `1.2`) are refused in a network with `require_approval = true` (`store.ErrApprovalUnsupported`, gRPC `FailedPrecondition`). On protocol `1.3`, a pre-auth key with the exact same tags renews an existing `active` or `expired` node at once without a second approval (`ADR-206` points 4–5). On a `require_approval = true` network, new devices (including pre-auth key holders) wait in `awaiting_approval`, and single-use keys stay consumed on rejection or expiry.
- Maintenance (`internal/controller/serve/maintenance.go`): `maintainedPublisher.pass` calls `MaintainJoinRequests` (bounded by `MaxMaintenanceBatchRows`, `1000`, `initial value`), expiring overdue open requests (`outcome = 'expired'`, clearing `code_hmac`, actor `system:join-expiry`, action `join_request.expire`) and deleting closed rows older than `24 h` (`initial value`).
- Account deletion (`deleteUserTx`) calls `voidUserJoinRequestsTx` to void open requests confirmed by the deleted user or re-authenticating a node owned by that user (`reason: "userDeleted"`). Empty-network deletion (`DeleteNetwork`) calls `deleteNetworkJoinRequestsTx` (`reason: "networkDeleted"`).
- REST routes (`internal/controller/httpapi/{authroutes,joinroutes,networkroutes,problem,api}.go`):
  - `POST /api/v1/enrollments/lookup` and `POST /api/v1/enrollments/confirm` (session + `Origin` + `X-CSRF-Token`, no `Idempotency-Key`, shared `5/min` per-account limiter `joinLimit`). `confirm` uses `userCode` and `machineFingerprint`, not `requestId`. Malformed, unknown, expired, and unpermitted codes return the same `404`. Wrong fingerprint returns `409` (`urn:zedhub:problem:fingerprint-mismatch`).
  - `POST /api/v1/networks` and `PATCH /api/v1/networks/{net}` support `requireApproval`.
  - `GET /api/v1/networks/{net}/nodes?state=pending` lists `awaiting_approval` requests (`requestId`, no `nodeId`, separate cursor; refuses `tag` and `user` filters with `400`). Members see only requests they confirmed.
  - `POST /api/v1/networks/{net}/nodes/{node}/approve` (`node:approve`, plus `node:tag` if `tagIds` non-empty; `Idempotency-Key`) and `POST /api/v1/networks/{net}/nodes/{node}/reject` (`node:approve`, empty body, `Idempotency-Key`). `DELETE /api/v1/networks/{net}/nodes/{node}` did not change.
- Host commands (`internal/controller/admin/{admin,admin_join}.go`): adds `admin network update --require-approval=true|false`, `admin node pending`, `admin node approve [--tags]`, and `admin node reject`.
- Agent and CLI (`internal/agent/control/enroll.go`, `internal/agent/enrollflow/preparer.go`, `internal/agent/daemon`, `internal/cli/run.go`): adds `zedhub up --login` (mutually exclusive with `--preauth-key-file`, `--preauth-key-stdin`, and `--abandon-pending`), prints `login_origin`, `user_code`, local `machine_fingerprint`, and expiry once, and polls every `20 s` (`initial value`) with `new_code = false`. On `rejected`, `enrollment-pending.json` is removed; on `expired`, it stays. Both exit `5`. Interrupt while waiting exits `7`. First-call `BUSY` retries up to `40 s` (`initial value`). Pre-auth approval polls clone the key per call and clear it after use.
- Audit actions used: `join_request.create`, `join_request.confirm`, `node.approve`, `node.reject`, `join_request.expire`, `join_request.void` (and `node.reauth` on pre-auth renewal).

## Limits of this round

- Key rotation without a new login, `zedhub up --reauth`, and removal of a single expired peer are planned for round 89.
- The console page for confirming a login code is planned for P4-02; today a user confirms a code only through the REST routes.
- A device that knows the network ID can fill the `16` `awaiting_user` places of that network for `10 min` (`initial values`).
- Database restore invalidation of open login codes (ADR-205 point 11) is planned for P5-03; `00015_join_requests.sql` has no `'invalidated'` outcome yet.
- `joinLimit` enforces `5/min` per account only (not trusted source IP until Phase 5).
- A confirmation is audited as `join_request.confirm`, whether it activates the node or leaves the request waiting for approval.
- `store.ErrJoinRequestLimit` and `store.ErrMachineKeyUsed` map to generic `urn:zedhub:problem:conflict` (`409`) in REST.

## Verification

Commit `687d1c7`, Go 1.27.5. There is no CI (ADR-025).

| Check | Host | Result |
|---|---|---|
| `make check` | Lab VM, Linux amd64 | pass |
| `make test` with the race detector | Lab VM | pass |
| Root tests, with `TestAB01_LoginEndToEnd` and `TestAB01_ApprovalEndToEnd` | Lab VM | pass |
| Overlay lab (`make test-lab`) | Lab VM | pass |
| `test/lab/join.sh` and `test/lab/acl.sh` | Lab VM | pass, before the commit `687d1c7`; the other code was the same |
| golangci-lint for Windows and Linux, staticcheck, gosec, `scripts/proto-check.sh`, all tests without the race detector | Windows laptop | pass |
| `FuzzParse` 15 s, `FuzzBoundedCodec` 25 s | Windows laptop | pass |
| gitleaks over the new commits | Windows laptop | pass |

The race run on `403d67a` failed once in `TestClient_DiscoKeyRegisteredOncePerStreamAndRefusalKeepsIt`. The cause was older than this round (P2-02): the client sent its disco key before it published the stream session, so a fast answer found no session. Commit `687d1c7` publishes the session first.

Existing tests in the repository for this round:

- `internal/joincode/joincode_test.go`: `TestNewAndParse`, `TestMACAndFingerprint`, `FuzzParse`.
- `internal/controller/store/sqlite/join_test.go`: `TestSQLite_JoinRequests_SchemaConstraintsAndTriggers`, `TestSQLite_JoinRequests_InteractiveEnrollAndApproval`, `TestSQLite_JoinRequests_RetryAndKeyUniqueness`, `TestSQLite_JoinRequests_ClosedOutcomes`, `TestAB13_JoinRequests_PreAuthRenewsNode`, `TestSQLite_JoinRequests_Limits`, `TestSQLite_JoinRequests_PreAuthApprovalTagsAndRejection`, `TestSQLite_JoinRequests_ReauthAndRefusals`, `TestSQLite_JoinRequests_ListGuardAndMaintenance`, `TestSQLite_JoinRequests_AccountAndNetworkDeletion`, `TestSQLite_JoinRequests_FaultMatrixAfterReopen`.
- `internal/controller/challenge/login_test.go`: `TestAB01_LoginNeedsAConfirmedCode`, `TestLogin_ExpiredAndUnknownRequests`, `TestAB10_LoginRefusedForOldAgentsAndWithoutAccounts`, `TestAB02_LoginNeedsTheMachineProof`.
- `internal/controller/transport/login_test.go`: `TestAB05_WaitingDeviceHoldsNoStream`.
- `internal/controller/httpapi/joinroutes_test.go`: `TestJoinRoutes_HappyPathDirectActiveWithOwner`, `TestJoinRoutes_ApprovalPendingApproveAndReject`, `TestJoinRoutes_WrongFingerprintChangesNothing`, `TestJoinRoutes_RefusedCodesGiveEqual404`, `TestAB01_JoinRoutes_RateLimitAndCSRF`, `TestAB21_JoinRoutes_CodeNeverLeaked`.
- `internal/controller/httpapi/manage_test.go`: `TestAB15_RBACRouteMatrix`, `TestAB15_RBACHiddenAndMissingLookEqual`.
- `internal/controller/admin/admin_join_test.go`: `TestAdminJoin_NetworkSwitchPendingApproveReject`.
- `internal/agent/enrollflow/login_test.go`: `TestPrepareLogin_PendingRestartAndEnrolled`, `TestPrepareLogin_RejectedRemovesPendingExpiredKeepsPending`, `TestPrepareUp_PreAuthApprovalWaitsAndWipesKey`, `TestPrepareLogin_MapsOldControllerAndBusy`.
- `internal/agent/daemon/login_test.go`: `TestSupervisorUpLogin_PreservesPendingError`, `TestSupervisorUpLogin_UnsupportedOverlay`.
- `internal/cli/login_test.go`: `TestUpLogin_FlagExclusionsAndUsage`, `TestUpLogin_WaitLoopTextAndJSON`, `TestUpLogin_RejectedAndExpiredFailWithExit5`, `TestUpPreAuth_ApprovalKeepsKeyAcrossPollsAndClears`, `TestUpLogin_BusyAndTransientRetriesAndInterrupt`, `TestUpLogin_RejectsInvalidPendingNetworkText`.

Abuse cases mapped: AB-01, AB-02, AB-05, AB-10, AB-13, AB-15, AB-21; see the [coverage map](P3-ab-coverage.md).

Added after the first review:

- `test/abuse/ab01_join_e2e_test.go`: `TestAB01_LoginEndToEnd`, `TestAB01_ApprovalEndToEnd` (need root, so they run only on Linux as root).
- `test/abuse/ab01_admin_test.go`: `TestAB01_Network_ApprovalSettingIsStored` replaces `TestAB01_Network_UnsupportedApprovalFailsClosed`, and `test/abuse/ab01_p105_enrollment_test.go`: `TestAB01_P105_Enrollment_ApprovalNetworkRefusesOldAgents` replaces `TestAB01_P105_Enrollment_RequireApprovalRejectedAtGateAndCLI`. Both old tests expected `--require-approval` to be refused.
- `internal/controller/challenge/ledger_test.go`: `TestLedger_WaitingDeviceKeepsAnAttemptFree`.
- `FuzzBoundedCodec` has seeds for `EnrollPending`.
- `test/lab/join.sh`: approval, rejection and forced expiry with two real agents in the NAT lab.

## Found by the lab

The first run of `join.sh` on the lab VM failed: agent B was approved and then could not connect. The agent asked every 5 s while it waited, and the controller allows four attempts for each machine key in 60 s (ADR-040). The wait is now 20 s (ADR-207).
