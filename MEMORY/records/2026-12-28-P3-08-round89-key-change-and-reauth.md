# Round 89: key change, login again and single expired peer removal (P3-08)

Date: 2026-12-28. Decisions: ADR-205, ADR-206, ADR-207 and ADR-208, made by delegation of the owner, who can reopen them.

## What changed

- Control protocol `1.3` (`proto/zedhub/control/v1/control.proto`, `internal/controlproto/rotate.go`): adds `RotateNodeKeyRequest` (`new_node_public_key`, `new_disco_public_key`), `RotateNodeKeyResponse` (`self`), `AgentMessage.rotate_node_key` (field `11`), and `ControllerMessage.rotate_node_key_response` (field `14`). There is no `ReauthRequest` message and no operation ID on `RotateNodeKeyRequest`. Both keys are always sent and must be valid, distinct X25519 public keys (`controlproto.ValidateRotateNodeKeyRequest`).
- Controller rotation (`internal/controller/store/sqlite/repo_rotate.go`, `internal/controller/challenge/rotate.go`, `internal/controller/transport/rotate.go`, `internal/controller/transport/stream.go`): `RotateNodeKeyRequest` takes the place of `SubscribeNetmapRequest` on an authenticated `1.3` stream (sending it on `1.0`–`1.2` returns `InvalidArgument`; sending it after subscription returns `FailedPrecondition`). `RotateNodeKey` checks node state (`active`), machine key ownership, and the 5-minute expiry margin inside the write transaction, refuses reused or open-join keys, keeps `node_id`, addresses, owner, tags, and `expires_at`, emits audit `node.key.rotate`, outbox `node.key.rotate`, and `relay_revocations` (`key_rotated`). Repeating the exact same keys returns the stored record without a second change. After answering, the controller ends the stream so the node reconnects with its new keys.
- Bug found in the lab and fixed (`internal/controller/serve/events.go`): `serve.EventLogger.ObserveChallenge` wrapped the handler in `observedChallenge`, which did not implement `transport.KeyRotator`, so every key change was refused. `observedChallenge` now forwards `RotateNodeKey` and records `auth_rejected` categories on failure, with regression test `TestObserveChallenge_KeepsKeyRotation`.
- Agent key staging and crash recovery (Linux only, `internal/agent/keys/rotate_linux.go`, `internal/agent/keys/storage_linux.go`): adds `StageNext`, `CommitNext`, `DiscardNext`, and `NextStaged` using `keys.next` and `keys.commit` (`0600`, no symlinks or hard links, `160` bytes each: node record + disco record). There is no `key-rotation-pending.json` file. `CommitNext` promotes `keys.next` to `keys.commit` with `RENAME_NOREPLACE`, replaces `node.key` and `disco.key` atomically, syncs the directory, and unlinks `keys.commit`. `LoadOrCreate` finishes an existing `keys.commit` and leaves `keys.next` alone.
- Protected state adoption (Linux only, `internal/agent/state/adopt_linux.go`, `internal/agent/bootstrap/run_linux.go`): `AdoptNodeKey` updates only `NodePublicKey` in `install.state` when network ID, node ID, machine key, and controller origin match, preserving `RevisionFloor` so older policy maps stay refused.
- Re-authentication flow (`internal/agent/enrollflow/reauth.go`, `internal/agent/control/rotate.go`): login again reuses `EnrollRequest` on the `ENROLL` path with the staged node and disco keys (`reauthOperationID` derives `client_op_id` from `"zedhub-reauth-key-v1:"` or `"zedhub-reauth-login-v1:"` plus the staged node key). `Preparer.Reauth` keeps staged keys while the controller could still accept them, discarding `keys.next` only on `REJECTED` or a late `FailedPrecondition` after a login.
- Daemon restart under one lock (`internal/agent/bootstrap/bootstrap.go`, `internal/agent/bootstrap/rekey_linux.go`, `internal/agent/daemon/supervisor.go`, `internal/agent/netmap/receiver.go`): after `Reauth` accepts a key (or `Receiver`'s `OnOtherSelfKey` observes a current snapshot naming the staged node key), `rekey.adopt` runs `CommitNext`, logs `startup` phase `rekey`, and cancels the run context. `bootstrap.run` re-composes the process under the same `agent.lock` only when `Close` succeeds cleanly. The tunnel is interrupted for a moment.
- Single expired peer removal (`internal/agent/netmap/peer_expiry.go`, `internal/agent/netmap/receiver.go`): on protocol `1.3` (`peerExpiryMinor = 3`), `CheckLease` removes peers whose monotonic cutoff is within `PeerExpiryLead` (`5 s`, `initial value`) while keeping the healthy peers and the original `Seq`, `EnvelopeDigest`, and `AuthDigest`. The kernel gate timer still ends at the earliest peer cutoff, and a failed removal closes the whole view. On `1.0`–`1.2`, the whole gate still closes at the earliest expiry.
- Local API and CLI (`internal/agent/localapi/reauth.go`, `internal/agent/localapi/protocol.go`, `internal/agent/adapters/adapters.go`, `internal/cli/run.go`, `internal/cli/output.go`): adds `zedhub up --rotate-key` and `zedhub up --reauth` (with `--preauth-key-file`, `--preauth-key-stdin`, or default `--login`), printing `"New key accepted. The tunnel reconnects now."` (or JSON `"restarting":true`). `zedhub status` adds `keyExpires`, `keyExpiringSoon` (`7 days`, `initial value`), and `keyChangePending`.
- Lab scenario (`test/lab/join.sh`): adds `step4a_rotate_a` (key change keeps ID, addresses, and expiry; traffic returns) and `step4b_reauth_a` (expired node refused `--rotate-key`, then renewed in place with a pre-auth key).

## Limits of this round

- Keys change only by command (`zedhub up --rotate-key` or `zedhub up --reauth`), never automatically.
- Key staging, state adoption, and in-place restart are Linux only (`//go:build linux`).
- A key change interrupts the tunnel for a moment while the daemon re-composes.
- A removed node still cannot log in again; it uses `zedhubd --reset-identity` (ADR-162).
- Removal of a single expired peer requires protocol `1.3`; older agents close the whole gate at the earliest peer expiry.
- The console page for confirming a login code remains planned for `P4-02`; today a user confirms a code only through the REST routes.

## Verification

Commit `821393f`, Go 1.27.5. There is no CI (ADR-025).

| Check | Host | Result |
|---|---|---|
| `make check` | Lab VM, Linux amd64 | pass |
| `make test` with the race detector, with `test/abuse` | Lab VM | pass |
| Root tests of `test/abuse` and `internal/agent`, with `TestAB01_LoginEndToEnd` and `TestAB01_ApprovalEndToEnd` | Lab VM | pass |
| Overlay lab (`make test-lab`) | Lab VM | pass |
| `test/lab/join.sh` and `test/lab/acl.sh` | Lab VM | pass |
| golangci-lint for Windows and Linux, staticcheck, gosec, `scripts/proto-check.sh`, tests of `internal` and `cmd` without the race detector | Windows laptop | pass |
| `FuzzDecodeRotateNodeKey` 20 s | Windows laptop | pass |
| gitleaks over the new commit | Windows laptop | pass |

The lab covers a key change and a login again with a pre-auth key. The login again with a code (`--reauth --login`) is covered by tests only, not by a lab run.

Existing tests in the repository for this round:

- `internal/controlproto/rotate_test.go`: `TestRotateNodeKey_RoundTripAndVersionGate`, `TestRotateNodeKey_ValidationAndWireBounds`, `FuzzDecodeRotateNodeKey`.
- `internal/controller/store/sqlite/rotate_test.go`: `TestAB13_RotateNodeKey_KeepsExpiry`, `TestRotateNodeKey_RefusesReusedAndInvalidKeys`, `TestAB13_RotateNodeKey_StatesAndExpiryMargin`, `TestRotateNodeKey_ConcurrentRotationsLeaveOneCurrentKey`.
- `internal/controller/challenge/rotate_test.go`: `TestKeyRotation_PreservesIDAndAddresses`, `TestAB13_RotationNeverExtendsOrRevives`, `TestAB02_RotationNeedsTheMachineOfTheNode`.
- `internal/controller/transport/rotate_test.go`: `TestTransport_RotateNodeKeySucceedsAndEndsStreamOK`, `TestTransport_RotateNodeKeyWithoutRotatorFailsPrecondition`, `TestTransport_RotateNodeKeyRedactsErrorText`, `TestTransport_RotateNodeKeyRefusedAtMinor2AndAfterSubscription`.
- `internal/controller/serve`: `TestObserveChallenge_KeepsKeyRotation`.
- `internal/agent/control/rotate_test.go`: `TestRotateNodeKey_Success`, `TestRotateNodeKey_UnsupportedOnMinor2`, `TestRotateNodeKey_ErrorMapping`, `TestRotateNodeKey_RejectsMismatchedAnswer`, `TestRotateConfig_FormattingRedacts`.
- `internal/agent/keys/rotate_linux_test.go`: `TestStageCommitAndRepeat`, `TestCommitNextWrongPublicKeyChangesNothing`, `TestRotationCrashRecovery`, `TestDiscardNext`, `TestWriteAtomicAtRefusesReplacement`, `TestAB20_KeyRotationStagingPermissions`.
- `internal/agent/state/adopt_linux_test.go`: `TestAB13_AdoptNodeKeyKeepsTheFloor`, `TestAB13_AdoptNodeKeyRefusesOtherNodes`.
- `internal/agent/enrollflow/reauth_test.go`: `TestReauth_WaysAndOperationIDs`, `TestReauth_PollAfterTheKeyIsInUse`, `TestReauth_Refusals`, `TestReauth_KeepsTheStagedKeysWhileTheyCanStillBeAccepted`.
- `internal/agent/netmap/other_self_key_test.go`: `TestReceiver_ReportsOtherSelfKeyAndRefusesTheMap`.
- `internal/agent/adapters/key_status_test.go`: `TestStatusReportsOwnKeyExpiry`; `internal/cli/key_status_test.go`: `TestStatusTextShowsOwnKeyExpiry`.
- `internal/agent/bootstrap/rekey_linux_test.go`: `TestAgent_KeyRotationCrashRecovery`, `TestAB13_UnknownNodeKeyChangesNothing`, `TestAB20_KeyRotationStagingPermissions`.
- `internal/agent/bootstrap/restart_test.go`: `TestAB10_RekeyRestartsUnderTheSameLock`, `TestAB10_FailedCloseNeverRestarts`.
- `internal/agent/netmap/peer_expiry_test.go`: `TestAB13_PeerExpiryBlastRadius`, `TestAB13_PeerExpiryFailureEndsTheView`.
- `internal/cli/reauth_test.go`: `TestUpReauth_FlagExclusionsAndUsage`, `TestUpReauth_LoginPollingNewCodeOnlyFirstCall`, `TestUpReauth_FirstCallBusyRetriesWithNewCode`, `TestUpReauth_PreauthKeyTextAndJSONAndWipe`, `TestUpRotateKey_TextJSONAndExitCodes`.

Abuse cases mapped: AB-02, AB-10, AB-13, AB-20, AB-21; see the [coverage map](P3-ab-coverage.md).

## Found by the lab

`join.sh` found three faults that no test had shown. All three are fixed.

1. `serve.EventLogger.ObserveChallenge` wrapped `challenge.Handler` in `observedChallenge`, which did not implement the optional `transport.KeyRotator` interface. Every `RotateNodeKeyRequest` therefore failed with `FailedPrecondition` (`"key rotation unavailable"`). `observedChallenge` now implements `RotateNodeKey` and forwards to the wrapped rotator, covered by `TestObserveChallenge_KeepsKeyRotation`.
2. `zedhub up --rotate-key` changed the keys but ended with exit code 4. The restart that follows an accepted key ended the request before the daemon answered. An accepted key is now a success in every order of these events (`TestReauth_AcceptedKeyIsASuccessAfterTheProcessContextEnds`, `TestReauth_KeyInUseBeforeTheAnswerIsASuccess`).
3. `zedhub up --reauth` on a node that had just expired ended with exit code 8. The daemon keeps asking for its session after the expiry, and those attempts used all four that ADR-040 allows a machine in 60 seconds. The limit stays. `--reauth` and `--rotate-key` now wait up to 80 seconds (initial value) for a free attempt. A refused key change also names `--reauth` as the next step, where it used to blame a pre-auth key.
