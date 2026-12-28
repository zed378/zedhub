# Phase 3 abuse-case coverage map

Started for P3-01 and P3-02 on 2026-12-27, extended with P3-04, P3-05, P3-06, P3-07, P3-08 (rounds 87, 88 and 89), P3-09 (rounds 90 and 91, verified on the lab VM), and P3-10 (round 92). It maps the test obligations of the [abuse catalog](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) to the tests that cover them. It is a source map; the round records hold the executed results (verified on the lab VM for round 88 and round 89; P3-09 verified on the lab VM).

## AB-01: enrollment credential and login-code misuse

| Obligation | Tests |
|---|---|
| Interactive login creates no node before a confirmed code, sends the code once, and refuses a second code within 30 s | `TestAB01_LoginNeedsAConfirmedCode` ([challenge](../../internal/controller/challenge/login_test.go)) |
| Lookup and confirm require CSRF and Origin, share a `5/min` per-account limit, and refuse malformed/unknown/expired/unpermitted codes with equal 404 | `TestAB01_JoinRoutes_RateLimitAndCSRF`, `TestJoinRoutes_RefusedCodesGiveEqual404`, `TestJoinRoutes_WrongFingerprintChangesNothing` ([httpapi](../../internal/controller/httpapi/joinroutes_test.go)) |
| The real agent and controller complete a login and an approval over TLS, and no code or key reaches a log or file | `TestAB01_LoginEndToEnd`, `TestAB01_ApprovalEndToEnd` ([abuse](../../test/abuse/ab01_join_e2e_test.go)), `test/lab/join.sh` |
| Single-use pre-auth keys stay consumed after rejection; pending requests hold no node or addresses | `TestSQLite_JoinRequests_PreAuthApprovalTagsAndRejection` ([store](../../internal/controller/store/sqlite/join_test.go)) |

## AB-02: replayed or invalid machine-key proof

| Obligation | Tests |
|---|---|
| Interactive login requires a valid `ENROLL` machine-key proof and changes no state on failure | `TestAB02_LoginNeedsTheMachineProof` ([challenge](../../internal/controller/challenge/login_test.go)) |
| Key rotation requires the node's own machine key and protocol `1.3` | `TestAB02_RotationNeedsTheMachineOfTheNode` ([challenge](../../internal/controller/challenge/rotate_test.go)) |

## AB-04: exhaustion of the management API

| Obligation | Tests |
|---|---|
| Requests of one user and in total are bounded | `TestAB04_RBACLoadAllowance` and `TestAB04_RBACLoadCapacity` ([httpapi](../../internal/controller/httpapi/load_test.go)), `TestAB04_RBACLoadLimitOnRoutes` ([httpapi](../../internal/controller/httpapi/manage_test.go)) |
| Policies are bounded in size, depth, count and work, and few are checked at once | `TestAB04_PolicyParserBounds`, `FuzzPolicyDocument` ([policy](../../internal/controller/policy/policy_test.go)), `TestPolicyBodyLimits` and `TestAB04_PolicyCheckAdmission` ([httpapi](../../internal/controller/httpapi/policy_test.go)) |
| Policy rules in a netmap are counted before they are decoded | `TestAB04_PolicyFilterWireBounds` ([controlproto](../../internal/controlproto/policy_test.go)), `FuzzDecodePolicyFilter` ([controlproto](../../internal/controlproto/parser_inventory_fuzz_test.go)) |
| DNS config fields, queries, upstream answers, amplification, rate limits and cache are bounded and fuzzed | `TestAB04_DNSConfigBoundsBeforeDecode` ([controlproto](../../internal/controlproto/dns_test.go)), `TestAB04_DNSParserBounds`, `TestAB04_DNSNoAmplification`, `TestAB04_DNSRateLimitAndCacheBound`, `FuzzHandleQuery`, `FuzzUpstreamAnswer` ([agent dns](../../internal/agent/dns/dns_test.go)) |
| Audit queries and exports are bounded | `TestAB04_AuditAPI_QueryBounds`, `TestAB04_AuditAPI_ExportLimits`, `FuzzAuditQuery` ([httpapi](../../internal/controller/httpapi/audit_test.go)) |


## AB-05: resource exhaustion

| Obligation | Tests |
|---|---|
| Waiting devices hold no control stream; an agent before protocol `1.3` never sees `EnrollPending` | `TestAB05_WaitingDeviceHoldsNoStream` ([transport](../../internal/controller/transport/login_test.go)) |
| Open join requests are bounded (`16/net` and `256` global `awaiting_user`, `50/net` `awaiting_approval`, `initial values`) | `TestSQLite_JoinRequests_Limits` ([store](../../internal/controller/store/sqlite/join_test.go)) |

Residual risk: a device that knows the network ID can fill the `16` `awaiting_user` places of that network for `10 min` (`initial values`).

## AB-10: replayed, altered or downgraded control messages

| Obligation | Tests |
|---|---|
| An agent gets all its rules or none on every protocol version | `TestAB10_PolicyFilterByVersion` ([netmap](../../internal/controller/netmap/policy_test.go)), `TestPolicyCodecADR202` ([controlproto](../../internal/controlproto/policy_test.go)) |
| A changed version of a node never gives two contents under one revision | `TestAB10_ProtocolChangeMovesRevision` ([netmap](../../internal/controller/netmap/policy_test.go)), `TestAB10_NodeNetmapFilter` ([store](../../internal/controller/store/sqlite/policy_test.go)) |
| Every part of a filter is bound by the digests | `TestPolicyGoldenVectorsADR202`, `TestPolicyDigestDirectionBoundary` ([netmapdigest](../../internal/netmapdigest/v5_test.go)) |
| A delta cannot make filter and peers disagree | `TestAB10_ReceiverPolicyFilter` ([agent netmap](../../internal/agent/netmap/policy_filter_test.go)) |
| Interactive login is refused for agents older than `1.3` and when accounts are not configured | `TestAB10_LoginRefusedForOldAgentsAndWithoutAccounts` ([challenge](../../internal/controller/challenge/login_test.go)) |
| `RotateNodeKeyRequest` and response are refused on protocol `1.0` to `1.2`, and rekey restarts under one process lock (never after a failed close) | `TestRotateNodeKey_RoundTripAndVersionGate` ([controlproto](../../internal/controlproto/rotate_test.go)), `TestTransport_RotateNodeKeyRefusedAtMinor2AndAfterSubscription` ([transport](../../internal/controller/transport/rotate_test.go)), `TestAB10_RekeyRestartsUnderTheSameLock` and `TestAB10_FailedCloseNeverRestarts` ([bootstrap](../../internal/agent/bootstrap/restart_test.go)) |

## AB-11: more network access than the policy allows

| Obligation | Tests |
|---|---|
| Default deny, direction, ports and families | `TestAB11_PolicyInitiationMatrix`, `TestPolicyAssertionUniversal` ([policy](../../internal/controller/policy/policy_test.go)) |
| The view of each node allows exactly what the policy allows, in the right direction, family and port | `TestAB11_CompileViewDirections`, `TestCompileViewMatchesAllows`, `TestCompileViewPorts`, `TestCompileViewLimits` ([policy](../../internal/controller/policy/compile_test.go)) |
| An agent never installs rules that it cannot enforce | `TestViewApplier_RelayMapValidatedForProtocolMinor` ([daemon](../../internal/agent/daemon/view_v11_test.go)) |
| The switch from echo grants keeps exactly the same pairs and never goes back | `TestAB11_EchoImportExactEdges`, `TestPolicySingleAuthority` ([store](../../internal/controller/store/sqlite/policy_test.go)) |
| A refused policy changes nothing | `TestPolicyRejectNoChange`, `TestPolicyImportRollback` ([store](../../internal/controller/store/sqlite/policy_test.go)), `TestPolicyDryRunNoWrites` ([httpapi](../../internal/controller/httpapi/policy_test.go)) |
| Lost nodes and expired keys only take access away | `TestPolicyRemovalKeepsOtherTraffic`, `TestPolicyKeyExpiryAppliesAtOnce` ([store](../../internal/controller/store/sqlite/policy_test.go)) |
| Connected agents get the change | `TestPolicyOutboxCutover` ([netmap](../../internal/controller/netmap/policy_test.go)) |

| The receiving agent enforces direction, family, protocol and port on every packet, whatever the sender does | `TestAB03_AB11_NFTServicePackets` ([filter](../../internal/agent/filter/netns_service_linux_test.go)), `test/lab/acl.sh` |
| The other side can neither open a connection nor keep one open | `TestAB03_AB11_NFTServicePackets` ([filter](../../internal/agent/filter/netns_service_linux_test.go)) |
| A policy change ends exactly the connections that lost their rule | `TestAB11_FlowsSurviveOnlyPolicyUpdates` ([filter](../../internal/agent/filter/service_test.go)), `test/lab/acl.sh` |
| A changed rule, set or permission in the kernel is noticed | `TestAB10_AB11_ReadbackRefusesEachWeakenedServiceRule`, `TestAB11_ReadbackComparesEveryServiceSet`, `TestAB10_AB11_ManagerReadsServiceSetsButNeverFlows` ([filter](../../internal/agent/filter/service_test.go)) |
| Selectors follow node owners, account state, roles, and tags, each with a new revision | `TestAB11_PolicyFollowsOwnersAndTags` ([store](../../internal/controller/store/sqlite/tags_test.go)) |

## AB-12: disclosure of peers outside the policy

| Obligation | Tests |
|---|---|
| A node learns only peers with a rule for it | `TestAB12_CompileViewHidesUnrelated` ([policy](../../internal/controller/policy/compile_test.go)), `TestAB10_SnapshotCarriesPermissions` ([store](../../internal/controller/store/sqlite/policy_test.go)) |
| The same from the stored policy to the messages | `TestAB12_StoredPolicyReachesAgents`, `TestPolicyFilterDelta` ([netmap](../../internal/controller/netmap/policy_test.go)) |
| A relay token needs both nodes in the view of each other | `TestAB12_RelayNeedsBothViews` ([store](../../internal/controller/store/sqlite/see_each_other_test.go)) |
| A message with a peer without a rule is refused | `TestPolicySnapshotADR029` ([controlproto](../../internal/controlproto/policy_test.go)) |
| Hidden, missing, expired, removed, renamed, and foreign DNS names and reverse lookups return uniform `NXDOMAIN`; `ping <name>` uses the installed view only | `TestAB12_DNSHiddenMatchesMissing`, `TestAB12_ReverseHiddenReturnsNXDOMAIN`, `TestAB12_RenameAndRemovalDropOldName` ([agent dns](../../internal/agent/dns/dns_test.go)), `TestAB12_AB21_PingSelectorRefusesMalformedInputWithoutLookup`, `TestAB12_PingNameFindsInstalledPeersOnly` ([abuse](../../test/abuse/ab_ping_selector_test.go)) |

## AB-13: bypassing node-key expiry

| Obligation | Tests |
|---|---|
| Five-minute expiry margin applies across checks; sweep expires active nodes only, never disabled nodes, with relay revocations and audit | `TestAB13_ExpiryMarginAndSweep` ([store](../../internal/controller/store/sqlite/tags_test.go)) |
| Forced expiry clamps `expires_at` for active and disabled nodes; enable rejects keys inside the five-minute margin | `TestAB13_ForcedExpiryAndEnable` ([store](../../internal/controller/store/sqlite/tags_test.go)) |
| A pre-auth key with the same tags renews an existing node on protocol `1.3` only; older agents and mismatched tags are refused | `TestAB13_JoinRequests_PreAuthRenewsNode` ([store](../../internal/controller/store/sqlite/join_test.go)) |
| Key rotation never extends `expires_at`, refuses disabled/expired/removed nodes and the 5-minute margin, keeps `RevisionFloor` on state adoption, and ignores unknown self keys | `TestAB13_RotateNodeKey_KeepsExpiry` and `TestAB13_RotateNodeKey_StatesAndExpiryMargin` ([store](../../internal/controller/store/sqlite/rotate_test.go)), `TestAB13_RotationNeverExtendsOrRevives` ([challenge](../../internal/controller/challenge/rotate_test.go)), `TestAB13_AdoptNodeKeyKeepsTheFloor` and `TestAB13_AdoptNodeKeyRefusesOtherNodes` ([state](../../internal/agent/state/adopt_linux_test.go)), `TestAB13_UnknownNodeKeyChangesNothing` ([bootstrap](../../internal/agent/bootstrap/rekey_linux_test.go)) |
| On protocol `1.3` only the expiring peer is removed while healthy peers stay open; older versions close the whole gate; failed removal ends the view | `TestAB13_PeerExpiryBlastRadius` and `TestAB13_PeerExpiryFailureEndsTheView` ([agent netmap](../../internal/agent/netmap/peer_expiry_test.go)) |
| An expired lease drops DNS host names at once while keeping `<base-domain>` local | `TestAB13_DNSNamesEndWithTheLease` ([bootstrap](../../internal/agent/bootstrap/dns_test.go)) |

## AB-14: stolen session and CSRF

| Obligation | Tests |
|---|---|
| Foreign or missing origin, absent or wrong CSRF token | `TestAB14_HostileOriginAndCSRF` ([httpapi](../../internal/controller/httpapi/api_test.go)) |
| Password, factor, role or state change ends every session | `TestAB14_ChangesEndAllSessions` ([store](../../internal/controller/store/sqlite/accounts_test.go)), `TestSessions_ExpireAndEndWithThePassword` ([httpapi](../../internal/controller/httpapi/api_test.go)) |
| Expired and revoked sessions grant nothing | `TestSessions_LimitsAndExpiry` ([store](../../internal/controller/store/sqlite/accounts_test.go)) |
| Deleting an account disables its active owned nodes with relay revocations and clears `owner_user_id` atomically | `TestAB14_DeletedAccountReleasesNodes` ([store](../../internal/controller/store/sqlite/tags_test.go)) |

Residual risk: a stolen session stays usable until it expires or is revoked (ADR-196).

## AB-15: access to another network

| Obligation | Tests |
|---|---|
| Every cell of the permission table | `TestAB15_RBACPermissionCells`, `TestAB15_RBACRolesDoNotMixAcrossNetworks`, `TestAB15_RBACGrantCeiling` ([store](../../internal/controller/store/authz_test.go)) |
| Every route for every role; a new route without an expected answer fails | `TestAB15_RBACRouteMatrix` ([httpapi](../../internal/controller/httpapi/manage_test.go)) |
| Hidden and missing objects look the same, wrong parents are refused | `TestAB15_RBACHiddenAndMissingLookEqual` ([httpapi](../../internal/controller/httpapi/manage_test.go)) |
| Lists and cursors show no foreign rows | `TestAB15_RBACFilteredPages` ([httpapi](../../internal/controller/httpapi/manage_test.go)) |
| Nobody grants more than allowed | `TestAB15_RBACGrantCeilingAndDirectory` ([httpapi](../../internal/controller/httpapi/manage_test.go)) |
| A policy names only nodes and users of its network, and its history shows nothing of others | `TestPolicyUsersOfTheNetwork`, `TestAB15_PolicyRoleRevokedBeforeCommit` ([store](../../internal/controller/store/sqlite/policy_test.go)), `TestPolicyHistoryCursorScope` ([httpapi](../../internal/controller/httpapi/policy_test.go)) |
| Lost rights win over a waiting change and over a repeated request | `TestAB15_RBACRevokedWhileQueued`, `TestAB15_RBACReplayRecords`, `TestAB15_RBACNestedNodeIDs` ([store](../../internal/controller/store/sqlite/authz_test.go)) |
| A node has an owner or tags, never both (code and SQLite triggers); foreign and unknown tags are refused | `TestAB15_OwnerOrTags` ([store](../../internal/controller/store/sqlite/tags_test.go)) |
| A member manages only own nodes (rename, disable, delete) and loses access once a node is tagged | `TestAB15_MemberOwnNode` ([store](../../internal/controller/store/sqlite/tags_test.go)) |
| Tag routes, node filters, forced expiry, and host commands enforce network scope | `TestTagRoutes` ([httpapi](../../internal/controller/httpapi/tags_test.go)), `TestAB15AdminTagNetworkScope` ([admin](../../internal/controller/admin/admin_tag_test.go)) |
| Join-request lookup/confirm, pending list, approve, reject, and host commands enforce role and network scope | `TestAB15_RBACRouteMatrix` and `TestAB15_RBACHiddenAndMissingLookEqual` ([httpapi](../../internal/controller/httpapi/manage_test.go)), `TestSQLite_JoinRequests_ListGuardAndMaintenance` ([store](../../internal/controller/store/sqlite/join_test.go)), `TestAdminJoin_NetworkSwitchPendingApproveReject` ([admin](../../internal/controller/admin/admin_join_test.go)) |
| DNS settings (`owner` only) and network DNS routes enforce role and network scope | `TestAB15_NonOwnerCannotSetBaseDomain`, `TestAB15_DNSConfigCrossNetworkDenied` ([httpapi](../../internal/controller/httpapi/dnsroutes_test.go)), `TestAB15_DNSConfigStoreAccess` ([store](../../internal/controller/store/sqlite/dns_test.go)) |
| Audit events stay inside the networks of the caller; deleted and foreign networks look the same | `TestAB15_AuditQueryScope` ([store](../../internal/controller/store/sqlite/audit_query_test.go)) |
| A cursor works only for its caller and filter; an export ends when the role is lost | `TestAB15_AuditAPI_CursorIsBound`, `TestAB15_AuditAPI_ExportEndsWithTheRole` ([httpapi](../../internal/controller/httpapi/audit_test.go)) |

## AB-17: DNS hijacking, leakage and restore

| Obligation | Tests |
|---|---|
| Split routes cannot shadow the base domain or reserved zones; private and overlay reverse names never leave the host; split failure never falls back; forwarding loops are skipped | `TestAB17_SplitShadowRejected` ([dnsconf](../../internal/dnsconf/dnsconf_test.go)), `TestAB17_PrivateNamesNeverForwarded`, `TestAB17_SplitFailureNoFallback`, `TestAB17_LoopPrevention` ([agent dns](../../internal/agent/dns/dns_test.go)) |
| Plain `/etc/resolv.conf` restores exact bytes and mode on stop/crash and leaves externally modified files untouched | `TestAB17_ResolvConfRestoreAndExternalEdit` ([hostdns](../../internal/agent/hostdns/hostdns_linux_test.go)), `TestAB17_DNSLeavesAnExternalChangeAlone` ([bootstrap](../../internal/agent/bootstrap/dns_test.go)) |

## AB-20: local key and staging permissions

| Obligation | Tests |
|---|---|
| Key rotation staging files (`keys.next`, `keys.commit`) keep `0600` mode inside `0700` state directory and reject symlinks, hard links, wrong modes, and truncated records | `TestAB20_KeyRotationStagingPermissions` ([keys](../../internal/agent/keys/rotate_linux_test.go), [bootstrap](../../internal/agent/bootstrap/rekey_linux_test.go)) |
| Host DNS backup state enforces `0700`/`0600` permissions, refuses symlinks, and protects PID 1's network namespace and `/etc/resolv.conf` | `TestAB20_DNSSymlinkRefused`, `TestAB20_DNSHostBackupPermissions`, `TestAB20_NamespaceGuard` ([hostdns](../../internal/agent/hostdns/hostdns_linux_test.go)) |

## AB-21: secrets in output

| Obligation | Tests |
|---|---|
| Answers and audit repeat no text of a refused policy | `TestAB21_PolicyDiagnosticsRedact` ([httpapi](../../internal/controller/httpapi/policy_test.go)) |
| No secret in events, audit, errors or formatted values | `TestAB21_NoSecretInEventsAuditOrErrors` ([httpapi](../../internal/controller/httpapi/api_test.go)), `TestAB21_RBACNoSecrets` ([httpapi](../../internal/controller/httpapi/manage_test.go)), `TestAB21_AdminUser_NoSecretsInOutputOrAudit` ([admin](../../internal/controller/admin/admin_user_test.go)), `TestAB21_Redaction` ([password](../../internal/controller/auth/password/password_test.go)), `TestAB21_SealerRedaction` and `TestAB21_SecretRedaction` ([totp](../../internal/controller/auth/totp/totp_test.go)), `TestAB21_LimiterRedaction` ([loginlimit](../../internal/controller/auth/loginlimit/loginlimit_test.go)) |
| Login codes never appear in responses, errors, events, audit, pending files, or host CLI output; invalid pending text is rejected | `TestAB21_JoinRoutes_CodeNeverLeaked` ([httpapi](../../internal/controller/httpapi/joinroutes_test.go)), `TestPrepareLogin_PendingRestartAndEnrolled` ([enrollflow](../../internal/agent/enrollflow/login_test.go)), `TestAdminJoin_NetworkSwitchPendingApproveReject` ([admin](../../internal/controller/admin/admin_join_test.go)), `TestUpLogin_RejectsInvalidPendingNetworkText` ([cli](../../internal/cli/login_test.go)) |
| Key rotation errors, configs, and pre-auth re-auth output never expose secrets or keys | `TestTransport_RotateNodeKeyRedactsErrorText` ([transport](../../internal/controller/transport/rotate_test.go)), `TestRotateConfig_FormattingRedacts` ([agent control](../../internal/agent/control/rotate_test.go)), `TestUpReauth_PreauthKeyTextAndJSONAndWipe` ([cli](../../internal/cli/reauth_test.go)) |
| Host DNS errors return fixed categories without leaking domains, interfaces, addresses, or command output | `TestAB21_HostDNSErrorsAreFixed` ([hostdns](../../internal/agent/hostdns/hostdns_linux_test.go)) |
| Only listed audit metadata is shown | `TestAB21_AuditMetadataProjection` ([store](../../internal/controller/store/audit_test.go)), `TestAB21_AuditAPI_HidesUnlistedMetadata` ([httpapi](../../internal/controller/httpapi/audit_test.go)) |

## AB-25: password and TOTP guessing

| Obligation | Tests |
|---|---|
| Limits, delay and lock, also after a restart | `TestAB25_LoginAttemptsAreLimited` ([loginlimit](../../internal/controller/auth/loginlimit/loginlimit_test.go)), `TestAB25_LockoutSurvivesRestartAndEnds` ([store](../../internal/controller/store/sqlite/accounts_test.go)) |
| Failures look the same | `TestAB25_FailuresLookTheSameAndLockTheAccount` ([httpapi](../../internal/controller/httpapi/api_test.go)) |
| Administrators cannot skip TOTP | `TestAB25_RequiredTOTPEnforcedNoBypass` ([httpapi](../../internal/controller/httpapi/api_test.go)), `TestAB25_NoSessionWithoutRequiredFactor` ([store](../../internal/controller/store/sqlite/accounts_test.go)) |
| A code works once | `TestAB25_TOTPStepAndRecoveryCodeAreSingleUse` ([store](../../internal/controller/store/sqlite/accounts_test.go)) |
| Password work is bounded | `TestAB25_PasswordWorkIsBounded` ([password](../../internal/controller/auth/password/password_test.go)) |
| The path through the real listener | `TestAB25_LoginThroughTheControllerListener` ([serve](../../internal/controller/serve/accounts_test.go)) |

Residual risk: someone who knows a user name can keep that account locked, and a flood of logins can keep the password slots busy until source addresses are trusted in Phase 5 (ADR-195).
