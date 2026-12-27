# Phase 3 abuse-case coverage map

Started for P3-01 and P3-02 on 2026-12-27, extended with P3-04 and P3-05. It maps the test obligations of the [abuse catalog](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) to the tests that cover them. It is a source map; the round records hold the executed results.

## AB-04: exhaustion of the management API

| Obligation | Tests |
|---|---|
| Requests of one user and in total are bounded | `TestAB04_RBACLoadAllowance` and `TestAB04_RBACLoadCapacity` ([httpapi](../../internal/controller/httpapi/load_test.go)), `TestAB04_RBACLoadLimitOnRoutes` ([httpapi](../../internal/controller/httpapi/manage_test.go)) |
| Policies are bounded in size, depth, count and work, and few are checked at once | `TestAB04_PolicyParserBounds`, `FuzzPolicyDocument` ([policy](../../internal/controller/policy/policy_test.go)), `TestPolicyBodyLimits` and `TestAB04_PolicyCheckAdmission` ([httpapi](../../internal/controller/httpapi/policy_test.go)) |

## AB-11: more network access than the policy allows

| Obligation | Tests |
|---|---|
| Default deny, direction, ports and families | `TestAB11_PolicyInitiationMatrix`, `TestPolicyAssertionUniversal`, `TestPolicyEnforceable` ([policy](../../internal/controller/policy/policy_test.go)) |
| The switch from echo grants keeps exactly the same pairs and never goes back | `TestAB11_EchoImportExactEdges`, `TestPolicySingleAuthority` ([store](../../internal/controller/store/sqlite/policy_test.go)) |
| A refused policy changes nothing | `TestPolicyRejectNoChange`, `TestPolicyImportRollback` ([store](../../internal/controller/store/sqlite/policy_test.go)), `TestPolicyDryRunNoWrites` ([httpapi](../../internal/controller/httpapi/policy_test.go)) |
| Lost nodes and expired keys only take access away | `TestPolicyRemovalKeepsOtherTraffic`, `TestPolicyKeyExpiryAppliesAtOnce` ([store](../../internal/controller/store/sqlite/policy_test.go)) |
| Connected agents get the change | `TestPolicyOutboxCutover` ([netmap](../../internal/controller/netmap/policy_test.go)) |

Enforcement on the receiving agent for TCP and UDP follows with P3-07.

## AB-14: stolen session and CSRF

| Obligation | Tests |
|---|---|
| Foreign or missing origin, absent or wrong CSRF token | `TestAB14_HostileOriginAndCSRF` ([httpapi](../../internal/controller/httpapi/api_test.go)) |
| Password, factor, role or state change ends every session | `TestAB14_ChangesEndAllSessions` ([store](../../internal/controller/store/sqlite/accounts_test.go)), `TestSessions_ExpireAndEndWithThePassword` ([httpapi](../../internal/controller/httpapi/api_test.go)) |
| Expired and revoked sessions grant nothing | `TestSessions_LimitsAndExpiry` ([store](../../internal/controller/store/sqlite/accounts_test.go)) |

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

## AB-21: secrets in output

| Obligation | Tests |
|---|---|
| Answers and audit repeat no text of a refused policy | `TestAB21_PolicyDiagnosticsRedact` ([httpapi](../../internal/controller/httpapi/policy_test.go)) |
| No secret in events, audit, errors or formatted values | `TestAB21_NoSecretInEventsAuditOrErrors` ([httpapi](../../internal/controller/httpapi/api_test.go)), `TestAB21_RBACNoSecrets` ([httpapi](../../internal/controller/httpapi/manage_test.go)), `TestAB21_AdminUser_NoSecretsInOutputOrAudit` ([admin](../../internal/controller/admin/admin_user_test.go)), `TestAB21_Redaction` ([password](../../internal/controller/auth/password/password_test.go)), `TestAB21_SealerRedaction` and `TestAB21_SecretRedaction` ([totp](../../internal/controller/auth/totp/totp_test.go)), `TestAB21_LimiterRedaction` ([loginlimit](../../internal/controller/auth/loginlimit/loginlimit_test.go)) |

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
