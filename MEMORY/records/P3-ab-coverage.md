# Phase 3 abuse-case coverage map

Started for P3-01 and P3-02 on 2026-12-27. It maps the test obligations of the [abuse catalog](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) to the tests that cover them. It is a source map; the round records hold the executed results.

## AB-14: stolen session and CSRF

| Obligation | Tests |
|---|---|
| Foreign or missing origin, absent or wrong CSRF token | `TestAB14_HostileOriginAndCSRF` ([httpapi](../../internal/controller/httpapi/api_test.go)) |
| Password, factor, role or state change ends every session | `TestAB14_ChangesEndAllSessions` ([store](../../internal/controller/store/sqlite/accounts_test.go)), `TestSessions_ExpireAndEndWithThePassword` ([httpapi](../../internal/controller/httpapi/api_test.go)) |
| Expired and revoked sessions grant nothing | `TestSessions_LimitsAndExpiry` ([store](../../internal/controller/store/sqlite/accounts_test.go)) |

Residual risk: a stolen session stays usable until it expires or is revoked (ADR-196).

## AB-21: secrets in output

| Obligation | Tests |
|---|---|
| No secret in events, audit, errors or formatted values | `TestAB21_NoSecretInEventsAuditOrErrors` ([httpapi](../../internal/controller/httpapi/api_test.go)), `TestAB21_AdminUser_NoSecretsInOutputOrAudit` ([admin](../../internal/controller/admin/admin_user_test.go)), `TestAB21_Redaction` ([password](../../internal/controller/auth/password/password_test.go)), `TestAB21_SealerRedaction` and `TestAB21_SecretRedaction` ([totp](../../internal/controller/auth/totp/totp_test.go)), `TestAB21_LimiterRedaction` ([loginlimit](../../internal/controller/auth/loginlimit/loginlimit_test.go)) |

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
