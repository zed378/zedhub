# Round 93: tests for gaps in the Phase 3 evidence

Date: 2026-12-28. Test code only. No product code, protocol or schema changed. Verification status: passed the full gate on the lab VM.

The [evidence map](2026-12-28-phase-3-exit-evidence.md) listed requirements without a test. All new tests passed without a change to the product code.

| Test | What it proves |
|---|---|
| `TestAB14_SessionTokenAndExactLimits` | 32 random bytes, only the SHA-256 stored, CSRF token by HMAC, one write each minute, 30 minutes idle and 12 hours in total |
| `TestAB25_WrongCodesAreLimited` | Five codes and five minutes for the second step. Ten wrong codes lock the account, also with the right password in between. |
| `TestAB25_NetworkAdminNeedsTheSecondFactor` | A password alone opens nothing for a network admin, and a new admin role ends a session without a second factor |
| `TestAB15_BearerHeaderIsNoSession` | A bearer header opens nothing, not even with the secret of a live session |
| `TestAB15_AuditAPI_NeedsALiveSession`, `TestAB15_AuditAPI_SharedUser` | 401 for list and export without a live full session. An admin of one network reads nothing about the other network of a shared user. |
| `TestAB13_RotateNodeKey_FaultsLeaveNothing` | A key change that fails at any of four steps leaves every table as it was |
| `TestSQLite_AuditPruneKeepsFinishedBatches` | A failed second batch keeps the first 1,000 deletions and their event |
| `TestAB12_DNSTwoNetworksStayApart` | Two resolvers with the same host name do not know each other |
| `TestAB21_PrivateKeysStayOnTheNode` | The decrypted enrollment traffic, the database and the controller log hold the public machine and node keys and none of the three private keys |

`TestRBACStrongTags` now compares the default key lifetime with 15,552,000 s instead of the constant of the code.

## Verification

No CI exists (ADR-025). Full gate on the lab VM, Ubuntu 26.04.1, Go 1.27.5, on the tree with these tests (`f3bc0824`), 2026-12-28 14:33 to 14:46: check, race, root and lab stages passed. The later changes in this round touch documents only. The extra join, ACL and DNS labs last ran on `caedf4e` (round 92) and were not repeated, because no product code changed.

## Limits

- The private key test covers an enrollment. It does not record the control stream or a key change.
- The DNS test runs in one process. No lab has two networks.
