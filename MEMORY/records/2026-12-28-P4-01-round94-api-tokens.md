# Round 94: scoped API tokens (P4-01)

Date: 2026-12-28. Decision: ADR-213, by delegation of the product owner, who can reopen it. Specification: [P4-01](../specs/P4-01-scoped-api-tokens.md). Verification status: passed on the lab VM.

## What changed

- A signed-in user can create, list and revoke API tokens ([routes](../../internal/controller/httpapi/tokenroutes.go), [store](../../internal/controller/store/sqlite/repo_apitokens.go)). Creating one needs the password again, and a code if a second factor is enabled.
- A request with `Authorization: Bearer` gets the scopes of the token, within its network and the roles that its user had at creation and still has.
- Losing access ends the tokens too: password or second factor changed or reset, account disabled or deleted, sessions ended by an administrator, network deleted.
- Each token may send 600 requests a minute. Tokens use at most 24 of the 32 parallel places (`initial values`).
- Audit events of a token request hold `apiTokenId`.
- Migration 17 adds `api_tokens` and `api_token_bindings`. No protocol change, and no change in the agent or relay.

## Verification

No CI exists (ADR-025).

| Check | Result |
|---|---|
| Full gate on the lab VM, Go 1.27.5 (`make check`, race tests, root tests, overlay lab) | passed |
| `go vet`, staticcheck and golangci-lint for Windows and Linux, gosec, laptop | clean |
| `FuzzAPIToken`, 30 s, laptop | no finding |

Tests: [token_test.go](../../internal/controller/httpapi/token_test.go) and `TestAB16_TokenRouteMatrix` (every route with a token of every role), [apitokens_test.go](../../internal/controller/store/sqlite/apitokens_test.go) (rights, role changes, revocation, faults, limit, pruning), [store](../../internal/controller/store/apitokens_test.go) and [auth](../../internal/controller/auth/apitoken_test.go) unit tests. They cover the token parts of AB-04, AB-15, AB-16 and AB-21.

## Limits

- Whoever holds a token can use it until it ends or is revoked. There is no limit by source address.
- Cloudflare terminates TLS and can see tokens, as it can see session cookies (SG-17).
- The console has no screen for tokens yet (P4-03).
- The restore command does not exist yet. It must revoke all tokens (P5-03).
- No lab scenario uses a token, because agents do not.
