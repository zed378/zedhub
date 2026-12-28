# Round 87: node owners, tags and expiry in the controller (P3-08)

Date: 2026-12-28. Decisions: ADR-205 and ADR-206, made by delegation of the owner, who can reopen them.

## What changed

- Migration 14 (`internal/controller/store/sqlite/migrations/00014_owners_and_tags.sql`) is registered in `laterApplicationTables` (`migrations.go`). It adds `nodes.owner_user_id`, tables `tags`, `node_tags`, and `preauth_credential_tags`, and triggers `node_tags_no_owner` and `nodes_owner_no_tags`.
- A node has an owner or tags, never both. Setting any tag clears `owner_user_id`; clearing all tags does not restore it. Only the host command `zedhub-controller admin node set-owner` sets a node's first owner.
- `tags` supports create, list (unpaged, capped at 128 per network, `initial value`), get, rename, and delete. Tag deletion fails with `store.ErrTagInUse` (`409`) while carried by a node or a usable pre-auth key; deleting an unused tag removes its rows from unusable keys. Removing a node deletes its `node_tags` rows in `transitionNodeTx`. Deleting an empty network deletes its `preauth_credential_tags` and `tags`.
- Pre-auth keys carry optional immutable `tagIds` (`--tags` in CLI). Creating a tagged key over REST requires `node:tag`. Enrolling with a tagged key copies those tags with no owner.
- Deleting a user account (`deleteUserTx` / `releaseNodesTx`) disables that user's `active` owned nodes (with `node_disabled` relay revocations) and clears `owner_user_id` on all owned nodes in the same transaction. Disabling an account or changing its role changes no node row, but raises `policy_revision` and writes a `node.owner.updated` outbox event when a policy is active so `user:` and `group:` stop matching.
- Policy facts (`policyFactsTx`) read `owner_user_id`, `node_tags`, network tags, and active users with a role in the network, so `user:`, `group:`, and `tag:` selectors match real nodes.
- All controller expiry checks use `NodePublicKey.Usable(nowUnix)` with `KeyExpiryMarginSeconds = 300` (`initial value`, ADR-045).
- `maintainedPublisher.pass` (`internal/controller/serve/maintenance.go`) calls `ExpireNodes` on its poll cadence, bounded by `MaxMaintenanceBatchRows` (`1000`, `initial value`). It moves `active` nodes only (never `disabled`, ADR-206) to `expired`, emitting audit `node.expire` under actor `system:key-expiry`, a `policy_revision` increment, outbox event `node.state.expired`, and a `node_expired` relay revocation.
- Forced expiry (`POST /networks/{net}/nodes/{node}/expire` and `zedhub-controller admin node expire`) moves `active` or `disabled` nodes to `expired` and clamps `expires_at = MIN(expires_at, nowUnix)`.
- REST routes in `internal/controller/httpapi/{tagroutes,networkroutes,authroutes,problem}.go`: `GET`/`POST /networks/{net}/tags`, `GET`/`PATCH`/`DELETE /networks/{net}/tags/{tag}` (`GET` uses `policy:read`, writes use `node:tag`, `POST` accepts `Idempotency-Key`, `PATCH`/`DELETE` require `If-Match`), `PATCH /networks/{net}/nodes/{node}` (either `name` or `tagIds`, exactly one), `POST /networks/{net}/nodes/{node}/expire` (`node:update/expire`, `Idempotency-Key`), `GET /networks/{net}/nodes` filters `state`, `tag`, `user` (bound to cursor), `ownerUserId` and `tagIds` in node views, `tagIds` in pre-auth key views, and problem types `unknown-tag` (`422`), `tag-in-use` (`409`), and `tag-limit` (`409`).
- Host commands in `internal/controller/admin/admin_tag.go` and `admin_p105.go`: `admin tag create|list|rename|delete`, `admin node tag`, `admin node set-owner`, `admin node expire`, and `admin preauth-key create --tags`.
- Audit actions added: `tag.create`, `tag.rename`, `tag.delete`, `node.tags.set`, `node.owner.set`, `node.expire`.

## Limits of this round

- Interactive login, manual approval (`require_approval = true`), and re-authentication (login again) are not implemented yet (rounds 88 and 89). Until then, an expired node must be removed and enrolled anew (`zedhubd --reset-identity`, ADR-162).
- Online key rotation and protocol 1.3 per-peer expiry are not implemented yet (round 89).
- No REST route assigns `ownerUserId`. Only `zedhub-controller admin node set-owner` does.
- `store.ErrNodeTagged` maps to generic `urn:zedhub:problem:conflict` (`409`) rather than a dedicated problem type.

## Verification

Commit `825a6b9`, Go 1.27.5. There is no CI (ADR-025).

| Check | Host | Result |
|---|---|---|
| `make check` | Lab VM, Linux amd64 | pass |
| `make test` with the race detector | Lab VM | pass |
| Root tests | Lab VM | pass |
| Overlay lab (`make test-lab`) | Lab VM | pass |
| golangci-lint for Windows and Linux, `go vet`, staticcheck, gosec, all tests without the race detector | Windows laptop | pass |
| `FuzzValidateTagName`, 20 s | Windows laptop | pass, before the final commit |
| gitleaks over the new commits | Windows laptop | pass |

Existing tests in the repository for this round:

- `internal/controller/store/sqlite/tags_test.go`: `TestSQLite_P308_TagCatalog`, `TestAB15_OwnerOrTags`, `TestSQLite_P308_KeyTagsAndTagDelete`, `TestAB13_ExpiryMarginAndSweep`, `TestAB13_ForcedExpiryAndEnable`, `TestAB11_PolicyFollowsOwnersAndTags`, `TestAB14_DeletedAccountReleasesNodes`, `TestAB15_MemberOwnNode`, `TestSQLite_P308_PruneAndDeleteNetworkWithTags`.
- `internal/controller/httpapi/tags_test.go`: `TestTagRoutes`.
- `internal/controller/httpapi/manage_test.go`: `TestAB15_RBACRouteMatrix`, `TestAB15_RBACHiddenAndMissingLookEqual`.
- `internal/controller/admin/admin_tag_test.go`: `TestAdminTagLifecycle`, `TestAdminNodeTagsAndOwner`, `TestAdminNodeExpire`, `TestAdminPreAuthTags`, `TestAB15AdminTagNetworkScope`, `TestAB21AdminTagInvalidArguments`, `TestAdminTagUsage`.

Abuse cases mapped: AB-11, AB-13, AB-14, AB-15; see the [coverage map](P3-ab-coverage.md).

## Not run

- The ACL lab (`test/lab/acl.sh`) and the packet tests of round 86: this round does not change the agent or the compiled rules.
- No lab scenario covers owners, tags or a real key expiry yet. The labs of round 89 do.
- The full fuzz time of 60 s from the specification.
