# 00 — Console

**Status:** Specified: ADR-018 and ADR-129 directions accepted for Phase 4; console unimplemented.

This document specifies the scope and security behavior of the Zedhub web console embedded in the controller. It provides administrators with a browser interface to the management REST API while keeping the API as the shared contract for every administrative capability.

## Delivery and technology

The console is a static single-page application embedded in **zedhub-controller** and served from the controller's origin. Accepted ADR-018 (Q-07) selects SvelteKit with its static adapter and strict TypeScript, embedded using Go embed, built in Phase 4 (`P4`); React was the rejected alternative.

The console uses the controller's REST API under **/api/v1**. It does not connect directly to the database, relay, or agent and does not have server-only administrative actions. Every console capability has a corresponding REST API operation.

## Authentication and session

Administrators and users sign in using the supported local-account or optional OIDC flow. Local global administrators require TOTP. The browser uses a same-origin session cookie with CSRF protection. Session creation, renewal, expiry, and revocation are specified in [identity and sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md).

The controller authorizes every request. Console route guards and hidden controls may improve navigation but are not security controls. On an authentication or authorization failure, the console must not present stale data as current or imply that a denied operation succeeded.

The console must not display private keys, passwords, TOTP secrets, session cookie values, or API token values after their one-time issuance flow. Secret-bearing values must not be placed in browser logs, URLs, analytics, or persistent client storage.

## Administrative areas

The console covers the management capabilities exposed by the API:

| Area | User tasks |
|---|---|
| Networks | Select a network and review or administer its settings |
| Nodes | Inspect membership and lifecycle state; handle pending approval |
| Enrollment keys | Issue and revoke pre-auth keys; show issuance details safely |
| ACL policy | Review policy, validate edits, run test assertions, and publish |
| Routes | Review subnet and exit-node advertisements and their approval state |
| Users and roles | Manage users and scoped role assignments |
| API tokens | Create and revoke scoped tokens, with safe handling at issuance |
| Audit | Review authorized state-change history |
| Relays | Review relay configuration and status |
| Health | Review controller and service health information |

Exact screen layouts, field-level interactions, and route-to-permission mappings follow the resource contract in [the management API](../API/01-MANAGEMENT-API.md) and [admin RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md). The console must make network scope and operation outcomes clear.

## Scope and state safety

The active network context is visible while a network-scoped action is being reviewed or submitted. Changing networks clears or reloads scoped data before it can be acted on, so information from the previous network is not mistaken for the current selection.

Before a high-impact mutation, the console identifies the target and requested change and obtains an explicit confirmation. This applies to actions such as disabling or removing a node, revoking a credential, publishing policy, and approving or revoking a route. Confirmation does not replace server authorization or validation.

Credential issuance flows distinguish a one-time secret display from ordinary resource metadata. The console does not reveal an issued secret again through a detail view; an administrator uses the resource's revocation and replacement flow if the secret is lost or exposed.

The console does not retain authenticated management data in persistent browser storage. On sign-out, session expiry, or authorization loss, it clears sensitive in-memory views and stops presenting them as available.

## Interaction states

Each data view and mutation supports explicit states for loading, empty results, successful completion, validation failure, authorization denial, and service failure. Pending enrollment and route approval states are presented distinctly from active or approved state. Policy validation and test-assertion failures are shown before publication; the UI must not silently modify or publish a policy.

For state changes, the console reports success only after the API confirms the committed result, including its required audit event. If a response is lost or ambiguous, the console refreshes state and does not claim success based only on a local optimistic update.

## Accessibility baseline

The console supports keyboard navigation, visible focus, programmatic labels for controls, meaningful headings, and text alternatives for status conveyed by color. Forms associate validation feedback with the relevant field and make errors perceivable to assistive technology. Authentication, approval, policy editing, and token issuance flows remain operable without a pointer.

Focus moves to meaningful headings or error summaries after navigation and failed submission, while preserving a visible focus indicator. Dialogs and menus support keyboard entry and exit and do not trap focus after they close.

The accessibility target is WCAG 2.2 level AA (`target`, verified in Phase 4 `P4-03` with automated checks plus keyboard-only and screen-reader passes). Under ADR-129 (PG-26, Phase 4 targets and requirements, not yet implemented), the console supports the last `2` releases (`target`) of Chrome, Firefox, Safari, and Edge, responsive widths from `360 px` (`target`), English and Indonesian localization from 1.0 (with string-catalog tests for missing keys), and an own small design system without a heavy UI framework. Detailed visual tokens and layouts are specified in Phase 4 (`P4-02`). No conformance is claimed before it is tested.

## References

- [API standards](../API/00-API-STANDARDS.md)
- [Management API](../API/01-MANAGEMENT-API.md)
- [Identity and sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md)
- [Admin RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md)
- [Network ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md)
- [Security controls baseline](../SECURITY/05-SECURITY-CONTROLS-BASELINE.md)
- [Product scope](../PLAN/01-PRODUCT-SCOPE.md)
