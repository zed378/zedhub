# Round 96: console foundation (P4-02)

Date: 2026-12-28. Decision: ADR-215, by delegation of the product owner, who can reopen it. Specification: [P4-02](../specs/P4-02-console-foundation.md). Verification status: tested on a laptop against a real controller on the local host, and on the lab VM without the console build. Not tested in production.

## What changed

- **Console:** [SvelteKit app](../../console/README.md) with sign-in, second factor, recovery codes, account page and device confirmation, in English and Indonesian, light and dark.
- **Delivery:** the [controller](../../internal/controller/console/console.go) serves the embedded build on its own listener, only when accounts are configured. It checks every file against a checksum. A missing or broken build shows a placeholder and does not stop the control service.
- **Auditors:** an account that is only `network-auditor` in a network can neither look up nor confirm a device there ([store](../../internal/controller/store/sqlite/repo_join.go)). Before, any role was enough.
- **Login limits:** the limiter now takes the monotonic clock of the controller configuration. The default is unchanged. The tests need it to move time.
- **Build:** `make console`, `make console-check`, and a release check in `make build-all` with `ZEDHUB_RELEASE=1`.

## Verification

No CI exists (ADR-025).

| Check | Result |
|---|---|
| Full gate on the lab VM, Go 1.27.5 (`make check`, race tests, root tests, overlay lab), placeholder only | passed on `802061e`; the first run on `53e6552` failed in the overlay lab (below) |
| `test/lab/join.sh`, lab VM | passed 2 of 2 on `802061e`; one earlier run on `53e6552` failed (below) |
| Playwright, laptop: Chromium, Firefox and WebKit, and Chromium at 360 px, dark, Indonesian | 71 passed |
| Vitest, laptop | 51 passed |
| Go tests with the placeholder and with the real build, laptop | passed |
| Two builds of the same source, laptop | equal checksums |
| Release build without a console / with one, laptop | refused / passed |
| golangci-lint, `go vet`, staticcheck for Windows and Linux, gosec, govulncheck, gitleaks, laptop | clean |
| `FuzzHandlerPath` and `FuzzStartScriptHash`, 15 s each, laptop | no finding |

The browser tests cover the console part of AB-01, AB-14, AB-15, AB-21 and AB-25: [sign-in](../../console/tests/e2e/login.test.ts), [device](../../console/tests/e2e/device.test.ts), [accessibility and keyboard](../../console/tests/e2e/layout.test.ts). They run axe on every page. The [listener test](../../internal/controller/serve/console_test.go) checks that the console hides no API, health or gRPC path.

## Found on the way

- SvelteKit hides its page announcer with an inline style, which the content security policy blocks. The build removes it; the policy was not loosened.
- If the answer to the last setup step is lost, the recovery codes are lost too. The page says so and names the API route for new ones. There is no screen for that yet (P4-03).

## Failures in the first lab run

The first gate ran on `53e6552`. Two lab checks failed. The agent code had not changed since round 95.

- **Overlay lab, S4(e2):** the test read the kernel gate as soon as `status` stopped reporting it open. `status` does that when the apply starts, before the kernel gate closes. The agent log shows no error before the test gave up and stopped the agent. The test now waits for the injected failure first. The assertion on the closed gate is unchanged.
- **`join.sh`, step 4:** agent B did not finish its second enrollment within 90 s. The probable cause is the limit of 4 challenge attempts per 60 s (ADR-040) plus a retry backoff of up to 60 s. The test now waits 150 s.

Before the change, both passed when repeated: `join.sh` 3 times and the overlay lab 4 times, each on `53e6552` and on `aa837b8`. So neither failure was reproduced.

## Limits

- No administration screens (P4-03).
- PG-59: no screen reader pass, no run in the release versions of the browsers, no session that ended by real time, no run through the Cloudflare Tunnel, and the owner has not seen the design.
- The load time was not measured. The files have about 160 KB in total.
