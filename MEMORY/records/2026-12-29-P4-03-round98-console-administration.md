# Round 98: console administration (P4-03)

Date: 2026-12-29. Decision: ADR-217. The owner approved the design; the other points were decided by delegation, and the owner can reopen them. Specification: [P4-03](../specs/P4-03-console-administration.md). Verification status: tested on a laptop against a real controller on the local host, and on the lab VM without the console build. Not tested in production.

## What changed

- **Console:** [pages](../../console/README.md) for networks, devices, approvals, pre-auth keys, tags, policy, routes, exits, DNS, users, roles, API tokens, audit events, relays and system, and the actions of the own account.
- **Parity:** [`contract.test.ts`](../../console/src/lib/contract.test.ts) reads routes, rights, token scopes and audit actions from the Go source and compares them with the console.
- **Deleting a network:** the [store](../../internal/controller/store/sqlite/repo_networks.go) removes unused pre-auth keys and outbox rows with a network that no device ever joined.
- **CLI:** the usage text of `zedhub up --login` names the console.

## Verification

No CI exists (ADR-025).

| Check | Result |
|---|---|
| `bash scripts/console.sh check` on Windows 11 | Passed: type check without warnings, build, 77 unit tests, and 130 browser tests in Chromium, Firefox, WebKit and at 360 px (13.1 minutes, 4 workers) |
| Earlier browser runs | Failed: 5 s waits under load, an error in one test, a performance hint of WebKit, and the lost focus described below. All are fixed; the run above is the first one without a failure |
| Lint set on a clean checkout of `c8de833` | gofmt, golangci-lint, `go vet`, staticcheck (each for Windows and Linux), gosec, govulncheck and the build matrix passed. Two checks failed there at first. The contract check found no tools in the clean checkout; it passed from the main one, with the same `proto/` and `scripts/`. The gitleaks result is in the next row |
| gitleaks on the commits of this round | First run: 4 findings, all false: two expressions that pass a password on, from `proof.password` and from `makePassword()`. `.gitleaks.toml` now allows exactly these two in `console/src`. A test with invented values in the same folder still reports literal passwords. Second run: no findings |
| Lab VM on `7815470`: `make check`, race tests, root tests, overlay lab | Passed. Later commits change only the console and documents. The VM has no Node, so it covers the placeholder page |

The browser tests cover the console part of AB-01, AB-11 to AB-16, AB-18, AB-19, AB-21 and AB-25: [administration](../../console/tests/e2e/admin.test.ts), [accessibility and keyboard](../../console/tests/e2e/layout.test.ts). `TestDeleteUsedNetwork` covers the deletion through the API.

## Found on the way

- **Deletion was blocked for good.** Nothing calls `PruneOutbox`, so one change to a tag, the DNS settings or the policy kept a network from being deleted. A pre-auth key did the same. The deletion is fixed; the missing pruning is PG-61.
- **Wrong advice.** The console told the person to remove the devices of a network before deleting it. ADR-078 keeps such a network anyway. The text now says so.
- **Wrong label.** The button that rejects a route offer was announced as "Revoke". axe found it.
- **Old text after publishing.** The policy page fell back to the previous version for a moment after a publication. It now takes the published one at once.
- **Answers to a closed step.** When a person opened another step before the answer came, the page kept the old state, and the next change was refused as a conflict. The page now loads the state again. A step that makes a secret always shows it, because the controller never does so again.
- **Lost focus in WebKit.** WebKit does not focus a button that is clicked, so the focus did not return to it after "Cancel". The step now returns to the button that is marked as open.
- **Allowlists of gitleaks 8.28.** A global allowlist with a path and a value skips the whole file in the mode `gitleaks dir`, but not in `gitleaks git`. The new exception therefore belongs to its rule. The older entry for `docs/SECURITY/04` is global, so only scans of commits check that file.
- Publishing a policy with the same content makes no new version, so it causes no conflict for others.

## Limits

- PG-59: no screen reader, no released browsers, no session that ended by real time, no run through the Cloudflare Tunnel.
- PG-60: the API does not say whether a device is online, so the console does not either.
- Pages do not update by themselves.
