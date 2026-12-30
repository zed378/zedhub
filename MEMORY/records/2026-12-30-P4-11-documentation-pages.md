# Documentation pages on the site (P4-11)

Date: 2026-12-30. Decision: ADR-228. Verification status: tested in three browser engines; no person has used the pages with a screen reader or a phone.

## What exists

14 pages in English and Indonesian below `/docs/` and `/id/docs/`: start, quickstart, self-hosting, how it works, access rules, security limits, devices, names, routes and exit nodes, console, checks and monitoring, commands, configuration files, management API. They have a sidebar, a search that works with the keyboard, copy buttons and a theme that the browser remembers.

## What the tests found

1. The first version of the quickstart failed on a real system in two places. The relay key needs the database that the first start of the controller creates, and the relay refuses a certificate without the use `serverAuth`. Both are fixed ([round 112](2026-12-30-P4-09-round112-two-nodes-from-packages.md)).
2. Links between the pages were empty, because the frame did not pass its data to the page.
3. Escape closed the search results and opened them again.
4. Landing page: the status box and the header were wider than a small window at 200% text, and the dark picture stayed after a change to the light theme.

## Verification

| Check | Result |
|---|---|
| `go test ./site`: links, both languages, names in the source | passed |
| Playwright: Chromium 35, Firefox 12, WebKit 12 tests | passed |
| axe, light and dark, 360 and 1280 px, all 28 pages | no findings |
| No sideways scroll from 320 to 1440 px, also at 200% text | passed |

No CI exists (ADR-025). The tests ran on Windows.

## Not verified

- Reading by a native Indonesian reader, a screen reader and a real phone (PG-63).
