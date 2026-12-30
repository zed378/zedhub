# Landing page (P4-11)

Date: 2026-12-30. Decisions: ADR-224, ADR-225. Verification status: automated tests on a Windows laptop only. The page is not published.

## What changed

- `site/` holds one static page in English and Indonesian, without scripts and without a build step.
- [`site/CLAIMS.md`](../../site/CLAIMS.md) names the evidence of every statement. [`site/DESIGN.md`](../../site/DESIGN.md) gives the reasons for the design.
- `make site-check` runs the tests of the page.
- [`SECURITY.md`](../../SECURITY.md) tells people to report vulnerabilities through the private reporting of GitHub, which was switched on for the repository today.
- The owner supplied a mark after the first version. The page, the console, the social image and `README.md` use it (ADR-225, [`icon/`](../../icon/README.md)).

## Verification

No CI exists (ADR-025). Playwright 1.66.1 with its own builds of Chromium, Firefox and WebKit: all 30 tests passed. The console passed its type check, 80 unit tests and its browser tests with the mark in the header.

- Every statement has a claim with status `NOW`, and a claim with a required limit has that limit in the same section.
- Both languages have the same structure, claims, numbers and links. The chart equals the lab result of ADR-184.
- Colors equal those of the console, and text has a contrast of at least 4.5 to 1 in both themes.
- No script, cookie or request to another site. The server of the tests sends the headers of `headers.example`.
- No sideways scroll from 320 to 1440 px, also with text at 200%. axe reports nothing in both languages and themes.

The first run failed in two places. Grid columns grew with long words at 200% text and were given a minimum of zero. WebKit does not put links in the Tab order by default, so the order is checked in Chromium and Firefox only.

Two deliberate faults made the tests fail as intended: a claim that waits for a release, and a picture from another site.

## Not verified

- A screen reader, a real phone, and the released versions of the browsers.
- The Indonesian text by a native reader, and the social image by the owner.
- Loading times. The page was not measured on a slow connection.
- Domain, server, certificate and live headers (PG-63).
