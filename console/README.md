# Web console

The console is a SvelteKit app that the controller serves from its own address
([ADR-018](../MEMORY/DECISIONS.md), ADR-215, ADR-217). It uses only the REST API and has a
page for everything that the API can do.

## Build and test

You need Node 26 and npm 12. Run these from the root of the repository:

| Command | What it does |
|---|---|
| `make console` | Checks the types and builds the console into `internal/controller/console/dist` |
| `make console-check` | Does the same, then runs the unit tests and the browser tests |

The browser tests need the browsers once: `npx playwright install chromium firefox webkit`
in this directory. They start a real controller on the local host with accounts made up
for each test. They save no screenshots, videos or traces, because those would hold
passwords and codes.

The build is not committed. After `make console`, build the controller as usual.

## Rules

- The content security policy blocks inline styles and scripts. Use classes, not `style`.
- Never store account data or secrets in the browser, and never put them in an address.
- Do not poll. A request in the background keeps a session alive.
- Every text is in `src/lib/i18n/en.ts` and `id.ts`. The tests compare the two.
- A new API route, right, token scope or audit action needs its place in the console.
  `src/lib/contract.test.ts` reads the Go source and fails without it.
- Hide a control that the role does not allow, but never rely on that. The controller decides.
- Colors are in `src/app.css`, the reasons in [DESIGN.md](DESIGN.md).

The requirements are in the [console specification](../docs/FRONTEND/00-CONSOLE.md).
