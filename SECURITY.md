# Security policy

## Supported versions

Zedhub has no release yet. Only the current `main` branch gets fixes. Do not use it in production.

## Report a vulnerability

Report it privately through [GitHub](https://github.com/zed378/zedhub/security/advisories/new), and not in a public issue. Please include:

- the commit that you looked at,
- the program and its configuration, without real keys, tokens or addresses,
- the steps that show the problem, and what an attacker gains.

Test only on machines and networks that are yours. The [NAT lab](test/lab/README.md) runs everything on one Linux VM.

There is no bug bounty and no promised response time.

## Known limits

The [threat model](docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md) and the [abuse cases](docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) list what Zedhub does not protect against. The [backlog](TASKS/BACKLOG.md) lists the open security gaps (SG-nn). A new way to use a known gap is still worth a report. No outside security review has taken place.
