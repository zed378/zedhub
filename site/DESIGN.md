# Landing page design

**Status:** implemented on 2026-12-30 from the **Private Infrastructure** (Industrial Luxury × Network Engineering × Editorial Minimalism) revamp blueprint.

**Reader:** a person who runs Linux servers for a small group and has devices behind home routers or carrier NAT. The page follows nine ordered chapters from positioning and topology through lab evidence, explicit access rules, trust boundaries, platform status, and self-hosted architecture.

Dials (antislop): energy 2, rhythm 3, motion 2.

| Decision | Reason |
|---|---|
| Exact two `:root` color blocks of `console/src/app.css` | Matches the console identity in both light and dark themes and passes `tests/site.test.ts` contrast checks |
| Question-led navigation (`How it works`, `Evidence`, `Security`, `Status`, `Architecture`, `Docs`) | Replaces internal names with the order visitors evaluate infrastructure software |
| Hero eyebrow + `Your network. Your rules. Your infrastructure.` + interactive topology panel | Communicates direct-first connectivity and operator control within the first screen |
| Self-hosted vector SVG illustrations (`hero-mesh.svg`, `nat-traversal.svg`, `firewall-gate.svg`, `relay-blind.svg`) | Crisp at every DPI, ~15 KB total, theme-aware via `prefers-color-scheme`, zero external requests |
| Interactive 5x5 NAT matrix with summary strip and methodology note | Turns lab evidence into an inspectable engineering record while naming commit, date, and VM limits |
| Interactive 5-zone trust boundary explorer (`Endpoint`, `Controller`, `Relay`, `TLS proxy`, `Exit node`) | Keeps every threat boundary explicit and scannable on a high-contrast dark band |
| Standardized platform status labels (`Lab tested`, `Built, unverified`, `None`, `Planned`) | Prevents implying support from build success alone |
| `theme.js` loaded before paint + self-hosted `site.js` (`script-src 'self'`) | No theme flash, no cookies, no external requests |

**Motif:** diagonal hatch marks encrypted traffic in transit and inside the relay; plaintext appears only inside endpoint devices.

**Plate:** two inline SVGs with the same facts, one wide and one tall. Only one is displayed at a time so a screen reader meets one.

**Chart:** a real HTML table. Each cell holds its word; hover highlights row and column and updates the readout.

Targets: WCAG 2.2 AA, controls at least 44 px high, no sideways scroll from 320 px. No conformance is claimed before a person has tested the page with a screen reader.
