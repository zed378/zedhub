# Landing page design

**Status:** redesigned from scratch on 2026-12-30 in the **Visual Story / Interactive First** direction chosen by the owner.

**Reader:** a person who runs Linux servers for a small group and has devices behind home routers or carrier NAT. The first screen is the interactive topology simulator itself; text stays minimal and supports the visual story below.

Dials (antislop): energy 3, rhythm 3, motion 2.

| Decision | Reason |
|---|---|
| Full-viewport interactive topology stage on arrival | Lets visitors immediately test real NAT scenarios, switch Direct vs Relay, and trace packet encryption boundaries before reading paragraphs |
| Minimal single-line header | Keeps focus on the interactive stage while giving one-click access to Matrix, Access, Status, Limits, Docs, theme, and language |
| Exact palette tokens of `console/src/app.css` | Matches the product UI in both light and dark modes with verified WCAG AA contrast |
| Scenario chips grounded in lab data (`C-05`) | Home + Office resolves direct; Symmetric + CGNAT and Symmetric + Symmetric fall back to relay |
| Trimmed section copy and reordered story | Matrix follows the simulator directly, then the real console screenshot, compact status ledger, four-program dock, and dark limits wall |
| Bounded packet trace animation (`motion 2`) | One cycle per click, synchronized with a live status readout; stops under `prefers-reduced-motion: reduce` |
| Self-hosted `site.js` (`script-src 'self'`) | Zero cookies and zero external requests |

**Motif:** diagonal hatch marks encrypted data in transit (and inside the relay); plaintext appears only inside endpoint devices.

**Plate:** two inline SVGs with the same facts, one wide and one tall. Only one is displayed at a time so a screen reader meets one.

**Chart:** a real HTML table. Each cell holds its word; hover highlights row and column and updates the readout.

**Documentation pages** (`docs.css`): the same tokens and type, but no figures, no motion and one text column of at most 46rem. The sidebar shows all pages, the right column the sections of this one. Below 62rem the sidebar becomes a menu. Without scripts every page stays readable and the menu is open.

Targets: WCAG 2.2 AA, controls at least 44 px high, no sideways scroll from 320 px. No conformance is claimed before a person has tested the page with a screen reader.
