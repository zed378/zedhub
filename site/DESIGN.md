# Landing page design

**Status:** direction approved by the owner on 2026-12-30 (ADR-224). The Indonesian text and the social image still need the owner's review.

**Reader:** a person who runs Linux servers for a small group and has devices behind home routers or carrier NAT. The page has to say what Zedhub does, how finished it is, and where the code is.

Dials (antislop): energy 2, rhythm 2, motion 1.

| Decision | Reason |
|---|---|
| Color tokens of `console/src/app.css` | The page and the product look like one thing |
| Accent only on the main button, links and focus | In the console, green marks a step. The diagrams use ink |
| System fonts, monospace only for commands and commit IDs | No extra file, no moving text |
| Radius 4 px on the button, square frames | The value of the console; the diagram reads like a printed label |
| The lockup of `icon/` in the header, the tile in the tab | The owner's mark (ADR-225). Two devices and the server between them, as in the diagram |
| No shadow, other icon or motion | Nothing needs them |
| Light or dark by system setting, no switch | As in the console. A switch would need a script |
| The limits have the strongest contrast on the page | People should not miss them |

**Motif:** a hatch means encrypted. A message is text only inside a device. Between the devices it is a hatched band, also inside the relay. The hatch appears once more on the edge of the limits.

**Plate:** two inline SVGs with the same facts, one wide and one tall. Only one is displayed, so a screen reader meets one. All words are real text.

**Chart:** a real table. Each cell holds its word; the inverted color only repeats it. On a narrow phone the Indonesian table scrolls inside its own region.

Targets: WCAG 2.2 AA, controls at least 44 px high, no sideways scroll from 320 px. No conformance is claimed before a person has tested the page with a screen reader.
