# Landing page design

**Status:** revamped to Precision Infrastructure direction on 2026-12-30 per owner request.

**Reader:** a person who runs Linux servers for a small group and has devices behind home routers or carrier NAT. The page has to say what Zedhub does, how finished it is, and where the code is.

Dials (antislop): energy 3, rhythm 3, motion 2.

| Decision | Reason |
|---|---|
| Color tokens of `console/src/app.css` | The page and the product look like one thing; derived surface and tint tokens use `color-mix` |
| Accent only on primary actions, active toggles, links and focus | In the console, green marks an active step. Diagrams use ink and accent for the active path |
| System fonts, monospace only for commands, commit IDs and program names | No extra network font request; monospace signals exact CLI/commit artifacts |
| Radius 4 px on controls and boxes; square diagram frames | Matches console geometry while keeping the topology plate printed-label sharp |
| The lockup of `icon/` in the header, the tile in the tab | The owner's mark (ADR-225). Two devices and the server between them, as in the diagram |
| Self-hosted vanilla JS (`site.js`, `script-src 'self'`) | Zero cookies and zero external requests; enables the path switcher, NAT pair picker, status filter, command copy and theme switch |
| Motion only as an answer (`motion 2`) | The relay path runs for a moment after someone selects it, and controls react to hover and press. Sections do not fade in, and nothing that cannot be clicked moves under the pointer. All of it stops under `prefers-reduced-motion: reduce` |
| No shadows, no colored side stripes, no status dots | Nothing on the page floats, and none of these would mark a state. Rules and spacing separate the parts |
| The release status stands below the lead, not above the headline | It answers the question that follows the lead. Above the headline it looked like a badge |
| Boxes only around the diagram, the command and the picture | They hold an object. Text sections use a rule above or below their headings |
| Light or dark by system setting with working theme toggle | Respects OS preference by default and lets visitors inspect both themes without leaving the page |
| The limits have the strongest contrast on the page | People should not miss them |

**Motif:** a hatch means encrypted. A message is text only inside a device. Between the devices it is a hatched band, also inside the relay. The hatch appears once more on the edge of the limits.

**Plate:** two inline SVGs with the same facts, one wide and one tall. Only one is displayed, so a screen reader meets one. All words are real text. Interactive buttons toggle direct vs relay path emphasis.

**Chart:** a real table. Each cell holds its word; the inverted color only repeats it. Two native select fields pick a pair, name its result in a sentence and frame its cell, so a keyboard and a touch screen work as well as a mouse. The cells themselves are not controls. On a narrow phone the table scrolls inside its own region.

**Documentation pages** (`docs.css`): the same tokens and type, but no figures, no motion and one text column of at most 46rem. The sidebar shows all pages, the right column the sections of this one. Below 62rem the sidebar becomes a menu. Without scripts every page stays readable and the menu is open.

Targets: WCAG 2.2 AA, controls at least 44 px high, no sideways scroll from 320 px. No conformance is claimed before a person has tested the page with a screen reader.
