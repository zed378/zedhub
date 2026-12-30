# Design of the site

**Direction:** "Private Infrastructure", chosen by the owner on 2026-12-30 (ADR-229). Industrial product catalogue, network diagram and editorial page, with little decoration. It replaces the interactive first screen of the same day.

**Reader:** a person who runs Linux servers for a small group and has devices behind home routers or carrier NAT. After the first two sections this person can say what Zedhub does, and after the seventh what is not ready.

Dials (antislop): energy 2, rhythm 3, motion 2.

| Decision | Reason |
|---|---|
| Own colors in `public/tokens.css`, no longer those of the console | The owner gave the palette. Warm grey and one burnt orange separate the public site from the tool. The mark keeps its green, because `icon/` fixes it |
| Dark and light are equal and follow the system | The owner asked for both. A button changes the choice |
| Orange marks the main action, the relay path and the chosen item; green marks the direct path | Each color has one meaning, and a word or a shape always says the same |
| Geist for text, IBM Plex Mono for labels, measured values and commands | Two families, from the owner's list. Both are served from the site ([licenses](THIRD_PARTY_ASSETS.md)) |
| Corners of 4 px and 6 px, thin lines, no shadows, no icons | The diagrams are the pictures of this product |
| Every section has its own form: headline with diagram, steps beside a sequence, two columns, table with explanation, gates in a row, dark band with zones, list of states | The content differs, so a row of equal cards would hide it |

**Diagrams:** inline SVG with a title and a description. The first has a wide and a tall version, and only one is shown, so its words stay readable on a phone. The others are drawn 360 units wide for the same reason. A path that is in use is thick; one that is not is thin.

**Motion:** packets move only after a click on the two buttons below the first diagram, once. Scrolling marks the step or the zone beside the text. With reduced motion nothing moves, and the text says the same. There are no entrance animations.

**Without scripts** the page shows every explanation and the open menu.

**Status and lab result:** `content/status.json` and `content/nat.json` feed the start page and the documentation. No text repeats a state by hand.

**Documentation pages** (`docs.css`) use the same tokens and fonts, without figures or motion, in one text column of at most 46rem. The sidebar shows all pages, the right column the sections of this one. Below 62rem the sidebar becomes a menu.

Targets: WCAG 2.2 AA, controls at least 44 px high, no sideways scroll of the page from 320 px, also with text at 200%. LCP at most 2.5 s, INP at most 200 ms, CLS at most 0.1. No conformance is claimed before a person has tested the page with a screen reader.
