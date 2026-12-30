# Zedhub mark

The mark is concept B, "Hub". The two plates are two devices, and the dot is the hub (controller and relay) that brings them together. The gap is deliberate: the hub arranges the connection, but is no part of the devices.

| Folder | Use |
|---|---|
| `zedhub-master.svg` | Source for Inkscape, Figma or Illustrator, with all variants in named groups |
| `1-mark` | The mark alone. `light` is for a light background, `dark` for a dark one |
| `2-app-icon` | App icons. `maskable` is for PWA and Android |
| `3-favicon` | Browser tab, drawn again on a 16 px grid |
| `4-lockup` | The mark with the name Zedhub. The letters are paths |
| `5-concepts` | Concepts A, B and C |

## Colors

| Part | Light | Dark |
|---|---|---|
| Plates (`peer-a`, `peer-b`) | `#1c2620` | `#e9ece4` |
| Dot (`hub`) | `#187a53` | `#8fd3b1` |
| Background | `#f4f2ea` | `#141a16` |

The background of the app icon is `#14573f`. Except for `#187a53`, all colors come from `console/src/app.css`.

## Change the colors with CSS

Put the content of `zedhub-mark-themable.svg` into the HTML, not into an `<img>`:

```css
:root { --zedhub-ink: #1c2620; --zedhub-accent: #187a53; }
@media (prefers-color-scheme: dark) { :root { --zedhub-ink: #e9ece4; --zedhub-accent: #8fd3b1; } }
```

Without the two variables, the mark uses `currentColor`. The `-auto` files follow the theme of the system, not a theme button in an application.

## Rules

- Keep free space around the mark, at least as wide as one plate is high (a quarter of the height of the mark).
- Below 24 px, use the files in `3-favicon`.
- Do not turn or mirror the mark, and do not close the gap around the dot.

The letters of the name are Inter Display SemiBold (SIL Open Font License).

## Where it is used

The landing page and the console have the lockup in the header and `zedhub-favicon-tile.svg` in the tab. Both draw the lockup inline, because their content policy blocks styles inside a page. A test in `site/` compares the copies with the files here (ADR-225).
