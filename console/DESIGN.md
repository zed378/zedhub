# Console design

**Status:** approved by the owner on 2026-12-29 (ADR-217).

## Who uses it and for what

Two groups use the console. Most people open it once per device, with a code in
one hand and a terminal in the other. Administrators come back for longer work. The most important moment is the comparison of a device
fingerprint, because a wrong confirmation lets a stranger into the network.

## Direction

- **Character:** a workshop label, not a dashboard. Warm paper, dark green ink,
  plain sentences.
- **The one accent** marks the step that changes something, and the focus ring.
  Nothing else is green.
- **The fingerprint plate** is the only large element. It is the thing to look at.
- **Type:** the fonts of the system, because the controller serves no others and
  loads nothing from outside. Codes, keys, IDs and fingerprints use the
  monospace font of the system, so that similar characters stay apart.
- **Shape:** one small radius for controls. No shadows or gradients, and no icons
  beside the mark.
- **Motion:** none.
- **Theme:** light or dark after the setting of the system. Both are tested.
- **Name:** the lockup of [`icon/`](../icon/README.md) in the header, and the tile
  in the tab (ADR-225). Its green dot is part of the mark, not an accent.

Dials (antislop): energy 1, rhythm 1, motion 1.

## Tokens

The values are in [`src/app.css`](src/app.css). A unit test computes the contrast
of every pair in both themes: 4.5 to 1 for text, 3 to 1 for borders and focus.

## Layout

One column with a reading width up to 64 rem, then two columns on the account
page. Forms stay 26 rem wide, and the steps of the administration pages 40 rem. Every control is at least 44 px high. The narrowest
supported width is 360 px.

## Administration pages

- **Rows, not tables.** An entry has its name, then pairs of label and value that
  wrap. The same markup works at 360 px and on a wide screen.
- **Steps, not dialogs.** A change opens a framed step below its button. It names
  the target and the effect and gets the focus. Only the button that sends the
  change has the accent. Cancel returns the focus.
- **Results** stand at the top of the page and get the focus.
- **Areas of a network** are links in one line. On a phone they show only on the
  first page of the network, so that the content comes first on the others. The
  main navigation is behind the button "Menu" there.
- **IDs and technical names** such as token scopes and audit actions stay as the
  API writes them, in the monospace font.
