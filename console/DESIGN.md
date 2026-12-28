# Console design

**Status:** draft. The owner delegated the choices of P4-02 (ADR-215) and has not seen this direction yet. The owner can replace any of it.

## Who uses it and for what

Two groups use the console. Most people open it once per device, with a code in
one hand and a terminal in the other. Administrators come back for longer work
from P4-03 on. The most important moment is the comparison of a device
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
- **Shape:** one small radius for controls. No shadows, gradients or icons.
- **Motion:** none.
- **Theme:** light or dark after the setting of the system. Both are tested.
- **Name:** plain text. There is no logo yet.

Dials (antislop): energy 1, rhythm 1, motion 1.

## Tokens

The values are in [`src/app.css`](src/app.css). A unit test computes the contrast
of every pair in both themes: 4.5 to 1 for text, 3 to 1 for borders and focus.

## Layout

One column with a reading width up to 64 rem, then two columns on the account
page. Forms stay 26 rem wide. Every control is at least 44 px high. The narrowest
supported width is 360 px.
