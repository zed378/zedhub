# Zedhub start page

**Private Infrastructure** is the direction the owner chose in [ADR-229](../MEMORY/DECISIONS.md#adr-229--new-design-of-the-site-with-one-source-for-the-state-of-the-product). The reader runs Linux servers and wants to connect devices behind different routers. The page follows one laptop and one server from the first encrypted packet to the rules at the receiver. The reader can then check the evidence and decide whether to try the software.

The visual reference is a service manual. The same laptop, server, single relay and stacked controller recur in the drawings. Their faces, sockets and vents distinguish them even in one color. A straight trace means direct, a bent trace passes through the relay, and short dashes carry control messages. Line weight shows which path carries traffic. A cross marks a broken path.

## Composition

| Section | Form and reason |
|---|---|
| Opening | The headline and two actions sit beside an isometric wiring diagram. Putting the controller above the devices and the relay below keeps management separate from packet delivery. The initial view shows a successful direct test. Both the lead and the relay label say where the first packets go. |
| Product | Three numbered steps share one vertical drawing. The laptop and server stay in the same columns while the route changes. Matching brackets connect the current paragraph to enrollment, the switch to direct, or the return to the relay. |
| Paths | Two small drawings share the same scale and endpoints. Only the route changes. The shared line below explains what stays the same: encryption and packet checks. The heading refers to omitting a hop, not a measured speed advantage. |
| Evidence | A dark field holds the test record and the matrix together. The date, commit, single VM and simulated routers qualify the result. The time to direct has its own sample count and target because the relayed pairs never went direct. Selecting a cell explains the port behavior behind that result. |
| Access | A vertical trace branches at the receiving device. Joining and seeing a peer come before the allow or drop decision. The console picture shows the fingerprint check at sign-in, so the reader can distinguish it from administrator approval. |
| Security | Two branches show where TLS and WireGuard end. Each component has an example of what it sees. Five open entries answer the same four questions about visibility, changes, unreadable content and operator precautions. Keeping all five open makes the relay and exit node easy to compare. |
| Status | A ruled list aligns the component, state, scope, evidence link and date. Each row keeps its evidence when the columns stack. A shape and a written state distinguish a build from a lab run. |
| Programs | A deployment drawing places the four executable names on the machines that run them. A short glossary gives each name a job. Requirements sit next to links for setting up the servers and testing two devices. |
| Start | A short pre-release note accompanies the choice between documentation and source. The footer groups product sections, references and project links. Its theme link opens and focuses the header control so both ends of the page use the same setting. |

## Type, color and scale

The page uses the [local Geist and IBM Plex Mono files](THIRD_PARTY_ASSETS.md). Geist carries headings, prose and controls. Plex Mono aligns measurements, program names and diagram annotations. The 82.5rem maximum width leaves space for a drawing beside a readable text column. Different column widths follow the content: the matrix gets more room than the test note, and the trust entries get more room than their diagram.

The shared [tokens](public/tokens.css) pair warm paper with dark ink in light mode and near-black with off-white in dark mode. The light accents are darker than the starting palette for contrast on the grey surface. Copper marks primary actions, relay traces and the current reading position. Green marks a direct path. The green hub belongs to the original lockup. Evidence keeps the dark palette in both themes so the same marks identify the same results. Rules and small corner radii separate controls from the drawings.

## Interaction and small screens

- Selecting a path moves one dash along the visible trace and updates the explanation. A second selection cancels the first trace. Reduced motion keeps the static path, label and explanation. Scrolling marks the current section, step and trust entry without moving the reader. The sequence and trust drawings stay alongside the text only when there is room and motion is permitted.
- The NAT results start as a table with row and column headers. The script adds one roving button stop, arrow-key navigation and a live explanation. Pointer, touch and keyboard use the same cell data. Below 39rem of table space, numbered axes and a key replace long headings. The cells repeat the straight and bent traces from the opening. This leaves room for five touch targets across a narrow screen.
- Container queries respond to the available space in rem. Below 33rem the main illustration uses a separate 304-unit drawing with closer endpoints and repositioned labels. The smaller drawings have their own narrow coordinate systems. At large text sizes, columns stack and actions wrap. Only the table region allows horizontal scrolling.
- Without scripts the menu, both route descriptions and all three matrix explanations are visible. Script-only controls start hidden. The console image reserves 440 by 412 pixels at full size, loads lazily and follows the language and theme.

## Sources and checks

The [one template](home/index.html) pairs English and Indonesian text. Claim IDs refer to [CLAIMS.md](CLAIMS.md). The start page and documentation draw their rows from [status.json](content/status.json) and [nat.json](content/nat.json). The server assigns each pair its explanation key. The browser does not infer outcomes from router names.

Documentation pages share the tokens and fonts. They keep one reading column, a page list and a section index. The separate 404 page shares the start page's action links and wrapping rules.

Targets: WCAG 2.2 AA, 3px focus outlines, controls at least 44px high and no page overflow from 320px at normal and doubled text size. Performance targets are LCP at most 2.5 s, INP at most 200 ms and CLS at most 0.1. These are acceptance targets. Browser checks, a screen-reader pass and performance measurements require separate evidence.
