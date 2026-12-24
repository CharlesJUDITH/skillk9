# Web UI design

Rules for `internal/web/index.html`. The page is one file with no build step and no dependencies.

## Theme
A quiet instrument for reading evidence. The risk map is the one bold element; everything else stays neutral.

## Colour
**Colour only ever means risk.** Buttons, links, focus and selection use ink on neutral surfaces.
Each level has two tokens: `--m-*` for marks (squares, bars, lines) and `--crit`, `--high`, … for text,
which must reach 4.5:1 on its background in both themes. Never show a level by colour alone: name it too.
The logo in the header is the dog without its orange tile, because that orange reads as "high". The tile is for the browser tab.
"Info" marks are hollow so they can't be mistaken for "clean".

## Type
System sans for the interface, system mono only for paths, code, rule ids and line numbers.
Sentence case. Tabular figures for counts and scores. Nothing smaller than 12px.

## Components
- **Square**: one skill or one level. The same shape in the map, the list, filters and findings.
- **Score scale**: one track per level, the skill's own filled up to its score, with the rules behind it as buttons below. `BAND` must match `Severity.band` in `models.go`.
- **Changes since review**: added lines are bold with "+", removed ones struck through with "−". No green or red: colour means risk, so flagged lines keep their tint.
- **Reviewed**: the square turns hollow and the skill moves to the end of the list. Its level and score never change.
- **Finding**: opens in place with the evidence, the reason, and a button for every matching line.
- **What causes them**: files on the left, kinds of finding on the right. Draw only links the audit found. At most nine rows on the left.
- **File view**: flagged lines are tinted and say why, under the line.

## Layout
Sizes sit on a 4px grid. On a wide window the list and details scroll separately; under 860px the page is one column.
No cards inside cards, no shadows for depth, hairline borders only.

## Motion
One moment: the map is swept from grey to colour after a scan. Everything else answers a click in 150–200ms.
All of it is off under reduced motion.

## Do
- Keep totals consistent with the rows shown ("Showing 17 of 354").
- Return focus and scroll position when a view closes.
- Say what to do next in every empty and error state.

## Don't
- Load anything from another host, fonts included. A test enforces it.
- Put text from a skill into the page without `esc()`.
- Suggest that the score sets the level. The most serious finding does; the score only ranks skills within it.

## Rendering
The map uses WebGPU and falls back to a 2D canvas. It draws only when something changes. The skill list holds the same
information, so the map is never the only way to reach a skill.
