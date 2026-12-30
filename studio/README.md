# FORSe Studio — native desktop UI (Blood `pkg/ui`)

A native (no webview, GPU-rendered) app that opens a FORSe case directory and shows its
timeline graph.

```
blood build forse.ui.main -o ./forse-studio
./forse-studio /path/to/case.forse
```

## Screens

- **Top bar** — case name, counts (entities / edges / facts / findings), buttons `Fit`,
  `Expand`, `Clear`.
- **Findings (left)** — every finding from `findings` with severity; click one to focus it
  (the map then shows its nodes plus one hop of context). `All findings` shows everything.
- **Map (centre)** — timeline graph: X = time (window shown above the canvas), Y = lane
  (one row per logon-session vector; entities without a session are grouped into lanes by
  kind family: network / files / services / registry / processes / identities).
  - drag — pan (time window and rows)
  - wheel — zoom the time axis around the cursor
  - hover / click — highlights the node; the inspector shows kind, label, key, lane
  - finding nodes get a red halo, the selected node a white ring
  - hard edges are solid, soft edges are dashed
- **Inspector (right)** — the selected (or hovered) node.

## Data

Reads `case.db` directly (sqlite): `entities`, `edges` (support fact → finding), `findings`,
`vectors`/`vector_entities` (lanes), `facts` + `evidence` (locators). Loaded once at start
(~63k entities, ~86k edges, ~170k facts for the Szechuan case; startup ~2 s).

## Build requirements (Linux)

- Clang 19+, Vulkan driver, Wayland/XCB/xkbcommon/FreeType/HarfBuzz/Fontconfig dev packages.
- wgpu-native v29 **headers + library must be inside the compiler's allowed include path**:
  `pkg/ui`'s C sources are compiled under a sandbox that only admits includes under the
  package root (a `BLOOD_CC` wrapper `-I` to a directory outside it is refused with
  "is outside package root"). The working setup here: copy `include/webgpu/*.h` to
  `/usr/local/include/webgpu/` and `libwgpu_native.so` to `/usr/local/lib/` (the package
  already has `-I/usr/local/include` and `-L/usr/local/lib` in its link flags) and run
  `ldconfig`. No `BLOOD_CC` needed.

## Limits

A canvas box draws at most 256 strokes, so the map is split into 4 horizontal tiles and the
visible subgraph is capped (`MAX_NODES` 150, `MAX_EDGES` 160). The view is intentionally a
*progressive* explorer: findings → one hop of context → `Expand` on a selected node.
