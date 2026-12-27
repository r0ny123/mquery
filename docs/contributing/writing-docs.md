# Writing docs

This page describes how the mquery docs site is laid out, how a page is built and how to check diagrams and evidence before a change is merged.

## Folder layout

The site is Zensical, configured in `zensical.toml` at the repository root, with pages under `docs/`.

| Folder | Purpose |
|---|---|
| `index.md` | What the product is, one picture, a short quickstart and links onward. |
| `get-started/` | Install and first search, as a tutorial. |
| `guides/` | One task per page, answering "how do I ...?". |
| `concepts/` | The mental model: architecture, one search, what changed, performance, glossary. |
| `internals/` | One page per component, for contributors and curious users. |
| `reference/` | Configuration, API, compose, CLI and metrics tables. |
| `contributing/` | Develop and write docs. |

These are the Diataxis sections: tutorial, how-to, explanation and reference. Navigation is listed explicitly in `zensical.toml`, with the sections in the order above. When you move or rename a page, add its old path to the redirects in `zensical.toml`, so old links keep working.

## Page anatomy

Every page opens with one or two sentences saying what it is for. Long pages get an "In short" box with three bullets. Then come plain headings, one idea per section. The page ends with a "Related" list of two to four links, and nothing after it.

Write in short sentences and plain words, using "you" for the reader. Define a term the first time it appears and link to the glossary where useful. A picture gets one sentence of alt text that says what is in it. Use at most one note per page, only when it prevents a mistake. Avoid em dashes, emoji, marketing words and filler intros or outros.

## Internals template

Each component page follows eight sections. Short components may merge sections 4 to 6, but do not pad a page.

1. What it does, in two sentences, and where it sits in the architecture picture.
2. Before and now: a diagram pair with the same layout and legend, plus a short table of what changed. If the component is new, say so in one sentence instead of inventing a "before".
3. How it works: a numbered flow with one diagram.
4. Why it is faster or safer: the mechanism, then a measured number with its method.
5. Configuration: the keys that change behaviour and their defaults, linked to their rows in the reference.
6. Design decisions and trade-offs: what was chosen and what was given up.
7. Edge cases and failure modes: the ones the code handles, and how each shows up.
8. Related: two to four links.

Write each section from the code. A default, a limit or a status code on a page must be the one in `src/`.

Every internals page links to its rows in the reference section and to the performance page for any number it quotes.

## Mermaid rules

Use plain `mermaid` fences with the default theme. Choose `flowchart LR`, `flowchart TB`, `sequenceDiagram` or `stateDiagram-v2`. The theme draws them with the Mermaid build pinned in `zensical.toml`. Keep a diagram to about 12 nodes and split a larger one into two diagrams. The same component keeps the same name, shape and position everywhere. Give each diagram a one-line caption saying what to notice.

## SVG rules

Architecture pictures, before and after pairs and charts are SVG files in `docs/img/`, written by `tools/docs/generate_diagrams.py`. Change the script, not the SVG, and run it from the repository root:

```sh
python3 tools/docs/generate_diagrams.py
```

It needs only the Python standard library. The font is embedded from `tools/docs/excalifont.b64`, so the pictures look the same everywhere. Open each changed SVG in a browser before you commit it: no text may overlap a box or another label.

- Use one hue, violet, with tints for fills, and Excalifont.
- A solid box is compute, a hatched box is data or storage, and a dashed box is an optional step or gate.
- Label arrows with what flows, such as rule text or file ids.
- One idea per picture, with a one-line caption saying what to notice.
- Before and after pairs are one picture, before above now, built from one layout. In before, replaced parts are grey and dashed; in now, new parts have a thick border. Every picture has a legend.
- Alt text states the content, not just "diagram".

Charts are SVG too: horizontal bars, violet for now and grey for before, value labels on the bars and the unit in the title. Only put two numbers side by side when they measure the same thing; say in the chart note when the hosts differ.

## Evidence rules

Every performance claim carries the number, what was measured, the data and machine, the method and a link to the section of the performance page that describes the method. Label numbers from a cloud container "measured in a cloud container (estimate)" and baseline numbers from the old design "before". When two measurements of the same thing disagree, use the later one. Do not invent a number, and do not write "up to Nx" without the median next to it.

## Build and render check

Run these from the repository root:

```sh
uvx --no-config --python 3.12 zensical==0.1.5 serve
uvx --no-config --python 3.12 zensical==0.1.5 build --strict
uv run --no-project --no-config --with playwright python tools/docs/check_render.py
```

The build must pass with no warnings; CI runs the same pinned build. `check_render.py` builds the site with the same pinned Zensical, serves it, opens every page in Chromium and fails on a Mermaid syntax error, a page whose built or drawn diagrams differ from the Mermaid fences in its Markdown, a broken image, an image without alt text, a console error or a redirect that lands nowhere. Pages with diagrams are opened twice, directly and by an in-site click, because the theme swaps pages without a full load. It uses Chrome at `/usr/bin/google-chrome` if it is there, and Playwright's own Chromium otherwise; install that once with `uv run --no-project --no-config --with playwright playwright install chromium`. Pass `--chrome PATH` to use another browser.

Screenshots and the interface GIF are retaken with `tools/docs/screenshots.py` against a running stack; its docstring lists what the stack needs.

## Related

- [Architecture](../concepts/architecture.md)
- [Performance](../concepts/performance.md)
- [Develop](develop.md)
