# Writing docs

This page describes how the mquery docs site is laid out, how a page is built and how to check diagrams and evidence before a change is merged.

## Folder layout

The site is Zensical, configured in `zensical.toml` at the repository root, with pages under `docs/`.

| Folder | Purpose |
|---|---|
| `index.md` | What the product is, one picture, a short quickstart and links onward. |
| `getting-started/` | Install and first search, as a tutorial. |
| `guides/` | One task per page, answering "how do I ...?". |
| `concepts/` | The mental model: architecture, one search, what changed, performance, glossary. |
| `internals/` | One page per component, for contributors and curious users. |
| `reference/` | Configuration, API, compose, CLI and metrics tables. |
| `contributing/` | Develop and write docs. |

These are the Diataxis sections: tutorial, how-to, explanation and reference. Navigation is listed explicitly in `zensical.toml`, with the sections in the order above.

## Page anatomy

Every page opens with one or two sentences saying what it is for. Long pages get an "In short" box with three bullets. Then come plain headings, one idea per section. The page ends with a "Related" list of two to four links, and nothing after it.

Write in short sentences and plain words, using "you" for the reader. Define a term the first time it appears and link to the glossary where useful. A picture gets one sentence of alt text that says what is in it. Use at most one note per page, only when it prevents a mistake. Avoid em dashes, emoji, marketing words and filler intros or outros.

## Internals template

Each component page follows eight sections. Short components may merge sections 4 to 6, but do not pad a page.

1. What it does, in two sentences, and where it sits in the architecture picture.
2. Before and now: a diagram pair with the same layout and legend, plus a three to five row "what changed / why it matters / evidence" table.
3. How it works: a numbered flow with one diagram.
4. Why it is faster or safer: the mechanism, then a measured number with its method.
5. Configuration: the keys that change behaviour, their defaults and when to change them.
6. Design decisions and trade-offs: what was chosen, what was given up and what was rejected.
7. Edge cases and failure modes: crash, full disk, timeout and bad input, and how each shows up.
8. Related: two to four links.

Every internals page links to its rows in the reference section and to the performance page for any number it quotes.

## Mermaid rules

Use plain `mermaid` fences with the default theme. Choose `flowchart LR`, `flowchart TB` or `sequenceDiagram`. Keep a diagram to about 12 nodes and split a larger one into two diagrams. The same component keeps the same name, shape and position everywhere. Give each diagram a one-line caption saying what to notice.

## SVG rules

Architecture pictures, on-disk layouts and before and after pairs are SVG files in `docs/img/`, generated from a checked-in script.

- Use one hue, violet, with tints for fills, and Excalifont.
- A solid box is compute, a hatched box is data or storage, and a dashed box is an optional step or gate.
- Label arrows with what flows, such as rule text or file ids.
- One idea per picture, with a one-line caption saying what to notice.
- Before and after pairs use the same layout and legend. In before, removed parts are greyed or dashed; in now, new parts are highlighted.
- Alt text states the content, not just "diagram".

Charts are SVG too: horizontal bars, violet for now and grey for before, value labels on the bars and the unit in the title.

## Evidence rules

Every performance claim carries the number, what was measured, the data and machine, the method and a link to the section of the performance page that describes the method. Label numbers from a cloud container "measured in a cloud container (estimate)" and baseline numbers from the old design "before". When two measurements of the same thing disagree, use the later one. Do not invent a number, and do not write "up to Nx" without the median next to it.

## Build and render check

Run these from the repository root:

```sh
uvx zensical==0.1.5 serve
uvx zensical build --strict
```

The build must pass with no warnings. Then check the built output with a browser pass: serve `site/`, open every page with Playwright and fail on any Mermaid "Syntax error", broken image or console error. Install the browser once with `uv run --with playwright playwright install chromium`.

## Related

- [Architecture](../concepts/architecture.md)
- [Performance](../concepts/performance.md)
- [Develop](develop.md)
