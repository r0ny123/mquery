"""Generate every mquery docs diagram from one style and inline data.

Run from the repository root with `python tools/docs/generate_diagrams.py`.
The script writes all SVGs into docs/img; the markdown pages reference them.
"""

from pathlib import Path
import html

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / "docs" / "img"
FONT = (HERE / "excalifont.b64").read_text().strip()

VIOLET = "#6d28d9"
LIGHT = "#ede9fe"
GREY = "#9ca3af"
GREY_BG = "#f3f4f6"
WHITE = "#ffffff"

STYLE = (
    f"@font-face{{font-family:Excalifont;src:url(data:font/woff2;base64,{FONT}) format('woff2')}}"
    "text{font-family:Excalifont,'Comic Neue',sans-serif;fill:#4c1d95;text-anchor:middle}"
    ".t{font-size:20px}.s{font-size:14px}.l{font-size:14px;fill:#6d28d9}"
    ".h{font-size:24px;fill:#4c1d95;text-anchor:start}.k{font-size:14px;fill:#6d28d9;text-anchor:start}"
    ".grey text{fill:#6b7280}.now{stroke-width:3}"
)

DEFS = (
    '<defs><pattern id="hatch" width="10" height="10" patternUnits="userSpaceOnUse" '
    'patternTransform="rotate(45)"><rect width="10" height="10" fill="#f5f3ff"/>'
    '<line x1="0" y1="0" x2="0" y2="10" stroke="#c4b5fd" stroke-width="3"/></pattern>'
    '<marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" '
    'markerHeight="8" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" '
    'fill="#6d28d9"/></marker></defs>'
)


def e(text):
    return html.escape(str(text), quote=True)


def frame(name, title, desc, width, height, body):
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" aria-labelledby="t d">'
        f'<title id="t">{e(title)}</title><desc id="d">{e(desc)}</desc>{DEFS}'
        f'<style>{STYLE}</style><rect width="{width}" height="{height}" fill="{WHITE}"/>'
        f'{body}</svg>'
    )
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{name}.svg").write_text(svg + "\n")


def box(x, y, w, h, title, sub="", kind="compute", grey=False, now=False):
    if grey:
        fill, stroke = GREY_BG, GREY
    elif kind == "data":
        fill, stroke = "url(#hatch)", VIOLET
    elif kind == "gate":
        fill, stroke = WHITE, VIOLET
    else:
        fill, stroke = LIGHT, VIOLET
    dash = ' stroke-dasharray="7 5"' if kind == "gate" or grey else ""
    width = 3 if now else 2
    cy = y + h / 2 + (10 if sub else 0)
    bits = [
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{fill}" '
        f'stroke="{stroke}" stroke-width="{width}"{dash}/>',
        f'<text x="{x + w / 2}" y="{cy}" class="t">{e(title)}</text>',
    ]
    if sub:
        bits.append(f'<text x="{x + w / 2}" y="{cy + 22}" class="s">{e(sub)}</text>')
    return "".join(bits)


def edge(x1, y1, x2, y2, label="", lx=None, ly=None, grey=False, dashed=False):
    color = GREY if grey else VIOLET
    dash = ' stroke-dasharray="6 5"' if dashed else ""
    bits = [
        f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" '
        f'stroke-width="2"{dash} marker-end="url(#ah)"/>'
    ]
    if label:
        bits.append(
            f'<text x="{lx if lx is not None else (x1 + x2) / 2}" '
            f'y="{ly if ly is not None else (y1 + y2) / 2 - 10}" class="l">{e(label)}</text>'
        )
    return "".join(bits)


def legend(x, y, entries):
    out = []
    for i, (label, kind) in enumerate(entries):
        cx = x + i * 190
        if kind == "now":
            swatch = f'<rect x="{cx}" y="{y}" width="26" height="16" fill="{LIGHT}" stroke="{VIOLET}" stroke-width="3"/>'
        elif kind == "before":
            swatch = f'<rect x="{cx}" y="{y}" width="26" height="16" fill="{GREY_BG}" stroke="{GREY}" stroke-width="2" stroke-dasharray="6 4"/>'
        elif kind == "data":
            swatch = f'<rect x="{cx}" y="{y}" width="26" height="16" fill="url(#hatch)" stroke="{VIOLET}" stroke-width="2"/>'
        elif kind == "gate":
            swatch = f'<rect x="{cx}" y="{y}" width="26" height="16" fill="{WHITE}" stroke="{VIOLET}" stroke-width="2" stroke-dasharray="6 4"/>'
        else:
            swatch = f'<rect x="{cx}" y="{y}" width="26" height="16" fill="{LIGHT}" stroke="{VIOLET}" stroke-width="2"/>'
        out.append(swatch + f'<text x="{cx + 33}" y="{y + 14}" class="k">{e(label)}</text>')
    return "".join(out)


def panel(x, heading, body, grey=False):
    cls = "grey" if grey else ""
    return (
        f'<g transform="translate({x},0)"><text x="250" y="34" class="h">{e(heading)}</text>'
        f'<g class="{cls}">{body}</g></g>'
    )


def pair(name, title, desc, left, right, entries, width=1120, height=470):
    frame(
        name, title, desc, width, height,
        panel(20, "Before", left, grey=True)
        + panel(570, "Now", right)
        + legend(30, height - 34, entries),
    )


def bars(name, title, unit, rows):
    width, height, left, top, span = 920, 130 + 62 * len(rows), 300, 90, 540
    values = [v for _, b, n, _ in rows for v in (b, n) if v is not None]
    scale = span / (max(values) * 1.15)
    out = [f'<text x="24" y="42" class="h">{e(title)}</text>']
    for i, (label, before, now, fmt) in enumerate(rows):
        y = top + i * 62
        out.append(f'<text x="{left - 12}" y="{y + 24}" class="k">{e(label)}</text>')
        if before is not None:
            bw = max(2, before * scale)
            out.append(f'<rect x="{left}" y="{y}" width="{bw:.1f}" height="20" fill="{GREY}"/>')
            out.append(f'<text x="{left + bw + 8}" y="{y + 16}" class="k">{e(fmt.format(before))}</text>')
        if now is not None:
            nw = max(2, now * scale)
            ny = y + 26 if before is not None else y
            out.append(f'<rect x="{left}" y="{ny}" width="{nw:.1f}" height="20" fill="{VIOLET}"/>')
            out.append(f'<text x="{left + nw + 8}" y="{ny + 16}" class="k">{e(fmt.format(now))}</text>')
    out.append(legend(24, height - 26, [("before", "before"), ("now", "now"), ("unit: " + unit, "compute")]))
    frame(
        name,
        title,
        f"Horizontal bar chart of {title.lower()}, in {unit}. Grey bars are the before design; violet bars are now. Each bar is labelled with its value.",
        width, height, "".join(out),
    )


def architecture():
    b = ""
    b += box(40, 40, 200, 80, "Browser", "UI, API clients", "gate")
    b += box(340, 40, 260, 80, "Web", "FastAPI + React UI")
    b += box(700, 40, 260, 80, "Postgres", "searches, queue, catalog", "data")
    b += box(340, 220, 260, 80, "Daemon", "N YARA-X workers")
    b += box(700, 220, 260, 80, "Indexer", "mquery-indexer run")
    b += box(340, 420, 260, 90, "Samples", "files, or zstd store", "data")
    b += box(700, 420, 260, 90, "ursadb index", "segment files", "data")
    b += edge(240, 80, 338, 80, "HTTP")
    b += edge(600, 80, 698, 80, "jobs, results")
    b += edge(560, 220, 720, 122, "lease steps", 625, 170)
    b += edge(830, 218, 830, 122, "new files,", 858, 165)
    b += edge(840, 190, 840, 122, "generations", 866, 190)
    b += edge(470, 302, 470, 418, "read candidates", 482, 370)
    b += edge(560, 302, 718, 418, "build segments", 630, 350)
    b += legend(40, 535, [("compute", "compute"), ("data or storage", "data"), ("optional or gate", "gate")])
    frame("architecture", "mquery architecture", "The browser calls the web service, which stores jobs in Postgres. The daemon leases steps and reads candidates from the ursadb index. The indexer builds segments from the samples.", 1000, 560, b)


def one_box():
    b = ""
    b += box(40, 60, 180, 70, "Browser", "UI, API")
    b += box(280, 60, 180, 70, "Web", "FastAPI")
    b += box(520, 60, 180, 70, "Postgres", "queue, results", "data")
    b += box(280, 210, 180, 70, "Daemon", "YARA-X workers")
    b += box(520, 210, 180, 70, "Indexer", "build, compact")
    b += box(400, 340, 180, 60, "Samples + index", "on local disks", "data")
    b += edge(220, 95, 278, 95, "HTTP")
    b += edge(460, 95, 518, 95, "jobs")
    b += edge(610, 130, 610, 208, "lease")
    b += edge(460, 245, 518, 245, "build")
    b += edge(490, 280, 490, 338, "read")
    b += legend(40, 420, [("compute", "compute"), ("data", "data")])
    frame("one-box", "mquery on one box", "All processes run on one machine: web, daemon, indexer and Postgres, with samples and the index on local disks.", 760, 450, b)


def system_before_after():
    def cell(x, y, title, sub, kind="compute", grey=False, now=False):
        return box(x, y, 150, 66, title, sub, kind, grey, now)

    def layout(grey):
        style = dict(grey=grey, now=not grey)
        b = ""
        b += cell(12, 70, "Browser", "UI, API", **style)
        b += cell(178, 70, "Web", "FastAPI", **style)
        b += cell(344, 70, "Queue", "Redis + rq" if grey else "Postgres + lanes", "data", grey)
        b += cell(12, 230, "Workers", "fork + libyara" if grey else "YARA-X workers", **style)
        b += cell(178, 230, "Indexer", "C++ daemon (ZMQ)" if grey else "mquery-indexer", **style)
        b += cell(344, 230, "Index", "1.x db.ursa" if grey else "Rust segments", "data", grey)
        b += cell(178, 330, "Samples", "files on disk", "data", grey)
        b += edge(162, 103, 176, 103, "HTTP", 169, 92, grey)
        b += edge(328, 103, 342, 103, "enqueue", 335, 92, grey)
        b += edge(419, 136, 87, 228, "pop", 250, 175, grey)
        b += edge(253, 296, 419, 296, "candidates", 336, 285, grey)
        b += edge(419, 296, 419, 230, "build", 440, 265, grey)
        return b
    pair(
        "before-after-system", "mquery before and now",
        "The same six components in the same positions. Before, the queue was Redis and rq, workers used libyara and the index was a C++ daemon over ZMQ. Now, the queue is a Postgres table, workers use YARA-X and the index is Rust segments.",
        layout(True), layout(False),
        [("compute", "compute"), ("data", "data"), ("before", "before"), ("now", "now")],
    )


def queue_before_after():
    def layout(grey):
        s = dict(grey=grey, now=not grey)
        b = box(12, 80, 130, 62, "Web", "submit", **s)
        b += box(178, 80, 160, 62, "Queue", "Redis + rq" if grey else "jobdelivery", "data", grey)
        b += box(12, 230, 160, 62, "Step", "fork per task" if grey else "lease + heartbeat", **s)
        b += box(210, 230, 160, 62, "Worker", "50-file batch", **s)
        b += box(380, 230, 110, 62, "YARA-X", "scan" if not grey else "libyara", **s)
        b += edge(142, 111, 176, 111, "enqueue", 159, 100, grey)
        b += edge(258, 142, 92, 228, "pop", 168, 180, grey)
        b += edge(172, 261, 208, 261, "lease", 190, 250, grey)
        b += edge(370, 261, 378, 261, "scan", 374, 250, grey)
        b += f'<text x="250" y="330" class="k">{"24 batches/s" if grey else "448 batches/s (sync commit)"}</text>'
        return b
    pair(
        "queue-before-after", "Job queue before and now",
        "Before, rq forked a process per task and delivered 24 batches per second. Now a leased Postgres table delivers 448 with synchronous commit and 2,249 with it off, and a worker crash cannot lose a delivered step.",
        layout(True), layout(False),
        [("compute", "compute"), ("data", "data"), ("before", "before"), ("now", "now")],
    )


def translator_before_after():
    labels_b = [("YARA rule", "text"), ("yaramod", "parse, rewrite"), ("yaraparse", "grams"), ("ZMQ select", "iterator, pop"), ("libyara", "match")]
    labels_n = [("YARA rule", "text"), ("YARA-X", "parser"), ("yx2ursa", "query IR"), ("select_ids", "in-process"), ("YARA-X", "scan")]
    def layout(items, grey):
        b = ""
        for i, (t, s) in enumerate(items):
            b += box(10 + i * 96, 110, 88, 66, t, s, "gate" if i == 4 and not grey else "compute", grey, not grey)
            if i:
                b += edge(10 + (i - 1) * 96 + 88, 143, 10 + i * 96, 143, "", grey=grey)
        return b
    pair(
        "translator-before-after", "Rule translation before and now",
        "Both paths turn a rule into candidate file ids. Before, yaramod and yaraparse fed a ZMQ iterator that libyara scanned. Now YARA-X parsing and yx2ursa produce query IR that the in-process binding evaluates.",
        layout(labels_b, True), layout(labels_n, False),
        [("compute", "compute"), ("before", "before"), ("now", "now"), ("optional", "gate")],
    )


def scan_before_after():
    def layout(grey):
        s = dict(grey=grey, now=not grey)
        b = box(10, 100, 120, 66, "Batch", "50 files", "data", grey)
        b += box(160, 100, 130, 66, "Compile", "per batch" if grey else "once, reuse", **s)
        b += box(320, 100, 120, 66, "Scan", "libyara" if grey else "YARA-X", **s)
        b += box(10, 230, 150, 66, "SQL", "5 round trips" if grey else "lease + verdict", "data", grey)
        b += edge(130, 133, 158, 133, "rule text", 144, 122, grey)
        b += edge(290, 133, 318, 133, "files", 304, 122, grey)
        b += edge(380, 166, 85, 228, "results", 230, 190, grey)
        b += f'<text x="10" y="330" class="k">{"1,125 us/file agent CPU" if grey else "55.2 us/file worker CPU"}</text>'
        return b
    pair(
        "scan-before-after", "Scanning before and now",
        "Before, each 50-file batch forked a worker, opened a database connection, recompiled libyara and wrote several SQL updates. Now one compiled YARA-X ruleset is reused and a file is read with fewer system calls.",
        layout(True), layout(False),
        [("compute", "compute"), ("data", "data"), ("before", "before"), ("now", "now")],
    )


def index_client_before_after():
    def layout(grey):
        s = dict(grey=grey, now=not grey)
        b = box(10, 90, 130, 66, "mquery", "client", **s)
        b += box(170, 90, 150, 66, "Transport", "ZMQ per command" if grey else "Python / CLI", **s)
        b += box(170, 230, 150, 66, "Engine", "C++ daemon" if grey else "Rust library", **s)
        b += box(350, 230, 130, 66, "Index", "db.ursa" if grey else "segments", "data", grey)
        b += edge(140, 123, 168, 123, "command", 154, 112, grey)
        b += edge(245, 156, 245, 228, "query", 262, 190, grey)
        b += edge(320, 263, 348, 263, "postings", 334, 252, grey)
        b += f'<text x="10" y="340" class="k">{"26.1 ms ping at 10k iterators" if grey else "GIL released, 100k-id chunks"}</text>'
        return b
    pair(
        "index-client-before-after", "Index client before and now",
        "Before, each command created a ZMQ context and iterators accumulated in the daemon. Now searches call the Rust binding in-process with the GIL released, and the indexer drives the same engine through the ursadb CLI.",
        layout(True), layout(False),
        [("compute", "compute"), ("data", "data"), ("before", "before"), ("now", "now")],
    )


def lanes_flow():
    b = ""
    b += box(20, 80, 120, 60, "Submit", "POST /api/query")
    b += box(180, 80, 130, 60, "Admission", "compile, slow check")
    b += box(350, 80, 130, 60, "Cost estimate", "byte share")
    b += box(540, 30, 130, 56, "Interactive", "0.1% share", "gate")
    b += box(540, 110, 130, 56, "Batch", "2.5% share")
    b += box(540, 190, 130, 56, "Sweep", "shared pass")
    b += box(720, 110, 140, 60, "Leased step", "jobdelivery", "data")
    b += edge(140, 110, 178, 110, "rule")
    b += edge(310, 110, 348, 110, "plan")
    b += edge(480, 95, 538, 58, "small", 505, 70)
    b += edge(480, 110, 538, 138, "medium", 505, 120)
    b += edge(480, 125, 538, 218, "broad", 505, 180)
    b += edge(670, 138, 718, 138, "queue")
    b += legend(20, 285, [("gate", "optional or gate"), ("compute", "compute"), ("data", "data")])
    frame("lanes-flow", "Admission and lanes", "A hunt is compiled, its byte share is estimated from a pilot, and it is routed to an interactive, batch or sweep lane before it becomes a leased step.", 900, 320, b)


def deep_dive_regen():
    b = box(20, 60, 150, 60, "Rule", "raw YARA text")
    b += box(210, 60, 170, 60, "Translator", "yx2ursa IR")
    b += box(420, 60, 170, 60, "Select", "candidate ids")
    b += box(210, 200, 170, 60, "Leased step", "jobdelivery", "data")
    b += box(420, 200, 170, 60, "YARA-X", "scan, verdict")
    b += edge(170, 90, 208, 90, "parse")
    b += edge(380, 90, 418, 90, "IR")
    b += edge(505, 120, 295, 198, "batch", 400, 160)
    b += edge(380, 230, 418, 230, "files")
    b += legend(20, 285, [("compute", "compute"), ("data", "data")])
    frame("deep-dive-hunt", "How a hunt runs", "A rule becomes query IR, the index returns candidates, and a leased step scans them with YARA-X.", 640, 320, b)
    b = box(20, 80, 150, 60, "Rule", "parsed")
    b += box(210, 80, 170, 60, "Literals", "g4, w4, g3")
    b += box(420, 80, 170, 60, "Postings", "varint or EF", "data")
    b += box(210, 210, 170, 60, "Intersect", "shortest first")
    b += box(420, 210, 170, 60, "File ids", "candidates", "data")
    b += edge(170, 110, 208, 110, "strings")
    b += edge(380, 110, 418, 110, "lookup")
    b += edge(505, 140, 295, 208, "lists", 400, 170)
    b += edge(380, 240, 418, 240, "union")
    b += legend(20, 295, [("compute", "compute"), ("data", "data")])
    frame("deep-dive-translator", "How a rule becomes candidates", "Literals become gram lookups, posting lists intersect shortest first, and the result is a set of candidate file ids.", 640, 330, b)


def charts():
    bars("perf-hunt-time", "Hunt wall time before and now", "seconds", [
        ("20k-file hunt, later host", 20.81, 4.21, "{:.2f} s"),
        ("20k-file hunt, earlier host", 12.49, 1.98, "{:.2f} s"),
        ("Selective behind one broad, p50", 14.27, 0.70, "{:.2f} s"),
        ("Selective behind two broad, p50", 35.59, 0.70, "{:.2f} s"),
    ])
    bars("perf-scan-speed", "Scan throughput before and now", "GiB per CPU-second", [
        ("Retrohunt-shaped, signator", 0.6, 2.6, "{:.1f}"),
        ("Gated scan only, signator", 0.6, 1.57, "{:.2f}"),
    ])
    bars("perf-lookup", "Cold signator lookup before and now", "milliseconds", [
        ("Cold lookup, p50", 33.8, 14.4, "{:.1f} ms"),
        ("Cold lookup, p95", 79.2, 36.1, "{:.1f} ms"),
    ])
    bars("perf-build", "Index build throughput before and now", "MB per CPU-second", [
        ("One-shot build, 800 files", 6.3, 14.7, "{:.1f}"),
    ])
    bars("perf-sweep", "Shared sweep throughput relative to in-process", "ratio, higher is better", [
        ("6.13 GB SOREL, 516 rules", 0.731, 0.968, "{:.3f}"),
        ("1.28 GB SOREL, 516 rules", 0.731, 0.910, "{:.3f}"),
    ])
    bars("perf-cost", "Storage cost before and now", "dollars per TB-month", [
        ("Owned box, four-year amortisation", 23.5, 1.3, "${:.1f}"),
        ("Owned box, upper estimate", 23.5, 1.9, "${:.1f}"),
    ])


if __name__ == "__main__":
    architecture()
    one_box()
    system_before_after()
    queue_before_after()
    translator_before_after()
    scan_before_after()
    index_client_before_after()
    lanes_flow()
    deep_dive_regen()
    charts()
    print(f"generated {len(list(OUT.glob('*.svg')))} SVGs in {OUT}")
