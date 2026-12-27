"""Generate the mquery docs diagrams and charts into docs/img.

Run with `python tools/docs/generate_diagrams.py` (standard library only).
Every picture is defined below with its data inline, so changing a number
or a label means editing this file and running it again.

House style (docs/contributing/writing-docs.md): Excalifont and one violet
hue. A solid box is compute, a hatched box is data or storage, a dashed box
is optional or a gate, and arrows are labelled with what flows. A before
and after pair draws both panels from one layout function: removed parts
are grey and dashed, new or changed parts have a thick border. Charts are
horizontal bars, grey for before and violet for now, with the value on each
bar and the unit in the title.
"""

import html
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[1] / "docs" / "img"
FONT = (HERE / "excalifont.b64").read_text().strip()

INK, VIOLET, TINT, HATCH = "#3b1a78", "#6d28d9", "#ede9fe", "#c4b5fd"
GREY, GREY_TINT, GREY_INK = "#9ca3af", "#f3f4f6", "#6b7280"
SIZE = {"t": 18, "s": 13, "l": 13, "h": 20, "k": 13}
STYLE = (
    f"@font-face{{font-family:Excalifont;src:url(data:font/woff2;base64,{FONT})}}"
    f"text{{font-family:Excalifont,sans-serif;fill:{INK}}}"
    + "".join(f".{k}{{font-size:{v}px}}" for k, v in SIZE.items())
    + f".l{{fill:{VIOLET}}}.g{{fill:{GREY_INK}}}"
)
DEFS = (
    '<defs><pattern id="hatch" width="9" height="9" patternUnits="userSpaceOnUse"'
    ' patternTransform="rotate(45)"><rect width="9" height="9" fill="#f5f3ff"/>'
    f'<line x1="0" y1="0" x2="0" y2="9" stroke="{HATCH}" stroke-width="3"/>'
    "</pattern>"
    + "".join(
        f'<marker id="{name}" viewBox="0 0 10 10" refX="9" refY="5" '
        f'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        f'<path d="M0,0L10,5L0,10z" fill="{color}"/></marker>'
        for name, color in (("a", VIOLET), ("ag", GREY))
    )
    + "</defs>"
)


def esc(value):
    return html.escape(str(value), quote=True)


def width_of(value, cls):
    """Rough Excalifont advance width, on the generous side."""
    return 0.56 * SIZE[cls] * len(value)


def text(x, y, value, cls, anchor="middle", grey=False):
    extra = " g" if grey else ""
    return (
        f'<text x="{x:.0f}" y="{y:.0f}" class="{cls}{extra}" '
        f'text-anchor="{anchor}">{esc(value)}</text>'
    )


# Horizontal spacing factor for node centres. pair() raises it, so the
# arrows between columns are long enough for their labels.
SPREAD = 1.0


class Node:
    """A box centred on (cx * SPREAD, cy), at least wide enough for its
    text. state: "" (plain), "removed" (grey, dashed) or "new" (thick
    border)."""

    def __init__(self, cx, cy, title, sub="", kind="compute", w=0, state=""):
        self.title, self.sub, self.kind, self.state = title, sub, kind, state
        self.w = max(w, width_of(title, "t") + 28, width_of(sub, "s") + 28)
        self.h = 62 if sub else 44
        self.x, self.y = cx * SPREAD - self.w / 2, cy - self.h / 2

    @property
    def cx(self):
        return self.x + self.w / 2

    @property
    def cy(self):
        return self.y + self.h / 2

    def rect(self, rx=10):
        grey = self.state == "removed"
        fill = {"data": "url(#hatch)", "gate": "#ffffff"}.get(self.kind, TINT)
        stroke = GREY if grey else VIOLET
        if grey:
            fill = GREY_TINT
        dash = ' stroke-dasharray="7 5"' if grey or self.kind == "gate" else ""
        width = 4 if self.state == "new" else 2
        return (
            f'<rect x="{self.x:.0f}" y="{self.y:.0f}" width="{self.w:.0f}" '
            f'height="{self.h:.0f}" rx="{rx}" fill="{fill}" stroke="{stroke}" '
            f'stroke-width="{width}"{dash}/>'
        )

    def svg(self):
        grey = self.state == "removed"
        top = self.cy + (-3 if self.sub else 6)
        out = self.rect() + text(self.cx, top, self.title, "t", grey=grey)
        if self.sub:
            out += text(self.cx, top + 19, self.sub, "s", grey=grey)
        return out


def label(x, y, value, grey=False, anchor="middle"):
    w = width_of(value, "l") + 10
    left = {"middle": x - w / 2, "start": x - 5, "end": x - w + 5}[anchor]
    return (
        f'<rect x="{left:.0f}" y="{y - 13:.0f}" width="{w:.0f}" height="18" '
        f'rx="4" fill="#ffffff" fill-opacity="0.92"/>'
        + text(x, y, value, "l", anchor, grey)
    )


def port(node, side, shift=0):
    """The middle of a side, moved `shift` px along it."""
    return {
        "l": (node.x, node.cy + shift),
        "r": (node.x + node.w, node.cy + shift),
        "t": (node.cx + shift, node.y),
        "b": (node.cx + shift, node.y + node.h),
    }[side]


class Arrow(str):
    """An arrow's line, with its label kept apart so that it is drawn
    above the boxes."""

    tag = ""


def arrow(
    a,
    b,
    value="",
    route="",
    both=False,
    grey=False,
    dashed=False,
    at=0.5,
    left=False,
    shift=(0, 0),
):
    """An arrow from node a to node b. `route` names the side it leaves a
    by and the side it enters b by (two of l, r, t, b). Sides on different
    axes bend once; facing sides on one axis bend twice, half way.
    `shift` moves the two ends along their sides."""
    if not route:
        dx, dy = b.cx - a.cx, b.cy - a.cy
        if abs(dy) < 1:
            route = "rl" if dx > 0 else "lr"
        elif abs(dx) < 1:
            route = "bt" if dy > 0 else "tb"
        else:
            route = ("r" if dx > 0 else "l") + ("t" if dy > 0 else "b")
    (x1, y1), (x2, y2) = (
        port(a, route[0], shift[0]),
        port(b, route[1], shift[1]),
    )
    first, last = route[0] in "lr", route[1] in "lr"
    if route[0] == route[1]:
        # Out and back in on the same side: go round, 30 px clear.
        out = max(x1, x2) + 30 if route[0] == "r" else min(x1, x2) - 30
        low = max(y1, y2) + 30 if route[0] == "b" else min(y1, y2) - 30
        if first:
            points = [(x1, y1), (out, y1), (out, y2), (x2, y2)]
        else:
            points = [(x1, y1), (x1, low), (x2, low), (x2, y2)]
    elif first and last and abs(y1 - y2) > 1:
        mid = (x1 + x2) / 2
        points = [(x1, y1), (mid, y1), (mid, y2), (x2, y2)]
    elif not first and not last and abs(x1 - x2) > 1:
        mid = (y1 + y2) / 2
        points = [(x1, y1), (x1, mid), (x2, mid), (x2, y2)]
    elif first and not last:
        points = [(x1, y1), (x2, y1), (x2, y2)]
    elif last and not first:
        points = [(x1, y1), (x1, y2), (x2, y2)]
    else:
        points = [(x1, y1), (x2, y2)]
    color, marker = (GREY, "ag") if grey else (VIOLET, "a")
    path = "M" + " L".join(f"{x:.0f},{y:.0f}" for x, y in points)
    out = Arrow(
        f'<path d="{path}" fill="none" stroke="{color}" stroke-width="2"'
        + (' stroke-dasharray="6 5"' if dashed else "")
        + f' marker-end="url(#{marker})"'
        + (f' marker-start="url(#{marker})"' if both else "")
        + "/>"
    )
    if value:
        # On the longest segment, `at` of the way along it.
        (sx, sy), (ex, ey) = max(
            zip(points, points[1:], strict=False),
            key=lambda s: abs(s[1][0] - s[0][0]) + abs(s[1][1] - s[0][1]),
        )
        lx, ly = sx + (ex - sx) * at, sy + (ey - sy) * at
        if abs(ex - sx) >= abs(ey - sy):
            out.tag = label(lx, ly - 7, value, grey)
        elif left:
            out.tag = label(lx - 9, ly + 5, value, grey, "end")
        else:
            out.tag = label(lx + 9, ly + 5, value, grey, "start")
    return out


def draw(nodes, edges):
    """Lines first, then boxes, then the arrow labels on top."""
    return (
        "".join(edges)
        + "".join(n.svg() for n in nodes)
        + "".join(getattr(e, "tag", "") for e in edges)
    )


LEGEND = {
    "compute": "compute",
    "data": "data or storage",
    "gate": "optional or gate",
    "removed": "replaced or removed",
    "new": "new or changed",
}


def legend(x, y, kinds):
    out = []
    for kind in kinds:
        plain = kind in ("new", "removed")
        swatch = Node(0, 0, "", kind="compute" if plain else kind)
        swatch.state = kind if plain else ""
        swatch.x, swatch.y, swatch.w, swatch.h = x, y, 26, 16
        out.append(
            swatch.rect(3) + text(x + 34, y + 13, LEGEND[kind], "k", "start")
        )
        x += 54 + width_of(LEGEND[kind], "k")
    return "".join(out)


def write(name, title, desc, width, height, body):
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height:.0f}" '
        f'width="{width}" height="{height:.0f}" role="img" aria-labelledby="t d">'
        f'<title id="t">{esc(title)}</title><desc id="d">{esc(desc)}</desc>'
        f"{DEFS}<style>{STYLE}</style>"
        f'<rect width="100%" height="100%" fill="#ffffff"/>{body}</svg>\n'
    )
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{name}.svg").write_text(svg)


def picture(name, title, desc, width, height, nodes, edges, kinds):
    body = draw(nodes, edges) + legend(24, height - 30, kinds)
    write(name, title, desc, width, height, body)


def pair(name, title, desc, width, panel, build):
    """Before above now, from one layout. `build(old)` returns the nodes
    and edges of a panel whose top is at y=0."""
    global SPREAD
    body = []
    for i, old in enumerate((True, False)):
        SPREAD = 1.25
        nodes, edges = build(old)
        SPREAD = 1.0
        body.append(f'<g transform="translate(0,{10 + i * (panel + 16)})">')
        body.append(text(24, 22, "Before" if old else "Now", "h", "start"))
        body.append(draw(nodes, edges) + "</g>")
    height = 2 * panel + 70
    kinds = ["compute", "data", "gate", "removed", "new"]
    body.append(legend(24, height - 30, kinds))
    write(name, title, desc, round(width * 1.25), height, "".join(body))


def bars(name, title, rows, note="", keys=("before", "now"), width=760):
    """rows: (label, before, now, format); None leaves that bar out.
    `keys` names the grey and the violet series in the legend."""
    left = max(width_of(row[0], "k") for row in rows) + 40
    span = width - left - 120
    biggest = max(v for row in rows for v in row[1:3] if v is not None)
    out, y = [text(24, 32, title, "h", "start")], 56
    for name_, before, now, fmt in rows:
        values = [
            (v, c) for v, c in ((before, GREY), (now, VIOLET)) if v is not None
        ]
        out.append(
            text(left - 14, y + 12 * len(values) + 5, name_, "k", "end")
        )
        for value, color in values:
            w = max(2.0, span * value / biggest)
            out.append(
                f'<rect x="{left}" y="{y + 3}" width="{w:.1f}" height="18" '
                f'rx="2" fill="{color}"/>'
            )
            out.append(
                text(left + w + 8, y + 17, fmt.format(value), "k", "start")
            )
            y += 24
        y += 16
    height = y + 36
    x = 24
    for key, color in zip(keys, (GREY, VIOLET), strict=True):
        out.append(
            f'<rect x="{x}" y="{height - 30}" width="26" height="14" rx="2" fill="{color}"/>'
        )
        out.append(text(x + 34, height - 18, key, "k", "start"))
        x += 60 + width_of(key, "k")
    if note:
        out.append(text(x + 10, height - 18, note, "k", "start"))
    desc = "; ".join(
        f"{row[0]}: "
        + ", ".join(
            f"{key} {row[3].format(value)}"
            for key, value in zip(keys, row[1:3], strict=True)
            if value is not None
        )
        for row in rows
    )
    write(name, title, f"{title}. {desc}.", width, height, "".join(out))


# The pictures. One idea each; the page caption says what to notice.


def architecture():
    pg = Node(520, 70, "Postgres", "queue, results, catalog", "data", w=230)
    browser = Node(90, 210, "Browser", "UI, CLI, SDK", "gate")
    web = Node(300, 210, "Web", "FastAPI, admission", w=170)
    daemon = Node(520, 210, "Daemon", "N YARA-X workers", w=190)
    index = Node(820, 210, "ursadb index", "immutable segments", "data", w=180)
    samples = Node(520, 350, "Samples", "files or zstd packs", "data", w=190)
    indexer = Node(820, 350, "Indexer", "mquery-indexer", w=180)
    edges = [
        arrow(browser, web, "rules"),
        arrow(web, pg, "jobs", route="tl"),
        arrow(pg, daemon, "steps, verdicts", both=True),
        arrow(index, daemon, "candidate ids"),
        arrow(samples, daemon, "candidate bytes"),
        arrow(samples, indexer, "new files"),
        arrow(indexer, index, "build, compact"),
        arrow(
            indexer, pg, "catalog, generations", route="rr", left=True, at=0.3
        ),
    ]
    picture(
        "architecture",
        "mquery architecture",
        "The browser, CLI or SDK sends rules to the web service, which admits "
        "them and writes jobs to Postgres. Daemon workers lease steps from "
        "Postgres and report verdicts back, get candidate ids from the ursadb "
        "index and read those files from the samples. The indexer reads new "
        "files, builds and compacts index segments, and records the catalog "
        "and generations in Postgres.",
        960,
        440,
        [pg, browser, web, daemon, index, samples, indexer],
        edges,
        ["compute", "data", "gate"],
    )


def system_pair():
    def build(old):
        state = "removed" if old else "new"
        web = Node(
            110,
            75,
            "Web",
            "yaramod parse" if old else "YARA-X parse",
            state=state,
        )
        queue = Node(
            330,
            75,
            "Redis + rq" if old else "Postgres queue",
            "FIFO list" if old else "leases, lanes",
            "data",
            state=state,
            w=180,
        )
        worker = Node(
            560,
            75,
            "rq worker" if old else "Worker",
            "fork per batch" if old else "long-lived",
            state=state,
            w=180,
        )
        engine = Node(
            790,
            75,
            "libyara" if old else "YARA-X",
            "compile per batch" if old else "compiled once",
            state=state,
            w=180,
        )
        data = Node(
            110,
            200,
            "Datasets" if old else "Segments",
            "db.ursa, 4 types" if old else "immutable, pinned",
            "data",
            state=state,
        )
        server = Node(
            330,
            200,
            "ursadb daemon" if old else "ursadb CLI",
            "C++, iterators" if old else "indexer only",
            state=state,
            w=180,
        )
        client = Node(
            560,
            200,
            "ZMQ client" if old else "ursadb binding",
            "command per call" if old else "in-process",
            state=state,
            w=180,
        )
        db = Node(790, 200, "Postgres", "jobs, matches", "data", w=180)
        edges = [
            arrow(web, queue, "enqueue", grey=old),
            arrow(queue, worker, "pop" if old else "lease", grey=old),
            arrow(worker, engine, "paths" if old else "bytes", grey=old),
            arrow(worker, client, "query", grey=old),
            arrow(engine, db, "matches", grey=old),
        ]
        if old:
            edges.append(arrow(client, server, "ZMQ", grey=True))
            edges.append(arrow(server, data, "iterator", grey=True))
        else:
            edges.append(arrow(client, data, "mmap reads", route="bb"))
            edges.append(arrow(server, data, "build"))
        return [web, queue, worker, engine, data, server, client, db], edges

    pair(
        "before-after-system",
        "mquery before and now",
        "Two panels with the same layout. Before: the web parsed rules with "
        "yaramod, jobs went through a Redis and rq FIFO list, rq forked a "
        "worker per batch that compiled libyara rules, and the worker sent "
        "ZMQ commands to a C++ ursadb daemon that kept iterators over db.ursa "
        "datasets. Now: YARA-X parses, Postgres is the queue with leases and "
        "lanes, long-lived workers scan with a ruleset compiled once, workers "
        "read immutable pinned segments in-process through the ursadb binding, "
        "and the ursadb CLI only builds segments for the indexer.",
        900,
        270,
        build,
    )


def queue_pair():
    def build(old):
        state = "removed" if old else "new"
        web = Node(90, 75, "Web", "submit")
        queue = Node(
            300,
            75,
            "Redis + rq" if old else "jobdelivery",
            "one FIFO list" if old else "Postgres table",
            "data",
            state=state,
            w=180,
        )
        worker = Node(
            530,
            75,
            "rq horse" if old else "Worker",
            "forked per batch" if old else "lease, heartbeat",
            state=state,
            w=180,
        )
        pg = Node(760, 75, "Postgres", "matches, counters", "data", w=170)
        reaper = Node(
            530,
            200,
            "No recovery" if old else "Reaper",
            "a lost batch stays lost" if old else "expired lease: requeue",
            "gate",
            state=state,
            w=220,
        )
        edges = [
            arrow(
                web,
                queue,
                "every batch" if old else "128-batch window",
                grey=old,
            ),
            arrow(queue, worker, "pop" if old else "SKIP LOCKED", grey=old),
            arrow(
                worker,
                pg,
                "txn per match" if old else "txn per batch",
                grey=old,
            ),
            arrow(worker, reaper, "worker dies", grey=old, dashed=True),
        ]
        if not old:
            edges.append(arrow(reaper, queue, "requeue", route="lb"))
        return [web, queue, worker, pg, reaper], edges

    pair(
        "queue-before-after",
        "Job queue before and now",
        "Before: the web enqueued every batch into one Redis list, rq forked a "
        "process per batch, each match was its own transaction, and a batch "
        "whose process died was lost. Now: steps are rows in the Postgres "
        "jobdelivery table with 128 batches of a dataset queued at a time, a "
        "worker takes one with SELECT FOR UPDATE SKIP LOCKED and keeps it with "
        "a heartbeat, a batch is acknowledged in one transaction, and the "
        "reaper puts a step whose lease ran out back in the queue.",
        870,
        250,
        build,
    )


def scan_pair():
    def build(old):
        state = "removed" if old else "new"
        batch = Node(90, 75, "Batch", "50 file paths")
        compile_ = Node(
            290,
            75,
            "Compile",
            "every batch" if old else "once, cached",
            state=state,
            w=160,
        )
        read = Node(
            500,
            75,
            "Read",
            "libyara opens path" if old else "one read or mmap",
            state=state,
            w=190,
        )
        scan = Node(
            740,
            75,
            "libyara" if old else "YARA-X Scanner",
            "GIL held" if old else "reused, GIL released",
            state=state,
            w=210,
        )
        after = Node(
            740,
            200,
            "Re-read matches" if old else "Journal",
            "contexts, then sha256" if old else "one line per file",
            "data",
            state=state,
            w=210,
        )
        edges = [
            arrow(batch, compile_, "rules" if old else "ruleset id", grey=old),
            arrow(compile_, read, "compiled", grey=old),
            arrow(read, scan, "path" if old else "bytes", grey=old),
            arrow(scan, after, "match" if old else "verdict", grey=old),
        ]
        return [batch, compile_, read, scan, after], edges

    pair(
        "scan-before-after",
        "Scan path before and now",
        "Before: every 50-file batch compiled its rules with libyara, libyara "
        "opened each path itself with the Python GIL held, and a matched file "
        "was read again for its match contexts and its sha256. Now: the scan "
        "process keeps compiled rulesets cached, reads each file once or maps "
        "it, scans the bytes with a reused YARA-X Scanner that releases the "
        "GIL, and writes one journal line per file.",
        880,
        250,
        build,
    )


def translator_pair():
    def build(old):
        state = "removed" if old else "new"
        rule = Node(80, 75, "Rule text")
        parser = Node(
            270,
            75,
            "yaramod" if old else "YARA-X parser",
            "a second parser" if old else "same as the engine",
            state=state,
            w=180,
        )
        lower = Node(
            490,
            75,
            "yaraparse" if old else "yx2ursa",
            "Python" if old else "Rust",
            state=state,
            w=170,
        )
        query = Node(
            730,
            75,
            "Query text" if old else "Query IR",
            "gram3, hash4, text4, wide8"
            if old
            else "lit, and, or, min-of, size",
            "data",
            state=state,
            w=230,
        )
        engine = Node(
            270,
            200,
            "libyara" if old else "YARA-X compile",
            "parses the rule again" if old else "same parser",
            state=state,
            w=180,
        )
        edges = [
            arrow(rule, parser, "source", grey=old),
            arrow(parser, lower, "syntax tree", grey=old),
            arrow(lower, query, "must-match", grey=old),
            arrow(rule, engine, "source", route="bl", grey=old),
        ]
        return [rule, parser, lower, query, engine], edges

    pair(
        "translator-before-after",
        "Rule translation before and now",
        "Before: yaramod parsed the rule for the index, Python code in "
        "yaraparse turned it into ursadb query text over four gram types, and "
        "libyara parsed the same rule again to scan it. Now: yx2ursa reads a "
        "tree from the YARA-X parser, the parser the engine compiles with, and "
        "emits a "
        "query IR of literals, and, or, min-of and size bounds.",
        880,
        250,
        build,
    )


def index_client_pair():
    def build(old):
        state = "removed" if old else "new"
        caller = Node(
            90, 75, "Worker", "select step" if old else "chunks of 100,000"
        )
        link = Node(
            300,
            75,
            "ZMQ socket" if old else "Python binding",
            "new context per call" if old else "GIL released",
            state=state,
            w=200,
        )
        engine = Node(
            530,
            75,
            "ursadb daemon" if old else "ursadb library",
            "snapshot copy per call" if old else "in the worker",
            state=state,
            w=210,
        )
        data = Node(
            770,
            75,
            "Datasets" if old else "Pinned segments",
            "db.ursa" if old else "one generation",
            "data",
            state=state,
            w=190,
        )
        result = Node(
            530,
            200,
            "Iterator" if old else "Candidate ids",
            "kept on the server" if old else "one packed buffer",
            "data",
            state=state,
            w=210,
        )
        edges = [
            arrow(caller, link, "query", grey=old),
            arrow(link, engine, "command" if old else "call", grey=old),
            arrow(engine, data, "reads", grey=old),
            arrow(engine, result, "select into" if old else "ids", grey=old),
            arrow(
                result,
                caller,
                "pop 50" if old else "packed ids",
                route="lb",
                grey=old,
            ),
        ]
        return [caller, link, engine, data, result], edges

    pair(
        "index-client-before-after",
        "Index client before and now",
        "Before: a worker sent commands over a new ZMQ socket to the C++ "
        "ursadb daemon, which copied its database snapshot on every call and "
        "kept an iterator on the server that the worker popped 50 ids at a "
        "time. Now: the worker calls the ursadb library in its own process "
        "through the Python binding with the GIL released, reads the segments "
        "of one pinned generation, and gets the candidate ids back in one packed "
        "buffer, which the worker splits into chunks of 100,000. No state is "
        "left on a server.",
        890,
        250,
        build,
    )


def row_pair(name, title, desc, boxes, labels):
    """A before/after pair of one row of boxes. boxes: (title, sub, kind,
    before title, before sub, changed) each; labels: (before, now) for
    each arrow."""

    def build(old):
        nodes = []
        for i, (now_t, now_s, kind, old_t, old_s, changed) in enumerate(boxes):
            state = ("removed" if old else "new") if changed else ""
            title_, sub = (old_t, old_s) if old else (now_t, now_s)
            nodes.append(
                Node(120 + i * 250, 75, title_, sub, kind, w=220, state=state)
            )
        edges = [
            arrow(a, b, pick[0] if old else pick[1], grey=old)
            for a, b, pick in zip(nodes[:-1], nodes[1:], labels, strict=True)
        ]
        return nodes, edges

    width = 120 + (len(boxes) - 1) * 250 + 150
    pair(name, title, desc, width, 130, build)


def admission_pair():
    row_pair(
        "admission-before-after",
        "Admission and lanes before and now",
        "Before: the web process parsed a rule with yaramod and every hunt "
        "went into one first-in first-out queue that any worker took from in "
        "order. Now: YARA-X compiles the rule in a child process with limits "
        "and, with lanes on, the hunt is priced into one of three lanes, "
        "interactive, batch or sweep, and by default half of each daemon's "
        "workers take interactive steps only. Lanes are off by default.",
        [
            ("Web", "submit", "compute", "Web", "submit", False),
            (
                "YARA-X compile",
                "child process, priced",
                "compute",
                "yaramod parse",
                "in the web process",
                True,
            ),
            (
                "Three lanes",
                "when lanes are on",
                "data",
                "One queue",
                "first in, first out",
                True,
            ),
            (
                "Workers",
                "half reserved by default",
                "compute",
                "Workers",
                "next step in order",
                True,
            ),
        ],
        [("rule", "rule"), ("hunt", "hunt"), ("steps", "steps")],
    )


def store_pair():
    row_pair(
        "sample-store-before-after",
        "Reading a sample before and now",
        "Before: the index returned file paths and a worker read the raw "
        "file wherever it lay. Now: the catalog holds the pack, offset and "
        "length of a sample, packs hold zstd frames in catalog id order, and "
        "the worker checks and decodes one frame.",
        [
            (
                "Catalog",
                "pack, offset, length",
                "data",
                "Index",
                "returns file paths",
                True,
            ),
            (
                "Packs",
                "zstd frames, id order",
                "data",
                "Files",
                "raw, where they lie",
                True,
            ),
            (
                "Scan worker",
                "checks, decodes a frame",
                "compute",
                "Scan worker",
                "reads the file",
                True,
            ),
        ],
        [("path", "offset"), ("bytes", "frame")],
    )


def one_box():
    pg = Node(120, 60, "postgres", "queue, catalog", w=160)
    indexer = Node(330, 60, "indexer", "build, compact", w=160)
    daemon = Node(560, 60, "daemon", "workers", w=200)
    web = Node(790, 60, "web", "UI and API", w=160)
    fast = Node(
        330, 210, "Fast disk (NVMe)", "index, Postgres data", "data", w=500
    )
    slow = Node(750, 210, "Large disks", "samples", "data", w=260)
    edges = [
        arrow(pg, fast, "", route="bt", shift=(0, -210)),
        arrow(indexer, fast, "segments", route="bt"),
        arrow(
            daemon,
            fast,
            "index lookups",
            route="bt",
            shift=(-50, 180),
            left=True,
        ),
        arrow(daemon, slow, "candidate bytes", route="bt", shift=(60, -130)),
    ]
    picture(
        "one-box",
        "mquery on one machine",
        "Four containers on one machine: postgres, indexer, daemon and web. "
        "The index and the Postgres data sit on a fast NVMe disk and the "
        "samples on large disks. The indexer writes segments to the fast "
        "disk; the daemon reads index lookups from the fast disk and "
        "candidate bytes from the large disks.",
        900,
        300,
        [pg, indexer, daemon, web, fast, slow],
        edges,
        ["compute", "data"],
    )


def charts():
    bars(
        "perf-hunt-time",
        "End-to-end hunt time in seconds (lower is better)",
        [
            ("20,000-file synthetic hunt", 20.81, 4.21, "{:.2f} s"),
            ("Malpedia broad hunt", 4.06, 3.16, "{:.2f} s"),
        ],
        "before: Redis and rq, same host and index",
    )
    bars(
        "perf-dispatch",
        "Queue dispatch in 50-file batches per second (higher is better)",
        [
            ("Redis and rq", 24, None, "{:,}"),
            ("Postgres, synchronous commit", None, 448, "{:,}"),
            ("Postgres, commit not synchronous", None, 2249, "{:,}"),
        ],
    )
    bars(
        "perf-scan-cpu",
        "Worker CPU per file in microseconds (lower is better)",
        [("56k benign files, one broad rule", 1190, 55.2, "{:,.0f} us")],
        "before: libyara rq agent; the two runs were on different hosts",
    )
    bars(
        "perf-scan-speed",
        "Scan throughput in GiB per second, one thread (higher is better)",
        [("Signator candidates on Malpedia", 0.44, 1.08, "{:.2f} GiB/s")],
        "same files and rules, reads included; before: libyara",
    )
    bars(
        "perf-lanes",
        "Selective hunt latency, p50 seconds (lower is better)",
        [
            ("Alone", 0.116, 0.114, "{:.3f} s"),
            ("Behind one broad hunt", 1.292, 0.113, "{:.3f} s"),
            ("Behind two broad hunts", 0.763, 0.132, "{:.3f} s"),
        ],
        "lanes on: 2 of 4 workers reserved",
        keys=("lanes off", "lanes on"),
    )
    bars(
        "perf-cost",
        "Sample storage cost in dollars per TB-month (lower is better)",
        [
            ("Per TB of samples", 23.5, 1.9, "${:.1f}"),
        ],
        "owned box: upper end, written off over 4 years",
        keys=("cloud object storage", "owned box"),
    )


if __name__ == "__main__":
    architecture()
    system_pair()
    queue_pair()
    scan_pair()
    translator_pair()
    index_client_pair()
    admission_pair()
    store_pair()
    one_box()
    charts()
