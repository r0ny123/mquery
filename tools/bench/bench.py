"""Benchmark a running mquery on the pinned SOREL slice and signator rules.

    python bench.py run --url URL --samples DIR --rules DIR --out DIR --indexer CMD
    python bench.py check RUN/summary.json [--count N]
    python bench.py compare RUN_A/summary.json RUN_B/summary.json

`run` indexes the samples, then measures how much of the corpus the index
keeps per rule, how long a hunt takes by rule set size, what a rerun
reuses, and what the canary audits certify. It writes summary.json,
summary.md and two SVG charts to --out. Every number is from the machine it
ran on. `check` asserts the fields that must hold on any machine. `compare`
checks that two runs of the same inputs agree on every headline number:
within 10%, or with overlapping ranges.
"""

import argparse
import hashlib
import json
import math
import os
import platform
import random
import re
import shlex
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

import httpx
from mquery_client import Client
from mquery_client.client import is_finished

HERE = Path(__file__).resolve().parent
VIOLET = "#6d28d9"
DRAW_SIZE = 32  # files one canary audit draws, at most
SIZES = (1, 30, None)  # rules per hunt; None as many as the server takes
MAX_RULE_BYTES = 1_000_000  # the server refuses rule text over 1 MiB
HUNT_TIMEOUT, INDEX_TIMEOUT, CANARY_TIMEOUT = 600, 3600, 300
RULE_NAME = re.compile(r"^\s*(?:(?:private|global)\s+)*rule\s+(\w+)", re.M)
# Rules YARA-X accepts in the pinned signator-rules, and a hash of their files.
RULES_PIN = (
    1687,
    "0bf1e9391ce9ca56ab03a141b84777ee8c49cd81bfadf13a2fbf5abdcec6b75f",
)
PARAMS = ("count", "reps", "seed", "rules_total", "rules_hash", "rules_commit")


def spread(values):
    """Median, minimum and maximum."""
    return statistics.median(values), min(values), max(values)


def number(value, lo=None, hi=None, unit=""):
    lo, hi = value if lo is None else lo, value if hi is None else hi
    return dict(value=value, lo=lo, hi=hi, unit=unit)


def machine(out):
    cpu, cpuinfo = platform.processor(), Path("/proc/cpuinfo")
    if cpuinfo.exists():
        rows = cpuinfo.read_text().splitlines()
        cpu = next(
            (
                r.split(":", 1)[1].strip()
                for r in rows
                if r.startswith("model name")
            ),
            cpu,
        )
    disk = shutil.disk_usage(out)
    ram = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    return dict(
        cpu=cpu,
        cores=os.cpu_count(),
        ram_gb=round(ram / 2**30, 1),
        disk_total_gb=round(disk.total / 1e9),
        disk_free_gb=round(disk.free / 1e9),
        os=platform.platform(),
        python=platform.python_version(),
        load_start=os.getloadavg()[0],
    )


def settle(client, job):
    """The job once its canary audit, if one was queued, has reported."""
    end = time.monotonic() + CANARY_TIMEOUT
    while time.monotonic() < end:
        cert = job.get("certificate")
        found = ((cert or {}).get("canary") or {}).values()
        if cert and all(a["status"] != "pending" for a in found):
            return job
        time.sleep(0.5)
        job = client.job(job["id"])
    sys.exit(
        f"hunt {job['id']}: canary still pending after {CANARY_TIMEOUT} s"
    )


def hunt(client, rule, *, reuse=False):
    """Submit one hunt, time it from submission to a final status, and wait
    for its canary audit (which then does not overlap the next hunt)."""
    options = dict(force_slow_queries=True, full_run=not reuse)
    start = time.monotonic()
    job_id = client.submit(rule, options=options)
    while not is_finished(job := client.job(job_id)):
        if time.monotonic() - start > HUNT_TIMEOUT:
            sys.exit(f"hunt {job_id} not finished after {HUNT_TIMEOUT} s")
        time.sleep(0.05)
    seconds = time.monotonic() - start
    if job["status"] != "done":
        sys.exit(f"hunt {job_id} ended {job['status']}: {job['error']}")
    job = settle(client, job)
    job["wall"] = seconds
    return job


def audits(job):
    for audit in ((job.get("certificate") or {}).get("canary") or {}).values():
        keys = ("status", "sampled", "scanned", "skipped")
        yield {k: audit.get(k, 0) for k in keys} | dict(hunt=job["id"])


def bound(audit):
    """The 95% upper bound on the share of the audited files that match, or
    None when the audit did not finish. An audit draws up to 32 of the files
    the index left out near the rule's query; drawing fewer means it took
    them all. After n clean scans of a draw the bound is 1 - 0.05^(1/n)."""
    if audit["status"] != "complete":
        return None
    if audit["sampled"] < DRAW_SIZE and not audit["skipped"]:
        return 0.0
    return 1 - 0.05 ** (1 / audit["scanned"]) if audit["scanned"] else None


def load_rules(url, root):
    """Every signator file YARA-X accepts, as (name, source, bytes the index
    keeps for it) in path order, without a file that repeats the rule name
    of an earlier one. The server compiles one check at a time, so this is
    sequential. A file that cannot be checked or counted stops the run."""
    http = httpx.Client(base_url=url, timeout=300)
    rules, seen = [], set()
    for path in sorted(Path(root).rglob("*.yar")):
        src = path.read_text(errors="replace")
        delay, end = 0.5, time.monotonic() + 120
        while True:
            reply = http.post("api/yara/check", json=dict(raw_yara=src))
            if reply.status_code != 503 or time.monotonic() > end:
                break
            time.sleep(delay)
            delay = min(delay * 2, 5)
        if reply.status_code != 200:
            sys.exit(
                f"{path.name}: check answered {reply.status_code}: {reply.text[:200]}"
            )
        answer = reply.json()
        if answer["errors"]:
            continue
        cost = answer.get("cost") or {}
        if not cost.get("exact") or cost.get("lane") == "sweep":
            sys.exit(
                f"{path.name}: no exact index count ({cost}); lanes must be off"
            )
        found = RULE_NAME.findall(src)
        if found and seen.isdisjoint(found):
            seen.update(found)
            rules.append((path.name, src, cost["bytes"]))
    return rules, hashlib.sha256(
        "\n".join(r[0] for r in rules).encode()
    ).hexdigest()


def index_samples(url, indexer, names, prefix, store):
    """Register the samples and wait until they are searchable."""
    start = time.monotonic()
    paths = [f"{prefix}/{n}" for n in names]
    command = [*shlex.split(indexer), "add", "default", "--store", store]
    subprocess.run([*command, *paths], check=True, timeout=INDEX_TIMEOUT)
    added = time.monotonic() - start
    while sum(
        httpx.get(f"{url}/api/backend/datasets").json()["datasets"].values()
    ) < len(paths):
        if time.monotonic() - start > INDEX_TIMEOUT:
            sys.exit(f"samples not searchable after {INDEX_TIMEOUT} s")
        time.sleep(1)
    return dict(
        files=len(paths),
        add_seconds=added,
        searchable_seconds=time.monotonic() - start,
    )


def candidates_phase(rules, corpus_bytes):
    """The share of the corpus bytes the index keeps per rule: the server's
    exact count of the files each rule's index query selects."""
    shares = sorted(kept / corpus_bytes for _, _, kept in rules)
    return shares, dict(
        candidate_share_median=number(
            statistics.median(shares), unit="of corpus"
        ),
        candidate_share_p90=number(
            shares[int(0.9 * (len(shares) - 1))], unit="of corpus"
        ),
        rules_with_candidates=number(
            sum(1 for s in shares if s) / len(shares), unit="of rules"
        ),
        bytes_kept_vs_brute_force=number(
            sum(shares) / len(shares), unit="of bytes"
        ),
    )


def latency_phase(client, rules, rounds, seed):
    """Wall time of a full hunt per rule set size, the sizes interleaved. The
    sets are independent draws; the largest fills the server's text limit."""
    rng = random.Random(seed)
    sets, count = {}, {}
    for size in SIZES:
        picked, room = [], MAX_RULE_BYTES
        for rule in rng.sample(rules, len(rules)):
            if size is None and room >= len(rule[1]) + 1:
                picked.append(rule)
                room -= len(rule[1]) + 1
            elif size and len(picked) < size:
                picked.append(rule)
        label = "all" if size is None else str(size)
        sets[label], count[label] = (
            "\n".join(r[1] for r in picked),
            len(picked),
        )
    walls = {label: [] for label in sets}
    jobs = []
    for _ in range(rounds):
        for label, src in sets.items():
            jobs.append(hunt(client, src))
            walls[label].append(jobs[-1]["wall"])
    head = {
        f"hunt_seconds_{k}_rules": number(*spread(v), unit="s")
        for k, v in walls.items()
    }
    return walls, head, jobs, count


def rerun_phase(client, hits, reps, per_set):
    """First hunt, the same hunt again, and the same rules with an edited
    description: wall time and files scanned of each. The rules are the first
    ones with candidates, in path order."""
    steps = ("first", "unchanged", "meta_edit")
    walls = {s: [] for s in steps}
    files = {s: [] for s in steps}
    jobs = []
    for i in range(reps):
        src = "\n".join(r[1] for r in hits[i * per_set : (i + 1) * per_set])
        for step, text in zip(
            steps, (src, src, src.replace("Detects", "Finds")), strict=True
        ):
            jobs.append(hunt(client, text, reuse=True))
            walls[step].append(jobs[-1]["wall"])
            files[step].append(jobs[-1]["accounting"]["files_scanned"])
    head = {}
    for step in steps:
        head[f"rerun_{step}_seconds"] = number(*spread(walls[step]), unit="s")
        head[f"rerun_{step}_files_scanned"] = number(
            statistics.median(files[step]), unit="files"
        )
    return walls, head, jobs


def svg(title, body):
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="640" height="360" '
        'font-family="sans-serif" font-size="12"><rect width="100%" height="100%" fill="#fff"/>'
        f'<text x="320" y="20" text-anchor="middle" font-size="14">{title}</text>{body}</svg>\n'
    )


def cdf_svg(title, shares):
    """Step CDF of the shares, on a log axis from 0.1% (rules below it, with
    no candidates, sit at the floor) to 100%."""
    x0, x1, y0, y1 = 60, 610, 330, 40
    px = lambda s: x0 + (x1 - x0) * (math.log10(max(s, 1e-3)) + 3) / 3  # noqa: E731
    pts = " ".join(
        f"{px(s):.1f},{y0 - (y0 - y1) * (i + 1) / len(shares):.1f}"
        for i, s in enumerate(shares)
    )
    axes = (
        f'<path d="M{x0},{y1}V{y0}H{x1}" fill="none" stroke="#444"/>'
        f'<text x="{x0 - 8}" y="{y1 + 4}" text-anchor="end">1</text>'
        f'<text x="{x0 - 8}" y="{y0}" text-anchor="end">0</text>'
        f'<text x="{x0}" y="{y0 + 16}" text-anchor="middle">0.1%</text>'
        f'<text x="{x1}" y="{y0 + 16}" text-anchor="middle">100%</text>'
        f'<text x="{(x0 + x1) / 2}" y="{y0 + 34}" text-anchor="middle">share of corpus kept (log)</text>'
        '<text x="14" y="185" transform="rotate(-90 14 185)" text-anchor="middle">fraction of rules</text>'
    )
    line = f'<polyline points="{pts}" fill="none" stroke="{VIOLET}" stroke-width="2"/>'
    return svg(title, axes + line)


def bars_svg(title, bars):
    """Bars of (label, median, low, high), in seconds."""
    x0, y0, y1 = 70, 320, 50
    top = max(b[3] for b in bars) * 1.1 or 1
    py = lambda v: y0 - (y0 - y1) * v / top  # noqa: E731
    step = 540 / len(bars)
    body = (
        f'<path d="M{x0},{y1}V{y0}H610" fill="none" stroke="#444"/>'
        f'<text x="{x0 - 6}" y="{y1 + 4}" text-anchor="end">{top:.3g} s</text>'
        f'<text x="{x0 - 6}" y="{y0}" text-anchor="end">0</text>'
    )
    for i, (label, med, lo, hi) in enumerate(bars):
        cx = x0 + step * (i + 0.5)
        body += (
            f'<rect x="{cx - 25:.1f}" y="{py(med):.1f}" width="50" height="{y0 - py(med):.1f}" fill="{VIOLET}"/>'
            f'<path d="M{cx:.1f},{py(lo):.1f}V{py(hi):.1f}M{cx - 8:.1f},{py(lo):.1f}h16M{cx - 8:.1f},{py(hi):.1f}h16" stroke="#111"/>'
            f'<text x="{cx:.1f}" y="{y0 + 16}" text-anchor="middle">{label}</text>'
            f'<text x="{cx:.1f}" y="{py(hi) - 6:.1f}" text-anchor="middle">{med:.3g}</text>'
        )
    return svg(title, body)


def markdown(summary):
    info = (
        summary["machine"] | summary["params"] | dict(stack=summary["stack"])
    )
    lines = [
        "# mquery benchmark",
        "",
        "Every number was measured on this machine and holds for it only.",
        "",
        "```json",
        json.dumps(info, indent=1),
        "```",
        "",
        "| Headline | Median | Min | Max | Unit |",
        "| --- | --- | --- | --- | --- |",
    ]
    lines += [
        f"| {k} | {h['value']:.4g} | {h['lo']:.4g} | {h['hi']:.4g} | {h['unit']} |"
        for k, h in summary["headline"].items()
    ]
    lines += [
        "",
        "Min and max are over the interleaved rounds; with 5 rounds that range is "
        "the interval. Canary audits run during the hunts. canary_bound_max is "
        "1 - 0.05^(1/32) whenever an audit drew the full 32 files, so it shows the "
        "draw size, not a measured miss rate; an unfinished audit has no bound and "
        "counts in canary_audits_unbounded. bytes_kept_vs_brute_force is the "
        "index's predicted bytes over all rules, not bytes the hunts scanned.",
        "",
    ]
    return "\n".join(lines)


def run(args):
    out = args.out
    out.mkdir(parents=True, exist_ok=True)
    rows = (HERE / "sorel_2000.tsv").read_text().splitlines()
    names = [row.split()[0] for row in rows][: args.count]
    corpus_bytes = sum((args.samples / n).stat().st_size for n in names)
    summary = dict(machine=machine(out), stack=args.stack)
    index = index_samples(
        args.url, args.indexer, names, args.sample_prefix, args.store
    )
    rules, rules_hash = load_rules(args.url, args.rules)
    if (len(rules), rules_hash) != RULES_PIN:
        print(
            f"warning: rule set {len(rules)} {rules_hash} differs from the pin"
        )
    client = Client(args.url, timeout=120)

    # A rerun only shows reuse for rules that have candidates to reuse.
    hits = [r for r in rules if r[2]] or rules
    reps = min(args.reps, len(hits))
    per_set = min(args.rerun_rules, len(hits) // reps)
    rerun, head, rjobs = rerun_phase(client, hits, reps, per_set)
    walls, lhead, ljobs, set_rules = latency_phase(
        client, rules, args.reps, args.seed
    )
    shares, chead = candidates_phase(rules, corpus_bytes)
    found = [a for j in ljobs + rjobs for a in audits(j)]
    bounds = [b for a in found if (b := bound(a)) is not None]
    head = chead | lhead | head
    head["canary_misses"] = number(
        sum(a["status"] == "miss" for a in found), unit="audits"
    )
    head["canary_audits_unbounded"] = number(
        len(found) - len(bounds), unit="audits"
    )
    head["canary_bound_max"] = number(
        max(bounds, default=math.nan), unit="of audited files"
    )

    commit = lambda d: subprocess.run(  # noqa: E731
        ["git", "-C", str(d), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
    ).stdout.strip()
    summary.update(
        server_version=httpx.get(f"{args.url}/api/server").json()["version"],
        index=index,
        headline=head,
        canary=found,
        params=dict(
            count=len(names),
            corpus_gb=corpus_bytes / 1e9,
            reps=args.reps,
            seed=args.seed,
            rules_total=len(rules),
            rules_hash=rules_hash,
            rules_commit=commit(args.rules),
            mquery_commit=commit(HERE),
            set_rules=set_rules,
        ),
        details=dict(candidate_shares=shares, latency=walls, rerun=rerun),
    )
    summary["machine"]["load_end"] = os.getloadavg()[0]
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    (out / "summary.md").write_text(markdown(summary))
    title = "Share of the corpus each rule's index query keeps"
    (out / "candidates_cdf.svg").write_text(cdf_svg(title, shares))
    bars = [(f"{k} rules", *spread(v)) for k, v in walls.items()]
    bars += [(k.replace("_", " "), *spread(v)) for k, v in rerun.items()]
    title = (
        "Hunt wall time by rule set size, then a rerun (median, min to max)"
    )
    (out / "hunt_latency.svg").write_text(bars_svg(title, bars))
    print((out / "summary.md").read_text())


def check(args):
    """Fail unless the fields that must hold on any machine do."""
    s = json.loads(args.summary.read_text())
    h = {k: v["value"] for k, v in s["headline"].items()}
    p = s["params"]
    problems = [
        msg
        for ok, msg in (
            (
                s["index"]["files"]
                == p["count"]
                == (args.count or p["count"]),
                "files indexed",
            ),
            (
                (p["rules_total"], p["rules_hash"]) == RULES_PIN,
                f"rule set {p['rules_total']} {p['rules_hash']}",
            ),
            (
                h["rerun_unchanged_files_scanned"] == 0,
                "an unchanged rerun scanned files",
            ),
            (
                not math.isnan(h["canary_bound_max"]),
                "no canary audit finished",
            ),
            (
                h["canary_misses"] == 0,
                "a canary audit found a match the index left out",
            ),
            (
                0 < h["bytes_kept_vs_brute_force"] < 1,
                "bytes kept vs brute force",
            ),
        )
        if not ok
    ]
    sys.exit("check failed: " + "; ".join(problems) if problems else 0)


def compare(args):
    a, b = (json.loads(p.read_text()) for p in args.summaries)
    if [a["params"][k] for k in PARAMS] != [b["params"][k] for k in PARAMS]:
        sys.exit("the runs used different inputs, so they cannot be compared")
    if a["headline"].keys() != b["headline"].keys():
        sys.exit("the runs report different headline numbers")
    print(
        "| Headline | Run A | Run B | Difference | Agree |\n| --- | --- | --- | --- | --- |"
    )
    bad = 0
    for name, x in a["headline"].items():
        y = b["headline"][name]
        diff = abs(x["value"] - y["value"]) / max(
            abs(x["value"]), abs(y["value"]), 1e-12
        )
        ok = diff <= 0.10 or (x["lo"] <= y["hi"] and y["lo"] <= x["hi"])
        bad += not ok
        print(
            f"| {name} | {x['value']:.4g} [{x['lo']:.4g}, {x['hi']:.4g}] | "
            f"{y['value']:.4g} [{y['lo']:.4g}, {y['hi']:.4g}] | {diff:.1%} | {'yes' if ok else 'NO'} |"
        )
    sys.exit(1 if bad else 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(required=True)
    r = sub.add_parser("run")
    r.set_defaults(func=run)
    r.add_argument("--url", default="http://127.0.0.1:8123")
    r.add_argument(
        "--samples", type=Path, required=True, help="host directory of samples"
    )
    r.add_argument(
        "--rules", type=Path, required=True, help="signator-rules checkout"
    )
    r.add_argument("--out", type=Path, required=True)
    r.add_argument("--count", type=int, default=1000)
    r.add_argument(
        "--indexer", required=True, help="command that runs mquery-indexer"
    )
    r.add_argument(
        "--sample-prefix",
        default="/mnt/samples",
        help="samples dir as the indexer sees it",
    )
    r.add_argument(
        "--store",
        default="/var/lib/mquery/s2/store",
        help="sample store as the indexer sees it (only stored samples are reused)",
    )
    r.add_argument(
        "--stack",
        default="existing stack",
        help="what the stack runs, for the summary",
    )
    r.add_argument("--reps", type=int, default=5)
    r.add_argument(
        "--rerun-rules", type=int, default=6, help="rules per rerun hunt"
    )
    r.add_argument("--seed", type=int, default=20261210)
    c = sub.add_parser("check")
    c.set_defaults(func=check)
    c.add_argument("summary", type=Path)
    c.add_argument("--count", type=int)
    d = sub.add_parser("compare")
    d.set_defaults(func=compare)
    d.add_argument("summaries", type=Path, nargs=2)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
