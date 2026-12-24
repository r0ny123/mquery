"""Query-equivalence harness: no file that YARA-X matches may be dropped by
the ursadb query that mquery builds for the same rules.

Every run compiles each rule source with YARA-X (includes off), scans each
sample, and checks that the query selects every file YARA-X matched: the
combined query and each matching rule's own query, through both the JSON IR
and the ursadb text (parsed with ursadb's grouping), and the `facts` a search
goes by when the hashes of the files are known. Any false negative,
unparseable query, text/IR mismatch or translator error fails the run, and the
rule, the sample and the query are printed.

Layers:

  cases     crafted cases (crafted.py, fixed seed) and the regression cases in
            regressions.jsonl.
  fuzz      the property generator (fuzz.py) with a fixed seed budget.
  mutation  needs the debug CLI built with `cargo build -p yx2ursa --features
            mutate`. Plants each known bug in turn and fails unless the fuzz
            generator (and the cases if needed) catch every one, which shows
            the harness can still see a real false negative.
  real      a rule directory against a local sample corpus. Run by hand: the
            corpus we use is Malpedia, which needs an API key that CI does not
            have. For example, with signator-rules and a Malpedia checkout:
              python tools/equiv/equiv.py real --rules signator-rules/rules \\
                  --corpus ~/malpedia --scan-cache /tmp/scan.jsonl
            Files are only read, never executed. The scan is cached, so a run
            over a growing corpus picks up where it stopped.

--yx2ursa takes the path of the yx2ursa binary or `module` for the installed
Python binding.

--near-span T asks the translator for `near` nodes for patterns of at most T
bytes. They are evaluated on the sample cut as an ursadb segment cuts it (average
--cdc-avg bytes) with a seam of W-1 bytes on either side of every cut, for
each segment window W in --window (default T); literals are then taken as ursadb
takes them, gram by gram. A window under T is how a span reported too short
shows. A small T and average put cuts into the small generated samples. The
mutation layer then also plants "near ignores the span" and "the span is one
byte short".

ursadb_coverage.py is the next layer: the same question asked of a real ursadb
index, rule by rule and file by file.
"""

import argparse
import collections
import glob
import hashlib
import json
import multiprocessing
import os
import sys
import time

import yara_x

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import crafted  # noqa: E402
import fuzz  # noqa: E402
from check import (  # noqa: E402
    HERE,
    Report,
    compile_yx,
    matching,
    scanner,
    yx2ursa_backend,
)
from irev import Chunker  # noqa: E402

# The fuzz generator makes no rule on a module value: only the cases do.
CASES_ONLY = ["rdn", "ordinal", "hashpart"]
MUTATIONS = ["not", "eq0", "rewide", "b64", "inline", "size", *CASES_ONLY]


def load_regressions(path=os.path.join(HERE, "regressions.jsonl")):
    with open(path) as fh:
        for line in fh:
            d = json.loads(line)
            for i, h in enumerate(d["samples"]):
                yield {
                    "id": f"{d['id']}#{i}",
                    "group": "regression",
                    "rule": d["rule"],
                    "sample": bytes.fromhex(h),
                }


def run_cases(cases, backend, report, stop_on_fn=False):
    by_rule = collections.OrderedDict()
    for c in cases:
        by_rule.setdefault(c["rule"], []).append(c)
    sources = list(by_rule)
    for i in range(0, len(sources), 200):
        chunk = []
        for src in sources[i : i + 200]:
            try:
                chunk.append((src, compile_yx(src)))
            except Exception:
                report.stats["sources_rejected_by_yarax"] += 1
        trs = backend.translate_many([s for s, _ in chunk])
        for j, (src, rules) in enumerate(chunk):
            ok = report.translated(trs[j], src)
            for c in by_rule[src]:
                try:
                    m = matching(rules, c["sample"])
                except Exception:
                    report.stats["scan_errors"] += 1
                    continue
                ctx = {"case": c["id"]}
                if ok:
                    report.yx2ursa(trs[j], m, c["sample"], src, ctx)
        if stop_on_fn and report.n_false_negatives():
            return


def run_fuzz(n, seed, backend, report, stop_on_fn=False, batch=200):
    pending = []

    def flush():
        trs = backend.translate_many([p[0] for p in pending])
        for (src, rules, files), tr in zip(pending, trs, strict=True):
            if not report.translated(tr, src):
                continue
            for d in files:
                report.yx2ursa(tr, matching(rules, d), d, src, {"seed": seed})
        pending.clear()

    for item in fuzz.generate(n, seed):
        pending.append(item)
        if len(pending) == batch:
            flush()
            if stop_on_fn and report.n_false_negatives():
                return
    if pending:
        flush()


def finish(reports):
    bad = 0
    for r in reports:
        r.print()
        bad += r.n_failures()
    if bad:
        msg = f"{bad} failures, see the log above for rule, sample and query"
        if os.environ.get("GITHUB_ACTIONS"):
            print(f"::error title=query equivalence::{msg}")
        print(msg)
        return 1
    print("OK: no false negatives")
    return 0


def near(a, mutate=None):
    """Backend and unit models for the --near-span options."""
    backend = yx2ursa_backend(a.yx2ursa, mutate, near=a.near_span)
    if a.near_span is None:
        return backend, None
    return backend, [Chunker(w, a.cdc_avg) for w in windows(a)]


def windows(a):
    return a.window or [a.near_span]


def near_fixtures(a):
    """Windows and chunk size the crafted cases plant around."""
    return (windows(a), a.cdc_avg) if a.near_span else ((256,), 4096)


def cmd_cases(a):
    backend, units = near(a)
    t = time.time()
    cases = crafted.generate(a.seed, a.crafted_fuzz, *near_fixtures(a)) + list(
        load_regressions()
    )
    r = Report(f"cases ({backend.name})", units)
    run_cases(cases, backend, r)
    r.stats["cases"] = len(cases)
    r.stats["secs"] = round(time.time() - t)
    return finish([r])


def cmd_fuzz(a):
    backend, units = near(a)
    reports = []
    for seed in a.seeds:
        t = time.time()
        r = Report(
            f"fuzz seed {seed} x {a.sources} sources ({backend.name})", units
        )
        run_fuzz(a.sources, seed, backend, r)
        r.stats["secs"] = round(time.time() - t)
        reports.append(r)
    return finish(reports)


def cmd_mutation(a):
    missed = []
    regressions = None
    used = 0
    switches = a.switches or MUTATIONS + ["near", "nearshort"] * (
        a.near_span is not None
    )
    for m in switches:
        t = time.time()
        backend, units = near(a, m)
        r = Report(f"mutation {m}", units)
        if m not in CASES_ONLY:
            run_fuzz(a.sources, a.seed, backend, r, stop_on_fn=True)
        used = max(used, r.stats["sources"])
        where = "fuzz"
        if not r.n_false_negatives():
            regressions = regressions or crafted.generate(
                20261205, 0, *near_fixtures(a)
            ) + list(load_regressions())
            run_cases(regressions, backend, r, stop_on_fn=True)
            where = "cases"
        n = r.n_false_negatives()
        print(
            f"mutation {m}: {'caught by ' + where if n else 'NOT CAUGHT'}"
            f" ({n} false negatives, {round(time.time() - t)} s)"
        )
        if n:
            f = next(x for x in r.failures if x["kind"].startswith("FALSE"))
            print(
                f"  e.g. query {f['query'][:200]} on rule {f['rule'][:200]!r}"
            )
        else:
            missed.append(m)
    # Control: the same debug build with no bug planted must pass the same
    # budget, so each catch above is down to the planted bug.
    backend, units = near(a)
    r = Report(f"mutation control, no switch, {used} sources", units)
    run_fuzz(used, a.seed, backend, r)
    if regressions:
        run_cases(regressions, backend, r)
    if r.n_failures():
        r.print()
        print("the debug build fails without a planted bug")
        return 1
    print(f"control without a planted bug: {used} sources, no false negatives")
    if missed:
        msg = f"the harness no longer catches the planted bugs: {', '.join(missed)}"
        if os.environ.get("GITHUB_ACTIONS"):
            print(f"::error title=mutation check::{msg}")
        print(msg)
        return 1
    print(f"OK: all {len(switches)} planted bugs caught")
    return 0


# ---- layer 3: a rule directory against a local corpus ---------------------

_G = {}


def _scan_init(rule_files):
    c = yara_x.Compiler()
    c.enable_includes(False)
    for path, src in rule_files.items():
        c.new_namespace(path)
        c.add_source(src)
    _G["rules"] = c.build()


def _scan(path):
    out = {"path": path, "hits": [], "err": None}
    try:
        with open(path, "rb") as fh:
            data = fh.read()
        s = scanner(_G["rules"], data)
        s.set_timeout(300)
        res = s.scan(data)
        out["hits"] = sorted(
            {(r.namespace, r.identifier) for r in res.matching_rules}
        )
        out["sha256"] = hashlib.sha256(data).hexdigest()
    except Exception as e:
        out["err"] = f"{type(e).__name__}: {str(e)[:200]}"
    return out


def cmd_real(a):
    backend, units = near(a)
    rule_files = {}
    rejected = 0
    for p in sorted(
        glob.glob(os.path.join(a.rules, "**", "*.yar*"), recursive=True)
    ):
        with open(p, encoding="utf-8", errors="surrogateescape") as fh:
            src = fh.read()
        try:
            compile_yx(src)
        except Exception:
            rejected += 1
            continue
        rule_files[os.path.relpath(p, a.rules)] = src
    samples = sorted(
        os.path.join(d, f)
        for d, _, fs in os.walk(a.corpus)
        for f in fs
        if not f.startswith(".") and os.path.isfile(os.path.join(d, f))
    )
    cache = a.scan_cache
    scans = {}
    if cache and os.path.exists(cache):
        with open(cache) as fh:
            for line in fh:
                d = json.loads(line)
                scans[d["path"]] = d
    todo = [p for p in samples if p not in scans]
    print(
        f"{len(rule_files)} rule files ({rejected} rejected by YARA-X), "
        f"{len(samples)} samples, {len(todo)} to scan",
        flush=True,
    )
    t = time.time()
    out = open(cache, "a") if cache else None
    with multiprocessing.Pool(a.workers, _scan_init, (rule_files,)) as pool:
        for i, d in enumerate(pool.imap_unordered(_scan, todo, chunksize=4)):
            scans[d["path"]] = d
            if out:
                out.write(json.dumps(d) + "\n")
            if i % 500 == 0:
                print(i, "scanned", round(time.time() - t), "s", flush=True)
    if out:
        out.close()
    r = Report(f"real {a.rules} x {a.corpus} ({backend.name})", units)
    names = list(rule_files)
    trs = dict(
        zip(
            names,
            backend.translate_many([rule_files[n] for n in names]),
            strict=True,
        )
    )
    ok = {n: r.translated(trs[n], rule_files[n]) for n in names}
    st = r.stats
    st["rule_files"] = len(rule_files)
    st["samples"] = sum(1 for p in samples if p in scans)
    st["scan_errors"] = sum(
        1 for p in samples if p in scans and scans[p]["err"]
    )
    for p in samples:
        d = scans.get(p)
        if not d or not d["hits"]:
            continue
        with open(p, "rb") as fh:
            data = fh.read()
        byfile = collections.defaultdict(set)
        for ns, ident in d["hits"]:
            byfile[ns].add(ident)
        for ns, matched in byfile.items():
            if ns not in rule_files:
                continue  # stale cache entry for a rule file that changed
            ctx = {"rule_file": ns, "sample": os.path.relpath(p, a.corpus)}
            if ok[ns]:
                r.yx2ursa(trs[ns], matched, data, rule_files[ns], ctx)
    st["secs"] = round(time.time() - t)
    return finish([r])


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument(
            "--yx2ursa", required=True, help="binary path or 'module'"
        )
        sp.add_argument("--near-span", type=int, help="emit and check near")
        sp.add_argument(
            "--window",
            type=lambda s: [int(x) for x in s.split(",")],
            help="segment windows to check near on (default: the span)",
        )
        sp.add_argument("--cdc-avg", type=int, default=4096)

    sp = sub.add_parser("cases", help="layer 1: crafted and regression cases")
    common(sp)
    sp.add_argument("--seed", type=int, default=20261205)
    sp.add_argument(
        "--crafted-fuzz",
        type=int,
        default=0,
        help="extra random cases per fuzzer",
    )
    sp.set_defaults(func=cmd_cases)

    sp = sub.add_parser("fuzz", help="layer 2: property test with fixed seeds")
    common(sp)
    sp.add_argument("--sources", type=int, default=1000)
    sp.add_argument(
        "--seeds", type=lambda s: [int(x) for x in s.split(",")], default=[11]
    )
    sp.set_defaults(func=cmd_fuzz)

    sp = sub.add_parser("mutation", help="every planted bug must be caught")
    common(sp)
    sp.add_argument(
        "--sources", type=int, default=3000, help="fuzz budget per bug"
    )
    sp.add_argument("--seed", type=int, default=7)
    sp.add_argument("--switches", type=lambda s: s.split(","), default=None)
    sp.set_defaults(func=cmd_mutation)

    sp = sub.add_parser("real", help="layer 3: rules against a local corpus")
    common(sp)
    sp.add_argument("--rules", required=True)
    sp.add_argument("--corpus", required=True)
    sp.add_argument("--scan-cache")
    sp.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    sp.set_defaults(func=cmd_real)

    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
