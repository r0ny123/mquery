"""libyara and YARA-X must agree: whole searches through ursadb, the
Postgres queue, the web server and the daemon in shadow mode, where every
file libyara scans is scanned again by the YARA-X workers.

  python tools/equiv/coverage.py agree --ursadb ~/ursadb/build \\
      --rules /tmp/slice/rules --corpus /tmp/slice/corpus \\
      --work /tmp/agree --database-url postgresql://localhost/mquery_agree

The rule files are sorted the way mquery sorts a submission:
- taken without a warning: renamed apart and put together into searches.
  Each must end done, with a complete shadow run and no disagreement.
- taken with a base64 warning: the same, in searches of their own, where
  libyara's known false positives must show up as the only disagreements.
  If none show up, the check could not have seen one either.
- refused because the engines read them differently: each must be
  refused, by Parse and by Query. So must a few such rules of its own,
  which the engines are first checked to really read differently.
The rest (an engine or mquery's parser rejects them) are left out, and
counted.

The run fails on any other outcome. Everything in the database is
dropped. Files are read, never executed. The summary goes to
WORK/agree.json, the output of the servers to WORK/stack.log.
"""

import glob
import json
import os
import re
import time
import urllib.error

import yara_x

from check import Legacy
from faults import Stack, sql

# Rules per search. More rules means fewer searches, but libyara compiles
# a search's rules again for every batch of 50 files.
RULES_PER_SEARCH = 400
SHADOW = {"YARAX_MODE": "shadow", "YARAX_WORKERS": "2"}
FINISH_WITHIN = 600  # seconds for all searches and their shadow runs
# Rules the engines read differently that the slice may not have, with a
# file only one of them matches: a word boundary of YARA-X's own, a tab
# libyara doesn't skip in a repetition, and a regex in a condition.
MUST_REFUSE = [
    ("rule b { strings: $a = /a\\b{start}b/ condition: $a }", b"a{start}b"),
    ("rule t { strings: $a = /a{1\t}b/ condition: $a }", b"ab"),
    (
        'rule c { strings: $a = "ab" condition: $a and "avb" matches /a\\vb/ }',
        b"ab",
    ),
]


def code_only(source):
    """The source with comments, text strings and regexes blanked out, so
    that what is left can be searched for keywords and rule names."""
    out, i, n = list(source), 0, len(source)
    while i < n:
        if source.startswith("//", i):
            end = source.find("\n", i)
        elif source.startswith("/*", i):
            end = source.find("*/", i + 2) + 1
        elif source[i] in '"/':
            end = i + 1
            while end < n and source[end] != source[i]:
                end += 2 if source[end] == "\\" else 1
        else:
            i += 1
            continue
        end = n if end <= 0 else min(end + 1, n)
        out[i:end] = " " * (end - i)
        i = end
    return "".join(out)


def rule_names(source):
    return re.findall(r"\brule\s+([A-Za-z_]\w*)", code_only(source))


def sort_rules(paths):
    """{"accepted": [...], "warned": [...], "refused": [...]} sources, and
    how many files were left out because an engine or mquery's parser
    rejects them. The lint itself must not fail."""
    import yara
    import yaramod

    lint = Legacy().yp
    out = {"accepted": [], "warned": [], "refused": []}
    skipped = {"libyara": 0, "YARA-X": 0, "mquery": 0}
    for path in paths:
        with open(path, encoding="utf-8", errors="surrogateescape") as fh:
            source = fh.read()
        try:
            yara.compile(source=source)
        except yara.Error:
            skipped["libyara"] += 1
            continue
        try:
            compiler = yara_x.Compiler(
                error_on_slow_pattern=True, includes_enabled=False
            )
            compiler.add_source(source)
            compiler.build()
        except yara_x.CompileError:
            skipped["YARA-X"] += 1
            continue
        try:
            rules = lint.parse_yara(source)
        except yaramod.ParserError:
            skipped["mquery"] += 1
            continue
        refused, warned = lint.engine_differences(rules)
        kind = "refused" if refused else "warned" if warned else "accepted"
        out[kind].append(source)
    return out, skipped


def rename(source, n):
    """The source with its rules renamed apart from those of other files,
    references in conditions included. Comments, strings and regexes are
    left as they are."""
    names = "|".join(set(rule_names(source)))
    if not names:
        return source
    code = code_only(source)
    spans = [m.span(2) for m in re.finditer(rf"\brule(\s+)({names})\b", code)]
    word = re.compile(rf"(?<![$#@!\w])({names})\b")
    for section in re.finditer(
        r"\bcondition\s*:.*?(?=\brule\s|\Z)", code, re.S
    ):
        spans += [
            (section.start() + m.start(), section.start() + m.end())
            for m in word.finditer(section.group(0))
        ]
    for start, end in sorted(spans, reverse=True):
        source = f"{source[:start]}{source[start:end]}_{n}{source[end:]}"
    return source


def searches(sources):
    """Rule sources put together into searches. A global rule holds back
    every other rule of its search, so a file with one is a search of its
    own."""
    plain, gated = [], []
    for n, source in enumerate(sources):
        has_global = re.search(r"\bglobal\b", code_only(source))
        (gated if has_global else plain).append(rename(source, n))
    return [
        "\n".join(plain[i : i + RULES_PER_SEARCH])
        for i in range(0, len(plain), RULES_PER_SEARCH)
    ] + gated


def engines_differ(source, data):
    import yara

    libyara = bool(yara.compile(source=source).match(data=data))
    yarax = bool(yara_x.compile(source).scan(data).matching_rules)
    return libyara != yarax


def refused_problems(stack, sources):
    """Every rule file the engines read differently must be refused, both
    when it is parsed and when it is searched for."""
    problems = []
    for source in sources:
        for method in ("parse", "query"):
            body = dict(raw_yara=source, method=method, taints=None)
            try:
                stack.call("POST", "/api/query", body)
            except urllib.error.HTTPError as e:
                if e.code == 400 and "read differently" in e.read().decode():
                    continue
            problems.append(f"{method} took a rule it should refuse: {source}")
    return problems


def review(stack, job_id):
    """Every row of a search's shadow report to review, page by page."""
    rows, page = [], 1000
    while True:
        got = stack.call(
            "GET", f"/api/job/{job_id}/yarax?offset={len(rows)}&limit={page}"
        )["review"]
        rows += got
        if len(got) < page:
            return rows


def wait(stack, job_ids):
    """{job id: (job, shadow report)} of the searches that ended, shadow
    run included."""
    deadline = time.time() + FINISH_WITHIN
    out = {}
    while len(out) < len(job_ids) and time.time() < deadline:
        for job_id in set(job_ids) - set(out):
            job = stack.job(job_id)
            shadow = stack.call("GET", f"/api/job/{job_id}/yarax")
            if job["finished"] is not None and not shadow["pending"]:
                shadow["review"] = review(stack, job_id)
                out[job_id] = job, shadow
        time.sleep(1)
    return out


def result(job, shadow, source, warned):
    """One search, with what is wrong with it. A disagreement is only
    allowed for warned rules, and only where libyara matched more."""
    problems = []
    if job["status"] != "done":
        problems.append(f"search ended {job['status']}: {job['error']}")
    if shadow["status"] != "complete":
        problems.append(f"shadow run {shadow['status']}")
    differ = [row for row in shadow["review"] if row["disagreement"]]
    if len(differ) != shadow["disagreements"]:
        problems.append(
            f"{shadow['disagreements']} disagreements, {len(differ)} to review"
        )
    for row in differ:
        if not warned or not set(row["rules"]) < set(row["libyara_rules"]):
            problems.append(f"disagreement: {row}")
    return dict(
        job=job["id"],
        warned=warned,
        rules=len(rule_names(source)),
        files=shadow["total_files"],
        disagreements=shadow["disagreements"],
        problems=problems,
    )


def run(ursadb_build, rules_dir, corpus_dir, work, database_url):
    from coverage import Ursadb

    t0 = time.time()
    work = os.path.abspath(work)
    os.makedirs(work, exist_ok=True)
    paths = glob.glob(os.path.join(rules_dir, "**", "*.yar"), recursive=True)
    rules, skipped = sort_rules(sorted(paths))
    problems = [
        f"the engines agree on a rule mquery must refuse: {source}"
        for source, data in MUST_REFUSE
        if not engines_differ(source, data)
    ]
    todo = [(s, False) for s in searches(rules["accepted"])]
    todo += [(s, True) for s in searches(rules["warned"])]
    corpus = [
        p
        for p in glob.glob(os.path.join(corpus_dir, "**"), recursive=True)
        if os.path.isfile(p)
    ]
    sql(database_url, "DROP SCHEMA public CASCADE; CREATE SCHEMA public")
    ursa = Ursadb(ursadb_build, work)
    stack = None
    try:
        ursa.index(sorted(corpus), "agree")
        stack = Stack(work, "agree", database_url, ursa.address, SHADOW)
        stack.call(
            "POST",
            "/api/config/edit",
            dict(plugin="Mquery", key="query_allow_slow", value="true"),
        )
        job_ids = [
            stack.submit(source, force_slow_queries=True) for source, _ in todo
        ]
        problems += refused_problems(
            stack, rules["refused"] + [source for source, _ in MUST_REFUSE]
        )
        ended = wait(stack, job_ids)
    finally:
        if stack:
            stack.close()
        ursa.close()
    results = [
        result(*ended[job_id], *search)
        if job_id in ended
        else dict(job=job_id, warned=search[1], problems=["did not end"])
        for job_id, search in zip(job_ids, todo, strict=True)
    ]
    known = sum(r.get("disagreements", 0) for r in results if r["warned"])
    if not known:
        problems.append("libyara's base64 false positives did not show up")
    summary = dict(
        rule_files=len(paths),
        **{kind: len(sources) for kind, sources in rules.items()},
        must_refuse=len(MUST_REFUSE),
        skipped=skipped,
        files=len(corpus),
        searches=len(results),
        pairs=sum(r.get("rules", 0) * r.get("files", 0) for r in results),
        disagreements=sum(r.get("disagreements", 0) for r in results),
        known_disagreements=known,
        seconds=round(time.time() - t0),
        problems=problems + [p for r in results for p in r["problems"]],
        detail=results,
    )
    with open(os.path.join(work, "agree.json"), "w") as fh:
        json.dump(summary, fh, indent=1)
    return summary
