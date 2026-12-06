"""Translators under test and the false-negative check.

A false negative is a file that YARA-X matches but whose ursadb query would
not select it. Extra candidates are fine.
"""

import collections
import contextlib
import hashlib
import importlib.util
import io
import json
import logging
import os
import subprocess
import tempfile

import yara_x
from irev import ev_ir, ev_text
from ursaeval import evaluate as ev_legacy

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))


def compile_yx(src):
    c = yara_x.Compiler()
    c.enable_includes(False)
    c.add_source(src)
    return c.build()


def matching(rules, data):
    """Identifiers of the non-private rules YARA-X reports on data."""
    return {
        r.identifier for r in scanner(rules, data).scan(data).matching_rules
    }


def scanner(rules, data):
    """A scanner that counts every match in data. YARA-X stops counting a
    string at a million matches by default, and a rule that wants more
    (`#a > 1050000`) then quietly does not match."""
    s = yara_x.Scanner(rules)
    s.max_matches_per_pattern(len(data) + 2)
    return s


class Yx2ursaCli:
    """The yx2ursa command line tool, one JSON line per rule file.

    ``mutate`` sets YX2URSA_MUTATE, which plants a known bug in a debug build
    with the ``mutate`` feature and does nothing anywhere else.
    """

    def __init__(self, binary, mutate=None, args=()):
        self.binary = binary
        self.args = list(args)
        self.env = dict(os.environ)
        self.env.pop("YX2URSA_MUTATE", None)
        if mutate:
            self.env["YX2URSA_MUTATE"] = mutate
        self.name = f"yx2ursa cli {binary}" + (
            f" mutate={mutate}" if mutate else ""
        )

    def translate_many(self, sources):
        out = []
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for i, s in enumerate(sources):
                p = os.path.join(tmp, f"{i}.yar")
                with open(
                    p, "w", encoding="utf-8", errors="surrogateescape"
                ) as fh:
                    fh.write(s)
                paths.append(p)
            for i in range(0, len(paths), 400):
                chunk = paths[i : i + 400]
                r = subprocess.run(
                    [self.binary, "--explain", *self.args, *chunk],
                    capture_output=True,
                    text=True,
                    env=self.env,
                    check=False,
                )
                lines = r.stdout.splitlines()
                if len(lines) != len(chunk):
                    raise RuntimeError(
                        f"yx2ursa exited {r.returncode}: {r.stderr[-500:]}"
                    )
                out += [json.loads(line) for line in lines]
        return out


class Yx2ursaModule:
    """The Python binding that mquery imports."""

    name = "yx2ursa module"

    def __init__(self):
        import yx2ursa

        self.m = yx2ursa

    def translate_many(self, sources):
        res = []
        for s in sources:
            try:
                res.append(self.m.translate(s))
            except Exception as e:
                res.append({"error": repr(e), "combined": "{}", "rules": []})
        return res


def yx2ursa_backend(spec, mutate=None, args=()):
    if spec == "module":
        if mutate or args:
            raise SystemExit(
                "--mutate and translator options need the yx2ursa CLI"
            )
        return Yx2ursaModule()
    return Yx2ursaCli(spec, mutate, args)


class Legacy:
    """mquery's yaraparse (needs yaramod), called the way tasks.py calls it."""

    name = "legacy yaraparse"

    def __init__(self, path=None):
        path = path or os.path.join(REPO, "src", "lib", "yaraparse.py")
        spec = importlib.util.spec_from_file_location("equiv_yaraparse", path)
        assert spec and spec.loader
        self.yp = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.yp)
        logging.getLogger().setLevel(logging.CRITICAL)

    def query(self, src):
        # yaraparse prints "unsupported expression" for some conditions
        with contextlib.redirect_stdout(io.StringIO()):
            return self.yp.prefilter_yara(src).query


def _hex(data, limit=4096):
    h = data.hex()
    return h if len(h) <= 2 * limit else h[: 2 * limit] + "..."


class Report:
    """Counters and failures of one run. Anything in ``failures`` fails CI."""

    def __init__(self, label):
        self.label = label
        self.stats = collections.Counter()
        self.failures = []

    def fail(self, kind, rule, data=None, query=None, **extra):
        self.stats[kind] += 1
        if len(self.failures) < 200:
            row = {"kind": kind, "rule": rule}
            if data is not None:
                row["sample_sha256"] = hashlib.sha256(data).hexdigest()
                row["sample_len"] = len(data)
                row["sample_hex"] = _hex(data)
            if query is not None:
                row["query"] = (
                    query if len(query) < 4000 else query[:4000] + "..."
                )
            row.update(extra)
            self.failures.append(row)

    def yx2ursa(self, tr, matched, data, src, ctx=None):
        """One (translation, file) pair. matched: rule names YARA-X reports."""
        ctx = ctx or {}
        st = self.stats
        st["pairs"] += 1
        try:
            c_ir = ev_ir(tr["combined_ir"], data)
            c_tx = ev_text(tr["combined"], data)
        except ValueError as e:
            self.fail(
                "bad query", src, data, tr["combined"], error=str(e), **ctx
            )
            return
        if c_ir != c_tx:
            self.fail("text/IR mismatch", src, data, tr["combined"], **ctx)
        if not matched:
            st["negative_rejected"] += not c_tx
            return
        st["positive"] += 1
        if not (c_ir and c_tx):
            self.fail(
                "FALSE NEGATIVE (combined query)",
                src,
                data,
                tr["combined"],
                matched=sorted(matched),
                **ctx,
            )
        elif tr["combined"] != "{}":
            st["positive_selective"] += 1
        by = {r["rule"]: r for r in tr["rules"]}
        for n in sorted(matched):
            st["rule_positive"] += 1
            r = by.get(n)
            if r is None:
                self.fail("matched rule missing", src, data, matched=n, **ctx)
                continue
            try:
                ok = ev_ir(r["ir"], data) and ev_text(r["query"], data)
            except ValueError as e:
                self.fail(
                    "bad query", src, data, r["query"], error=str(e), **ctx
                )
                continue
            if not ok:
                self.fail(
                    "FALSE NEGATIVE (rule query)",
                    src,
                    data,
                    r["query"],
                    matched=n,
                    **ctx,
                )

    def legacy(self, query, matched, data, src, ctx=None):
        st = self.stats
        st["legacy_pairs"] += 1
        try:
            sel = ev_legacy(query, data)
        except Exception as e:
            self.fail(
                "legacy bad query",
                src,
                data,
                query,
                error=str(e),
                **(ctx or {}),
            )
            return
        if matched:
            st["legacy_positive"] += 1
            if not sel:
                self.fail(
                    "FALSE NEGATIVE (legacy yaraparse)",
                    src,
                    data,
                    query,
                    matched=sorted(matched),
                    **(ctx or {}),
                )

    def translated(self, tr, src):
        """Counts a translation; returns False if the translator failed."""
        if "error" in tr:
            self.fail("translator error", src, error=str(tr["error"])[:500])
            return False
        self.stats["sources"] += 1
        self.stats["sources_everything"] += tr["combined"] == "{}"
        return True

    def n_false_negatives(self):
        return sum(
            v for k, v in self.stats.items() if k.startswith("FALSE NEGATIVE")
        )

    def n_failures(self):
        return sum(
            v
            for k, v in self.stats.items()
            if k.startswith("FALSE NEGATIVE")
            or k in ("bad query", "text/IR mismatch", "matched rule missing")
            or k.startswith("legacy bad")
            or k == "translator error"
        )

    def print(self, show=20):
        print(
            f"== {self.label}: {json.dumps(dict(sorted(self.stats.items())))}"
        )
        for f in self.failures[:show]:
            print(f"--- {f['kind']}")
            for k, v in f.items():
                if k != "kind":
                    print(f"{k}: {v}")
        if len(self.failures) > show:
            print(f"... and {len(self.failures) - show} more")
