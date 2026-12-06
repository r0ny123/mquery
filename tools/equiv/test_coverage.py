"""The coverage harness has to fail on every way a missed match could hide.
These tests hand each check a broken input and require the complaint."""

import json
import os

import pytest

import agree
import coverage
import faults
import plant
from check import compile_yx, matching


def kinds(report):
    return sorted(report.kinds)


# ---- rule ids -------------------------------------------------------------


def test_declared_rules_skips_strings_comments_and_regexps():
    src = r"""
    // rule in_comment { condition: true }
    /* global rule in_block { condition: true } */
    private rule helper {
      meta: note = "rule in_meta { \" }"
      strings:
        $a = "} rule in_string {"
        $b = { 41 [2-4] ( 42 | 43 ) }
        $c = /rule\/ in_regex \{/
      condition: all of them and "x" matches /\} rule x \{/
    }
    global private rule both { condition: filesize \ 2 > 1 }
    rule last : tag1 tag2 { condition: helper }
    """
    assert coverage.declared_rules(src) == [
        ("helper", True, False),
        ("both", True, True),
        ("last", False, False),
    ]
    compile_yx(src)


def test_accept_keeps_what_yara_x_compiles():
    report = coverage.Coverage("t")
    units = [
        coverage.Unit("s", "good.yar", "rule a { condition: true }"),
        coverage.Unit("s", "bad.yar", "rule b { condition: nonsense }"),
        coverage.Unit(
            "s", "inc.yar", 'include "x.yar" rule c { condition: true }'
        ),
        coverage.Unit("s", "none.yar", "// rule gone { condition: true }"),
    ]
    kept, rejected, empty = coverage.accept(units, report)
    assert [u.rel for u in kept] == ["good.yar"]
    assert rejected == {"s": 2} and empty == {"s": 1}
    assert kept[0].public == ["s:good.yar:a"]
    assert not report.n_failures()


# ---- the scan ledger ------------------------------------------------------


def row(fid, hits=(), **kw):
    return {
        "file": fid,
        "status": "scanned",
        "hits": list(hits),
        "ruleset": "d1",
        **kw,
    }


def ledger_kinds(rows, expected=("a", "b"), rules=("r1", "r2")):
    report = coverage.Coverage("t")
    ok = coverage.check_ledger(
        rows, dict.fromkeys(expected), "d1", set(rules), report
    )
    return kinds(report), sorted(ok)


def test_ledger_with_one_outcome_per_file_passes():
    assert ledger_kinds([row("a", ["r1"]), row("b")]) == ([], ["a", "b"])


@pytest.mark.parametrize(
    "rows, kind",
    [
        ([row("a")], "file without a scan outcome"),
        ([row("a"), row("b"), row("a")], "two scan outcomes for one file"),
        (
            [row("a"), row("b"), row("zzz")],
            "scan outcome for a file nobody asked for",
        ),
        (
            [row("a"), row("b", ["r9"])],
            "scan outcome names an unknown rule or one twice",
        ),
        (
            [row("a"), row("b", ["r1", "r1"])],
            "scan outcome names an unknown rule or one twice",
        ),
        (
            [row("a"), row("b", ruleset="old")],
            "scan outcome from another rule list",
        ),
        ([row("a"), row("b", status="timeout")], "file not scanned"),
        ([row("a"), row("b", status="error")], "file not scanned"),
    ],
)
def test_ledger_problems_fail(rows, kind):
    found, _ = ledger_kinds(rows)
    assert kind in found


def test_scan_writes_one_line_per_file_and_resumes(tmp_path):
    units, _, _ = coverage.accept(
        [
            coverage.Unit(
                "s", "a.yar", 'rule a { strings: $a = "needle" condition: $a }'
            )
        ],
        coverage.Coverage("t"),
    )
    files = []
    for name, data in (
        ("hit", b"xx needle xx"),
        ("miss", b"hay"),
        ("empty", b""),
    ):
        (tmp_path / name).write_bytes(data)
        files.append((f"c/{name}", str(tmp_path / name)))
    ledger = str(tmp_path / "scan.jsonl")
    coverage.scan(files[:2], units, ledger, 1, 60, str(tmp_path))
    coverage.scan(files, units, ledger, 1, 60, str(tmp_path))
    rows = coverage.read_ledger(ledger)
    assert sorted((r["file"], r["hits"]) for r in rows) == [
        ("c/empty", []),
        ("c/hit", ["s:a.yar:a"]),
        ("c/miss", []),
    ]
    report = coverage.Coverage("t")
    digest = coverage.ruleset_digest(units)
    coverage.check_ledger(rows, dict(files), digest, {"s:a.yar:a"}, report)
    assert not report.n_failures()
    # a changed file is scanned again, not answered from the old line
    (tmp_path / "miss").write_bytes(b"now with a needle")
    coverage.scan(files, units, ledger, 1, 60, str(tmp_path))
    hits = {r["file"]: r["hits"] for r in coverage.read_ledger(ledger)}
    assert hits["c/miss"] == ["s:a.yar:a"] and len(hits) == 3


# ---- the index and the candidates -----------------------------------------


def index_kinds(
    listing, expected=("/a", "/b", "/c1", "/c2"), canaries=("/c1", "/c2")
):
    report = coverage.Coverage("t")
    coverage.check_index(listing, set(expected), set(canaries), report)
    return kinds(report)


def test_index_checks():
    good = {"d1": ["/a", "/c1"], "d2": ["/b", "/c2"]}
    assert index_kinds(good) == []
    assert index_kinds({"d1": ["/a", "/c1"], "d2": ["/b"]}) == [
        "dataset without a canary",
        "file missing from the index",
    ]
    assert "file missing from the index" in index_kinds(
        {"d1": ["/c1"], "d2": ["/b", "/c2"]}
    )
    assert "file indexed twice" in index_kinds(
        {"d1": ["/a", "/c1"], "d2": ["/a", "/b", "/c2"]}
    )
    assert "index holds a file nobody asked for" in index_kinds(
        {"d1": ["/a", "/c1", "/zzz"], "d2": ["/b", "/c2"]}
    )


def bits(n, members):
    b = coverage.Bits(n)
    for m in members:
        assert b.add(m)
    return b


def test_bits():
    b = bits(20, [0, 9, 19])
    assert [i for i in range(20) if i in b] == [0, 9, 19]
    assert b.count == 3 and not b.add(9) and b.count == 3


def test_a_match_outside_the_candidates_is_a_miss():
    answers = {
        "{aa}": (bits(8, [1, 2, 3]), None),
        "{bb}": (bits(8, [1, 3]), None),
        "{cc}": (bits(8, []), "ursadb failed: syntax error"),
    }
    report = coverage.Coverage("t")
    n = coverage.check_rule("r", {"good": "{aa}"}, [1, 2], answers.get, report)
    assert n == 2 and not report.n_failures()
    assert report.stats["good: positive pairs"] == 2

    queries = {"good": "{aa}", "short": "{bb}", "broken": "{cc}"}
    coverage.check_rule(
        "r", queries, [1, 2, 7], answers.get, report, canaries={7}
    )
    assert kinds(report) == [
        "MISS (short)",
        "canary not returned (good)",
        "canary not returned (short)",
        "query failed (broken)",
    ]
    miss = next(f for f in report.failures if f["kind"] == "MISS (short)")
    assert (miss["rule"], miss["file"], miss["query"]) == ("r", 2, "{bb}")
    assert report.n_failures() == 4


def test_every_canary_matches_its_own_rule_only():
    made = [coverage.canary(i) for i in range(4)]
    for i, (_, rule) in enumerate(made):
        rules = compile_yx(rule)
        hits = [j for j, (data, _) in enumerate(made) if matching(rules, data)]
        assert hits == [i]


def ended(status, error=None, finished=1):
    return dict(status=status, error=error, finished=finished)


DONE = faults.Case("c", "probe", "done")
CAPPED = faults.Case("c", "probe", "incomplete", "match limit")


@pytest.mark.parametrize(
    "case, job, found",
    [
        (DONE, ended("done"), {"a", "b"}),
        (CAPPED, ended("incomplete", "hit its match limit for $c"), {"a"}),
    ],
)
def test_a_fault_that_ends_as_its_case_says_passes(case, job, found):
    assert faults.verdict(case, job, found, {"a", "b"}, True) == []


@pytest.mark.parametrize(
    "case, job, found, injected, complaint",
    [
        (CAPPED, ended("done"), {"a"}, True, "done, short of 1"),
        (DONE, ended("processing", finished=None), {"a"}, True, "still"),
        (DONE, ended("cancelled"), {"a", "b"}, True, "ended cancelled"),
        (DONE, ended("incomplete", "x"), {"a", "b"}, True, "not done"),
        # The fault never fired: the search found everything.
        (CAPPED, ended("done"), {"a", "b"}, True, "not incomplete"),
        # It ended incomplete, but not because of the fault.
        (CAPPED, ended("incomplete", "timeout"), {"a"}, True, "does not say"),
        (CAPPED, ended("incomplete", None), {"a"}, True, "does not say"),
        (DONE, ended("done"), {"a", "b", "c"}, True, "YARA-X does not have"),
        (
            CAPPED,
            ended("incomplete", "match limit"),
            {"c"},
            True,
            "YARA-X does not have",
        ),
        (DONE, ended("done"), {"a", "b"}, False, "could not be injected"),
    ],
)
def test_a_fault_that_ends_wrong_fails(case, job, found, injected, complaint):
    problems = faults.verdict(case, job, found, {"a", "b"}, injected)
    assert any(complaint in p for p in problems), problems


# ---- planted positives ----------------------------------------------------


@pytest.mark.parametrize(
    "pattern",
    [
        '$a = "plain text"',
        '$a = "wide text" wide',
        '$a = "both" ascii wide nocase fullword',
        r'$a = "esc\x41\"q\\\n\t"',
        '$a = "xored value" xor(0x10-0x20)',
        '$a = "base sixty four" base64',
        '$a = "base sixty four!" base64wide',
        "{ 41 42 ?? 4? ?4 [2-4] ( 45 46 | 47 ) ~00 [3] 48 }",
        "$a = { 6a00 ff15???????? // call\n 8d8e04a2feff /* lea */ 770b }",
        r"$a = /ab+c[0-9]{2,4}(de|fg)\x41[^a-z]\d\w\s.z/",
        r"$a = /hel{2}o w[a-z]rld/ wide",
        r"$a = /Mixed.{2,8}Case/i nocase",
    ],
)
def test_an_instance_matches_its_pattern(pattern):
    data = plant.instance(pattern)
    text = pattern if pattern.lstrip().startswith("$") else "$a = " + pattern
    rules = compile_yx(f"rule r {{ strings: {text} condition: $a }}")
    assert matching(rules, b"\xff" + data + b"\xff") == {"r"}


def planted(src, name="r", patterns=(), helpers=()):
    return plant.build(
        name,
        compile_yx(src),
        list(patterns),
        list(helpers),
        seed=1,
        heads=plant.magics(src),
    )


def test_planted_files_at_all_three_places():
    src = 'rule r { strings: $a = "first one" $b = { 01 02 03 04 } condition: all of them }'
    built, _ = planted(src, patterns=['$a = "first one"', "{ 01 02 03 04 }"])
    assert sorted(built) == ["end", "short", "start"]
    assert built["start"].startswith(built["short"])
    assert built["end"].endswith(built["short"])
    assert len(built["short"]) < 64 < len(built["start"])
    rules = compile_yx(src)
    assert all(matching(rules, data) == {"r"} for data in built.values())


def test_planted_file_keeps_the_magic_at_offset_0():
    src = (
        'rule r { strings: $a = "payload" '
        "condition: uint16(0) == 0x5A4D and $a and filesize < 1KB }"
    )
    built, _ = planted(src, patterns=['$a = "payload"'])
    assert sorted(built) == ["end", "short", "start"]
    assert all(d.startswith(b"MZ") and len(d) < 1024 for d in built.values())


def test_planted_file_gets_the_magic_the_rule_asks_for():
    src = (
        'rule r { strings: $a = "macro" condition: $a and '
        "(uint32be(0) == 0xd0cf11e0 or uint16(0) == 0x4b50) }"
    )
    assert plant.magics(src) == [b"\xd0\xcf\x11\xe0", b"PK"]
    built, _ = planted(src, patterns=['$a = "macro"'])
    assert sorted(built) == ["end", "short", "start"]
    assert built["end"].startswith(b"\xd0\xcf\x11\xe0")


def test_planted_file_for_an_entry_point_rule():
    src = (
        'import "pe" rule r { strings: $a = { 60 E8 ?? ?? 00 00 5D } '
        "condition: $a at pe.entry_point }"
    )
    built, _ = planted(src, patterns=["{ 60 E8 ?? ?? 00 00 5D }"])
    assert sorted(built) == ["end", "short", "start"]
    assert built["end"].endswith(built["short"][0x200:])


def test_planted_file_for_a_driver_rule():
    src = (
        'rule r { strings: $a = "some.pdb" condition: $a and '
        "int16(uint32(0x3C) + 0x5c) == 0x0001 and "
        "int16(uint32(0x3C) + 0x18) == 0x020b }"
    )
    built, _ = planted(src, patterns=['$a = "some.pdb"'])
    assert sorted(built) == ["end", "short", "start"]


def test_planted_file_for_a_count_and_a_global_rule():
    src = (
        'global rule g { strings: $g = "global marker" condition: $g } '
        'rule r { strings: $a = "counted" condition: #a >= 3 }'
    )
    built, _ = planted(
        src, patterns=['$a = "counted"'], helpers=['$g = "global marker"']
    )
    assert built["short"].count(b"counted") == 3
    assert b"global marker" in built["short"]
    src = 'rule r { strings: $a = "counted" condition: #a >= 3 }'
    built, _ = planted(src, patterns=['$a = "counted"'])
    assert built["short"].count(b"counted") == 3


def test_a_rule_nothing_can_be_built_for_says_so():
    src = 'rule r { strings: $a = "x" condition: $a and filesize > 100MB }'
    built, note = planted(src, patterns=['$a = "x"'])
    assert built == {} and "matched none of" in note
    src = 'import "hash" rule r { condition: hash.md5(0, filesize) == "00" }'
    built, note = planted(src)
    assert built == {} and "matched none of" in note
    built, note = planted(
        'rule r { strings: $a = "ok" $b = "never" condition: $a and not $b }',
        patterns=['$a = "ok"', "$b = oops"],
    )
    assert "short" in built


# ---- things a review found ------------------------------------------------


def test_a_rule_that_counts_past_a_million_matches_is_a_positive(tmp_path):
    # YARA-X stops counting a string at a million matches unless told not
    # to, and the rule then does not match: a positive nobody checks.
    src = 'rule many { strings: $a = "abab" condition: #a > 1050000 }'
    units, _, _ = coverage.accept(
        [coverage.Unit("s", "many.yar", src)], coverage.Coverage("t")
    )
    data = b"ab" * 1_100_000
    (tmp_path / "dense").write_bytes(data)
    ledger = str(tmp_path / "scan.jsonl")
    files = [("c/dense", str(tmp_path / "dense"))]
    coverage.scan(files, units, ledger, 1, 120, str(tmp_path))
    assert coverage.read_ledger(ledger)[0]["hits"] == ["s:many.yar:many"]
    assert matching(compile_yx(src), data) == {"many"}


def test_a_rewrite_that_keeps_size_and_time_is_scanned_again(tmp_path):
    units, _, _ = coverage.accept(
        [
            coverage.Unit(
                "s", "a.yar", 'rule a { strings: $a = "needle" condition: $a }'
            )
        ],
        coverage.Coverage("t"),
    )
    path = tmp_path / "f"
    path.write_bytes(b"a needle here")
    files = [("c/f", str(path))]
    ledger = str(tmp_path / "scan.jsonl")
    coverage.scan(files, units, ledger, 1, 60, str(tmp_path))
    row = coverage.read_ledger(ledger)[0]
    assert row["hits"] and coverage.unchanged(str(path), row)
    st = path.stat()
    path.write_bytes(b"a noodle here")
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert path.stat().st_mtime_ns == row["mtime_ns"]
    assert not coverage.unchanged(str(path), row)
    coverage.scan(files, units, ledger, 1, 60, str(tmp_path))
    assert [r["hits"] for r in coverage.read_ledger(ledger)] == [[]]


class FakeBackend:
    name = "fake"

    def __init__(self, rules):
        self.rules = rules

    def translate_many(self, sources):
        return [
            {"combined": "{aa}", "combined_ir": "all", "rules": self.rules}
            for _ in sources
        ]


def fake_rule(name, private=False, glob=False):
    return {
        "rule": name,
        "query": "{bb}",
        "private": private,
        "global": glob,
        "patterns": [],
    }


TWO = "private rule p { condition: true } rule a { condition: p }"


def test_translator_and_harness_must_agree_on_private_and_global():
    report = coverage.Coverage("t")
    units, _, _ = coverage.accept([coverage.Unit("s", "f.yar", TWO)], report)
    good = FakeBackend([fake_rule("p", private=True), fake_rule("a")])
    queries, _ = coverage.translate(units, good, None, report)
    assert list(queries) == ["s:f.yar:a"] and not report.n_failures()

    for rules in (
        [fake_rule("p"), fake_rule("a")],
        [fake_rule("p", private=True), fake_rule("a", glob=True)],
    ):
        report = coverage.Coverage("t")
        queries, _ = coverage.translate(
            units, FakeBackend(rules), None, report
        )
        assert kinds(report) == [
            "translator and harness disagree on private or global"
        ]
        assert not queries


def test_a_rule_may_be_called_like_the_probe():
    report = coverage.Coverage("t")
    src = "rule coverage_probe { condition: true }"
    units, _, _ = coverage.accept([coverage.Unit("s", "f.yar", src)], report)
    assert units[0].public == ["s:f.yar:coverage_probe"]
    assert not report.n_failures()


class FakeLegacy:
    """yaraparse that cannot take a file apart, and its fallback."""

    class yp:
        @staticmethod
        def parse_yara(src):
            raise ValueError("no")

    @staticmethod
    def query(src):
        return "{}"


def test_yaraparse_fallback_is_checked_and_counted():
    report = coverage.Coverage("t")
    units, _, _ = coverage.accept([coverage.Unit("s", "f.yar", TWO)], report)
    backend = FakeBackend([fake_rule("p", private=True), fake_rule("a")])
    queries, _ = coverage.translate(units, backend, FakeLegacy(), report)
    assert queries["s:f.yar:a"]["yaraparse rule"] == "{}"
    assert queries["s:f.yar:a"]["yaraparse combined"] == "{}"
    assert report.stats[coverage.NO_RULE_QUERIES] == 1


def test_every_file_query_in_brackets():
    assert coverage.every_file("{}") and coverage.every_file("(({}))")
    assert not coverage.every_file("({} & {aabbcc})")


SIZED = 'rule r { strings: $a = "x" condition: $a or filesize < 5 }'
PLAIN = 'rule r { strings: $a = "x" condition: $a }'


def test_a_planted_bug_must_show_up_as_its_own_misses():
    miss = {"MISS (yx2ursa rule)", "MISS (yx2ursa combined)"}
    assert coverage.mutation_verdict("size", miss, [SIZED, SIZED]) is None
    assert coverage.mutation_verdict("size", set(), []) == "no misses"
    assert "do not use `filesize`" in coverage.mutation_verdict(
        "size", miss, [SIZED, PLAIN]
    )
    assert "other problems" in coverage.mutation_verdict(
        "size", miss | {"MISS (yaraparse rule)"}, [SIZED]
    )
    assert "other problems" in coverage.mutation_verdict(
        "size", miss | {"file not scanned"}, [SIZED]
    )
    assert "no known mark" in coverage.mutation_verdict("typo", miss, [SIZED])


class Locked:
    """A client whose iterator never comes free."""

    def query(self, query, dataset=None):
        return {"iterator": "it", "file_count": 3}

    def pop(self, iterator, count, timeout_ms=0):
        class Pop:
            was_locked = True

        return Pop()


def test_a_locked_iterator_is_an_error_after_a_while(monkeypatch):
    monkeypatch.setattr(coverage, "LOCK_PATIENCE", 0.2)
    ursa = coverage.Ursadb.__new__(coverage.Ursadb)
    ursa.client = Locked()
    paths, error = ursa.candidates("{aa}", ["d1"])
    assert paths == [] and "stayed locked" in error


def test_a_daemon_that_keeps_dying_is_given_up_on(tmp_path):
    pytest.importorskip("zmq")
    build = tmp_path / "build"
    build.mkdir()
    (build / "ursadb_new").write_text("#!/bin/sh\nexit 0\n")
    (build / "ursadb").write_text("#!/bin/sh\necho started $2\nexit 3\n")
    for f in build.iterdir():
        f.chmod(0o755)
    with pytest.raises(RuntimeError, match="exit 3"):
        coverage.Ursadb(str(build), str(tmp_path))
    log = (tmp_path / "ursadb.log").read_text()
    assert len(set(log.split())) > 2  # more than one port was tried


def test_a_ledger_from_an_older_scanner_is_not_reused(tmp_path, monkeypatch):
    src = 'rule a { strings: $a = "needle" condition: $a }'
    units, _, _ = coverage.accept(
        [coverage.Unit("s", "a.yar", src)], coverage.Coverage("t")
    )
    (tmp_path / "f").write_bytes(b"a needle here")
    files = [("c/f", str(tmp_path / "f"))]
    ledger = str(tmp_path / "scan.jsonl")
    monkeypatch.setattr(
        coverage, "LEDGER_VERSION", coverage.LEDGER_VERSION - 1
    )
    old = coverage.ruleset_digest(units)
    coverage.scan(files, units, ledger, 1, 60, str(tmp_path))
    # what the older scanner had to say, right or wrong
    row = coverage.read_ledger(ledger)[0]
    row["hits"] = []
    with open(ledger, "w") as fh:
        fh.write(json.dumps(row) + "\n")
    coverage.scan(files, units, ledger, 1, 60, str(tmp_path))
    assert coverage.read_ledger(ledger)[0]["hits"] == []  # same version

    monkeypatch.undo()
    assert coverage.ruleset_digest(units) != old
    coverage.scan(files, units, ledger, 1, 60, str(tmp_path))
    rows = coverage.read_ledger(ledger)
    assert [r["hits"] for r in rows] == [["s:a.yar:a"]]
    assert rows[0]["ruleset"] == coverage.ruleset_digest(units)


def test_rule_texts_keep_siblings_apart():
    src = (
        "rule sized { condition: filesize < 5 }\n"
        '// filesize\nprivate rule plain { strings: $a = "x" condition: $a }\n'
        "rule last { condition: plain }"
    )
    texts = coverage.rule_texts(src)
    assert list(texts) == ["sized", "plain", "last"]
    assert "filesize" in texts["sized"] and "filesize" not in texts["plain"]
    assert texts["last"].endswith("condition: plain }")
    # a miss on the plain rule is not the size bug, whatever its sibling
    miss = {"MISS (yx2ursa rule)"}
    assert coverage.mutation_verdict("size", miss, [texts["sized"]]) is None
    assert coverage.mutation_verdict("size", miss, [texts["plain"]])


class Slow:
    """A client whose pop never answers in the time it is given."""

    def __init__(self):
        self.given = []

    def query(self, query, dataset=None):
        return {"iterator": "it", "file_count": 3}

    def pop(self, iterator, count, timeout_ms=300_000):
        self.given.append(timeout_ms)

        class Again(Exception):
            pass

        raise Again("Resource temporarily unavailable")


def test_one_slow_pop_counts_against_the_patience(monkeypatch):
    monkeypatch.setattr(coverage, "LOCK_PATIENCE", 2)
    ursa = coverage.Ursadb.__new__(coverage.Ursadb)
    ursa.client = Slow()
    paths, error = ursa.candidates("{aa}", ["d1"])
    assert paths == [] and "pop on dataset d1 failed" in error
    assert len(ursa.client.given) == 1 and 0 < ursa.client.given[0] <= 2000


def test_file_names_that_are_not_utf8_can_be_sampled(tmp_path):
    for i in range(4):
        (tmp_path / os.fsdecode(b"f\xff%d" % i)).write_bytes(b"x")
    assert len(coverage._corpus_files("c", str(tmp_path), 2, 1)) == 2


def test_rules_are_renamed_apart_with_their_references():
    source = (
        'private rule p { strings: $p = "p" condition: $p and #p > 0 }\n'
        "rule r { strings: $a = /p\\rr/ condition: p and $a }"
    )
    renamed = agree.rename(source, 7)
    assert agree.rule_names(renamed) == ["p_7", "r_7"]
    assert "$p and #p > 0" in renamed and "/p\\rr/" in renamed
    assert "condition: p_7 and $a" in renamed
    compile_yx(renamed + "\n" + agree.rename(source, 8))


def test_renaming_leaves_comments_strings_and_regexes_alone():
    source = (
        "// rule p is private\n"
        'private rule p { meta: d = "rule q \\" p" strings: $a = "p"\n'
        'condition: $a or "p" matches /p\\/rule p/ } /* p */\n'
        "rule r { condition: p }"
    )
    renamed = agree.rename(source, 7)
    assert agree.rule_names(renamed) == ["p_7", "r_7"]
    assert renamed == source.replace("rule p {", "rule p_7 {").replace(
        "rule r { condition: p }", "rule r_7 { condition: p_7 }"
    )
    compile_yx(renamed)
