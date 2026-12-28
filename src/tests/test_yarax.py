"""The YARA-X engine layer: every way a scan can end has its own outcome."""

import errno
import gzip
import os
import resource
import time
from hashlib import sha256
from types import SimpleNamespace

import pytest
import yara_x
import zstandard
from sqlmodel import Session

from .. import admission, reuse, scanworker, sweep
from ..config import app_config
from ..lib import filerecord, samples, yarax
from ..lib.yarax import ERROR, INCOMPLETE, MATCH, NO_MATCH, TIMEOUT
from ..models.job import Job
from ..plugins import PluginManager

RULES = """
rule has_marker { strings: $a = "MARKER_ABC" condition: $a }
rule is_empty { condition: filesize == 0 }
"""

# 1.1M overlapping hits in a 2.2 MB buffer: more than the engine's default
# cap of 1,000,000 matches per pattern.
DENSE = b"ab" * 1_100_000
DENSE_RULES = """
private rule many_private { strings: $a = "abab" condition: #a > 1050000 }
rule many { strings: $a = "abab" condition: #a > 1050000 }
rule many_through_private { condition: many_private }
rule not_many { strings: $a = "abab" condition: not (#a > 1050000) }
"""


def scanner_for(source, **kwargs):
    options = kwargs.pop("options", yarax.Options())
    rules = yarax.compile_rules(source, options).rules
    return yarax.FileScanner(rules, options, **kwargs)


class FakeResults:
    matching_rules = ()


class FakeScanner:
    """Stands in for yara_x.Scanner and writes down what it is told."""

    def __init__(self, fail=None):
        self.calls = []
        self.fail = fail

    def set_timeout(self, seconds):
        self.calls.append(("timeout", seconds))

    def max_matches_per_pattern(self, cap):
        self.calls.append(("cap", cap))

    def fast_scan_keep_first(self, on):
        self.calls.append(("keep_first", on))

    def keep_module_outputs(self, on):
        self.calls.append(("keep_outputs", on))

    def set_global(self, name, value):
        self.calls.append(("global", name, value))

    def scan(self, data):
        self.calls.append(("scan", len(data)))
        if self.fail is not None:
            raise self.fail
        return FakeResults()


def fake_scanner(fail=None, **kwargs):
    made = []

    def factory(rules):
        made.append(FakeScanner(fail))
        return made[-1]

    return yarax.FileScanner(None, scanner_factory=factory, **kwargs), made


# Submission: strict compile


def test_good_rule_compiles():
    rules = yarax.compile_rules(RULES).rules
    assert yarax.FileScanner(rules).scan(b"xx MARKER_ABC xx").rules == (
        "has_marker",
    )


@pytest.mark.parametrize(
    "source, code",
    [
        ('include "other.yar"\nrule a { condition: true }', "E044"),
        ("rule a { strings: $a = {00} condition: $a }", "E018"),
        ("rule a { strings: $a = /\\Rfoo{}/ condition: $a }", "E014"),
        ("rule a { condition: no_such_thing }", "E009"),
        ("rule a { condition: ", "E001"),
    ],
)
def test_bad_rules_are_rejected_at_compile(source, code):
    with pytest.raises(yarax.RuleRejected) as rejected:
        yarax.compile_rules(source)
    assert code in str(rejected.value)
    assert rejected.value.errors


def test_legacy_regex_is_an_explicit_option():
    source = "rule a { strings: $a = /\\Rfoo{}/ condition: $a }"
    with pytest.raises(yarax.RuleRejected):
        yarax.compile_rules(source)
    relaxed = yarax.Options(legacy_regex=True)
    assert yarax.compile_rules(source, relaxed).rules is not None
    assert yarax.Options.from_key(relaxed.key()) == relaxed


def test_externals_have_to_be_declared():
    source = 'rule exe { condition: extension == ".exe" }'
    with pytest.raises(yarax.RuleRejected):
        yarax.compile_rules(source)
    yarax.compile_rules(source, yarax.Options(externals=("extension",)))
    with pytest.raises(ValueError):
        yarax.parse_externals("extension, owner")
    assert yarax.parse_externals(" filename,extension ") == (
        "extension",
        "filename",
    )


def test_the_compiled_identity_ignores_metadata_only():
    """Words in comments and literals are not section headers, and
    anything besides the meta sections changes the identity."""
    source = (
        'rule a : t { meta: k = "s\\"trings: x" n = -1 // condition:\n'
        "  strings: $r = /meta: a/ $h = { 41 /* strings: */ 42 }"
        " condition: $r and $h }"
        ' rule b { meta: d = "/*" condition: a }'
    )
    assert yarax.without_meta(source) == (
        "rule a : t { strings: $r = /meta: a/ $h = { 41 /* strings: */ 42 }"
        " condition: $r and $h } rule b { condition: a }"
    )
    assert yarax.without_meta('rule a { condition: "meta" }') is None

    def identity(text):
        return yarax.compile_rules(text).sha256

    plain = identity(source)
    assert identity(source.replace("n = -1", 'n = 2 m = "x"')) == plain
    assert identity(source.replace('"/*"', "true")) == plain
    for edit in (
        ("meta: a/", "meta: b/"),
        (": t {", ": u {"),
        ("41 /*", "40 /*"),
        ("condition: a", "condition: not a"),
        ("rule b", "rule c"),
    ):
        assert identity(source.replace(*edit)) != plain


@pytest.mark.parametrize(
    "meta",
    [
        'k = "a" k = "b\\q"',
        "for = 1",
        "k = 01x",
        "k = 99999999999999999999",
        'k = "a" "b"',
        "k = truest",
        "k = truex = 1",
        "k = 1 meta: j = 2",
        'k = 1 strings: $a = "xyzw" meta: j = 2',
        "\x0ck = 1",
        "k = 1\u2028",
        "",
    ],
)
def test_a_mistake_in_the_metadata_is_still_an_error(meta):
    """The compile leaves out metadata only where it is surely valid."""
    with pytest.raises(yarax.RuleRejected) as rejected:
        yarax.compile_rules("rule a { meta: %s condition: true }" % meta)
    assert rejected.value.errors


def test_a_literal_without_an_end_does_not_hold_up_the_error():
    source = 'rule a { condition: true }\n"' + '\\"' * 50_000
    started = time.perf_counter()
    assert yarax.without_meta(source, simple=True) is None
    assert time.perf_counter() - started < 1


def test_what_yarax_says_of_a_rule_with_metadata_is_about_its_source():
    source = 'rule a { meta: k = "v" n = -1 b = true condition: %s }'
    assert yarax.without_meta(source, simple=True)
    with pytest.raises(yarax.RuleRejected) as rejected:
        yarax.compile_rules(source % "nothing")
    [error] = rejected.value.diagnostics()["errors"]
    assert error["start"] == source.index("%s")
    loop = "for all i in (0..filesize) : (uint8(i) == 0)"
    [slow] = yarax.compile_rules(source % loop).slow
    assert (source % loop)[slow["start"] :].startswith("(0..filesize)")


def test_isolated_compile_gives_the_same_artifact_or_the_same_error():
    here = yarax.compile_rules(RULES)
    there = yarax.compile_isolated(RULES)
    assert there.sha256 == here.sha256 and there.blob == here.blob
    assert there.rules is None
    with pytest.raises(yarax.RuleRejected) as rejected:
        yarax.compile_isolated("rule a { condition: no_such_thing }")
    assert "E009" in str(rejected.value) and rejected.value.errors
    relaxed = yarax.Options(legacy_regex=True, externals=("extension",))
    source = 'rule a { condition: extension == ".exe" }'
    assert yarax.compile_isolated(source, relaxed).blob


# Reading: one pass, verified length


def test_read_returns_the_whole_file(tmp_path):
    path = tmp_path / "f"
    path.write_bytes(b"x" * 100_000)
    assert yarax.read_file(str(path)) == b"x" * 100_000


def test_empty_file_is_read_and_scanned(tmp_path):
    path = tmp_path / "empty"
    path.write_bytes(b"")
    data = yarax.read_file(str(path))
    assert data == b""
    outcome = scanner_for(RULES).scan(data)
    assert (outcome.kind, outcome.rules) == (MATCH, ("is_empty",))


def failed_read(*args, **kwargs):
    with pytest.raises(yarax.ReadFailed) as failed:
        yarax.read_file(*args, **kwargs)
    return failed.value.outcome


def test_short_read_is_an_error_not_a_small_file(tmp_path, monkeypatch):
    path = tmp_path / "f"
    path.write_bytes(b"MARKER_ABC" * 10)
    monkeypatch.setattr(yarax, "_read_all", lambda fd: b"MARK")
    outcome = failed_read(str(path))
    assert (outcome.kind, outcome.reason) == (ERROR, "short_read")
    # The worst case: the read comes back with nothing at all.
    monkeypatch.setattr(yarax, "_read_all", lambda fd: b"")
    assert failed_read(str(path)).reason == "short_read"


def test_file_growing_under_the_read_is_an_error(tmp_path, monkeypatch):
    path = tmp_path / "f"
    path.write_bytes(b"abc")
    monkeypatch.setattr(yarax, "_read_all", lambda fd: b"abcdef")
    outcome = failed_read(str(path))
    assert (outcome.kind, outcome.reason) == (ERROR, "changed_while_reading")


def test_read_errors_are_errors(tmp_path, monkeypatch):
    assert failed_read(str(tmp_path / "nope")) == yarax.Outcome(
        ERROR, "missing_file"
    )
    assert failed_read(str(tmp_path)).reason == "not_a_regular_file"
    path = tmp_path / "f"
    path.write_bytes(b"abc")

    def broken(fd):
        raise OSError(5, "I/O error")

    monkeypatch.setattr(yarax, "_read_all", broken)
    outcome = failed_read(str(path))
    assert (outcome.kind, outcome.reason) == (ERROR, "read_failed:5")


def test_fifo_is_refused_without_waiting_for_a_writer(tmp_path):
    path = tmp_path / "pipe"
    os.mkfifo(path)
    assert failed_read(str(path)).reason == "not_a_regular_file"


def test_file_replaced_under_the_read_is_an_error(tmp_path, monkeypatch):
    path = tmp_path / "f"
    path.write_bytes(b"abc")
    real = yarax._read_all

    def swap_then_read(fd):
        # Same size, and the mtime put back: only ctime gives it away.
        before = os.stat(path)
        data = real(fd)
        with open(path, "r+b") as handle:
            handle.write(b"xyz")
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        return data

    monkeypatch.setattr(yarax, "_read_all", swap_then_read)
    assert failed_read(str(path)).reason == "changed_while_reading"


def test_pinned_size_and_size_budget(tmp_path):
    path = tmp_path / "f"
    path.write_bytes(b"abcdef")
    assert yarax.read_file(str(path), expected_size=6) == b"abcdef"
    assert failed_read(str(path), expected_size=7).reason == "size_mismatch"
    outcome = failed_read(str(path), max_size=5)
    assert (outcome.kind, outcome.reason) == (INCOMPLETE, "size_budget")
    assert yarax.read_file(str(path), max_size=6) == b"abcdef"


# The sample store: stored samples read as the bytes they hold

SIZES = """
rule pattern { strings: $a = "MARKER_ABC" condition: $a }
rule size_0 { condition: filesize == 0 }
rule size_1 { condition: filesize == 1 }
rule size_big { condition: filesize == 300010 }
"""

FIXTURES = {
    "empty": b"",
    "one_byte": b"M",
    "big": bytes(range(256)) * 1000 + b"MARKER_ABC" + b"\0" * 44_000,
}


def frames(data, cuts=()):
    """`data` stored as zstd frames, one per piece between `cuts`."""
    bounds = [0, *cuts, len(data)]
    compressor = zstandard.ZstdCompressor(level=3, write_checksum=True)
    return b"".join(
        compressor.compress(data[a:b])
        for a, b in zip(bounds, bounds[1:], strict=False)
    )


@pytest.mark.parametrize("name", [*FIXTURES, "multi_frame"])
def test_stored_sample_scans_like_the_raw_file(tmp_path, name):
    data = FIXTURES.get(name, FIXTURES["big"])
    cuts = (1000, 260_000) if name == "multi_frame" else ()
    raw, stored = tmp_path / name, tmp_path / f"{name}.zst"
    raw.write_bytes(data)
    stored.write_bytes(frames(data, cuts))
    assert yarax.read_file(str(stored), stored=True) == data
    # The engine's own filesize on the raw bytes is the one to keep.
    engine = yara_x.compile(SIZES).scan(raw.read_bytes())
    scanner = scanner_for(SIZES)
    outcome = scanner.scan(yarax.read_file(str(stored), stored=True))
    assert outcome == scanner.scan(yarax.read_file(str(raw)))
    assert outcome.rules == tuple(r.identifier for r in engine.matching_rules)
    assert outcome.size == len(data)


def huge_claim():
    """A frame whose header claims 5 GiB of content, then one raw byte."""
    header = b"\x28\xb5\x2f\xfd\xe4" + (5 << 30).to_bytes(8, "little")
    return header + b"\x09\x00\x00x"


@pytest.mark.parametrize(
    "blob",
    [
        b"",
        frames(FIXTURES["big"])[:-9],
        frames(FIXTURES["big"], (1000,))[:-5],
        frames(FIXTURES["big"])[:-1] + b"?",
        zstandard.ZstdCompressor(level=3).compress(FIXTURES["big"]),
        b"MARKER_ABC",
        huge_claim(),
    ],
    ids=[
        "empty",
        "truncated",
        "multi_truncated",
        "checksum",
        "unchecked",
        "raw",
        "huge",
    ],
)
def test_damaged_stored_sample_is_an_error(tmp_path, blob):
    path = tmp_path / "f"
    path.write_bytes(blob)
    outcome = failed_read(str(path), stored=True)
    assert (outcome.kind, outcome.reason) == (ERROR, "damaged_sample")


@pytest.mark.parametrize("sized", [True, False])
def test_stored_sample_size_budget_counts_decoded_bytes(tmp_path, sized):
    compressor = zstandard.ZstdCompressor(
        level=3, write_checksum=True, write_content_size=sized
    )
    path = tmp_path / "f"
    path.write_bytes(compressor.compress(bytes(1 << 20)))
    assert len(yarax.read_file(str(path), max_size=1 << 20, stored=True))
    outcome = failed_read(str(path), max_size=(1 << 20) - 1, stored=True)
    assert (outcome.kind, outcome.reason) == (INCOMPLETE, "size_budget")
    path.write_bytes(huge_claim())
    outcome = failed_read(str(path), max_size=1 << 30, stored=True)
    assert (outcome.kind, outcome.reason) == (INCOMPLETE, "size_budget")


def test_stored_sample_bomb_stops_early(tmp_path):
    # 256 MiB of zeros in a few KiB, without a size in the header.
    path = tmp_path / "f"
    compressor = zstandard.ZstdCompressor(
        level=3, write_checksum=True, write_content_size=False
    )
    path.write_bytes(compressor.compress(bytes(256 << 20)))
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    outcome = failed_read(str(path), max_size=1 << 20, stored=True)
    assert (outcome.kind, outcome.reason) == (INCOMPLETE, "size_budget")
    grown = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before
    assert grown < 128 << 10  # KiB


def test_raw_zstd_file_is_read_as_it_is(tmp_path):
    path = tmp_path / "archive.zst"
    path.write_bytes(frames(b"MARKER_ABC"))
    assert yarax.read_file(str(path)) == path.read_bytes()


CORPUS, CORPUS_RULES = (
    os.environ.get("MQUERY_TEST_CORPUS"),
    os.environ.get("MQUERY_TEST_CORPUS_RULES"),
)


@pytest.mark.skipif(
    not (CORPUS and CORPUS_RULES),
    reason="MQUERY_TEST_CORPUS and MQUERY_TEST_CORPUS_RULES name no corpus",
)
def test_corpus_scans_the_same_from_the_store(tmp_path):
    """Every rule and pattern match of every file, raw and stored. Up to
    MQUERY_TEST_CORPUS_FILES files (default 1500), read as bytes only."""
    assert CORPUS and CORPUS_RULES
    limit = int(os.environ.get("MQUERY_TEST_CORPUS_FILES", "1500"))
    paths = sorted(
        os.path.join(root, name)
        for root, _, names in os.walk(CORPUS)
        for name in names
    )[:limit]
    with open(CORPUS_RULES) as handle:
        rules = yara_x.compile(handle.read())

    def matches(data):
        return [
            (
                r.namespace,
                r.identifier,
                [
                    (p.identifier, [(m.offset, m.length) for m in p.matches])
                    for p in r.patterns
                ],
            )
            for r in yara_x.Scanner(rules).scan(data).matching_rules
        ]

    with samples.PackWriter(str(tmp_path)) as writer:
        for path in paths:
            data = yarax.read_file(path)
            name = samples.store_filename(sha256(data).hexdigest(), path)
            stored = writer.append(samples.encode(data), name)
            writer.sync()
            decoded = yarax.read_file(stored, stored=True)
            assert matches(decoded) == matches(data), path


# Scanning: outcome mapping


def test_match_and_no_match():
    scanner = scanner_for(RULES)
    hit = scanner.scan(b"..MARKER_ABC..")
    assert (hit.kind, hit.rules, hit.size) == (MATCH, ("has_marker",), 14)
    assert set(hit.context["has_marker"]["$a"]) == {
        "before",
        "matching",
        "after",
        "offset",
    }
    assert hit.context["has_marker"]["$a"]["offset"] == "2"
    miss = scanner.scan(b"nothing here")
    assert (miss.kind, miss.rules, miss.size) == (NO_MATCH, (), 12)
    assert scanner.scanners_built == 1


@pytest.mark.parametrize(
    "pattern",
    ['"AB" nocase', '"ab" xor', '"ab" ascii wide', "/a.{4}late|ab/"],
)
def test_a_context_shows_the_first_match_in_the_file(pattern):
    # The regular expression's first match is found after the one inside it.
    data = b"..a_ab_late AB `c a\0b\0 ab"
    rules = yarax.compile_rules(
        "rule r { strings: $a = %s condition: $a }" % pattern
    ).rules
    every_match = yara_x.Scanner(rules).scan(data).matching_rules
    outcome = yarax.FileScanner(rules).scan(data)
    assert outcome.context == yarax.match_context(data, every_match)


@pytest.mark.parametrize(
    "pattern, data",
    [
        # A repetition that can start at different offsets, before another.
        ("/baa{3,}(a.){3,20}cd/", b"baaaaaaaaaaxaxcd"),
        # The first piece can also match what comes after the gap.
        (r'/cmd[^"]+.*\.exe/s', b"cmd /c start foo.exe x"),
        ("/foo[a-z]+.{0,300}bar/s", b"foozzbarzz"),
        ("{ 61 ( 62 63 | 62 ) [0-300] 63 64 }", b"abcd"),
    ],
)
def test_no_match_is_missed(pattern, data):
    scanner = scanner_for(
        "rule r { strings: $a = %s condition: $a }" % pattern
    )
    assert scanner.scan(data).kind == MATCH


def test_matches_start_where_the_repetition_can():
    scanner = scanner_for(
        "rule r { strings: $a = /(abc.){2,3}x/ condition: #a == 2 and @a[1] == 4 }"
    )
    assert scanner.scan(b"abc1abc2abc3abc4x").kind == MATCH


def test_pieces_with_many_possible_ends_do_not_time_out():
    scanner = scanner_for(
        r'rule r { strings: $a = /cmd[^"]+.{0,300}\.exe/s condition: #a == 3000 }',
        timeout=10,
    )
    assert scanner.scan(b"cmd /c start foo.exe " * 3000).kind == MATCH


def test_engine_timeout_is_a_timeout():
    scanner, made = fake_scanner(fail=yara_x.TimeoutError("timeout"))
    outcome = scanner.scan(b"abc")
    assert (outcome.kind, outcome.reason) == (TIMEOUT, "engine")
    # The scanner that timed out is not used again.
    scanner.scan(b"abc")
    assert len(made) == 2


def test_real_engine_timeout():
    scanner = scanner_for(
        "rule slow { condition: for all i in (0..filesize - 1) : "
        "( for all j in (0..filesize - 1) : ( uint8(i) == uint8(j) ) ) }",
        timeout=1,
    )
    outcome = scanner.scan(bytes(1 << 20))
    assert (outcome.kind, outcome.reason) == (TIMEOUT, "engine")
    assert scanner.scan(b"a").kind == MATCH


def test_scan_error_is_an_error():
    scanner, made = fake_scanner(fail=yara_x.ScanError("bad module output"))
    outcome = scanner.scan(b"abc")
    assert outcome.kind == ERROR
    assert outcome.reason == "scan_error:bad module output"
    scanner.scan(b"abc")
    assert len(made) == 2


@pytest.mark.parametrize(
    "exc, reason",
    [
        (MemoryError(), "memory_limit"),
        (RuntimeError("?"), "unexpected:RuntimeError"),
    ],
)
def test_other_failures_are_errors(exc, reason):
    scanner, _ = fake_scanner(fail=exc)
    outcome = scanner.scan(b"abc")
    assert (outcome.kind, outcome.reason) == (ERROR, reason)


def test_binding_panic_is_an_error_but_ctrl_c_is_not():
    # pyo3 raises a Rust panic as a BaseException subclass.
    PanicException = type("PanicException", (BaseException,), {})
    scanner, made = fake_scanner(fail=PanicException("boom"))
    outcome = scanner.scan(b"abc")
    assert (outcome.kind, outcome.reason) == (ERROR, "engine_panic")
    scanner.scan(b"abc")
    assert len(made) == 2

    scanner, _ = fake_scanner(fail=KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        scanner.scan(b"abc")


def test_failure_during_match_context_costs_only_the_context(monkeypatch):
    def broken(*args):
        raise ValueError()

    monkeypatch.setattr(yarax, "match_context", broken)
    outcome = scanner_for(RULES).scan(b"MARKER_ABC")
    assert (outcome.kind, outcome.rules, outcome.context) == (
        MATCH,
        ("has_marker",),
        {},
    )


def test_result_after_the_deadline_is_a_timeout():
    now = [100.0]
    scanner = scanner_for(RULES, clock=lambda: now[0])
    assert scanner.scan(b"MARKER_ABC", deadline=101.0).kind == MATCH
    now[0] = 102.0
    late = scanner.scan(b"MARKER_ABC", deadline=101.0)
    assert (late.kind, late.reason, late.rules) == (
        TIMEOUT,
        "deadline:scan",
        (),
    )


# Scanner state: nothing carries over


def test_every_scan_sets_timeout_cap_and_all_globals():
    options = yarax.Options(externals=("extension", "filename"))
    made = []

    def factory(rules):
        made.append(FakeScanner())
        return made[-1]

    scanner = yarax.FileScanner(
        None, options, timeout=7, scanner_factory=factory
    )
    scanner.scan(b"12345", {"extension": ".exe", "filename": "a.exe"})
    scanner.scan(b"1", {"extension": "", "filename": "b"})
    assert len(made) == 1
    assert made[0].calls == [
        ("keep_first", True),
        ("keep_outputs", False),
        ("timeout", 7),
        ("global", "extension", ".exe"),
        ("global", "filename", "a.exe"),
        ("cap", 7),
        ("scan", 5),
        ("timeout", 7),
        ("global", "extension", ""),
        ("global", "filename", "b"),
        ("cap", 3),
        ("scan", 1),
    ]


def test_scans_leave_out_what_no_rule_reads_of_a_module():
    """So there are no outputs of modules that somebody could take for
    complete ones."""
    scanner = scanner_for('import "pe" rule a { condition: not pe.is_pe }')
    assert scanner.scan(b"MZ").rules == ("a",)
    assert scanner._take_scanner().scan(b"MZ").module_outputs == {}


def test_globals_do_not_carry_over_between_files():
    options = yarax.Options(externals=("extension", "filename"))
    scanner = scanner_for(
        'rule exe { condition: extension == ".exe" }', options=options
    )
    verdicts = [
        scanner.scan(b"same bytes", yarax.externals_for(name, options)).kind
        for name in ["/s/a.exe", "/s/b.dll", "/s/c", "/s/d.exe", "/s/e.dll"]
    ]
    assert verdicts == [MATCH, NO_MATCH, NO_MATCH, MATCH, NO_MATCH]
    assert scanner.scanners_built == 1


def test_partial_externals_are_refused():
    options = yarax.Options(externals=("extension", "filename"))
    scanner = scanner_for(
        'rule exe { condition: extension == ".exe" }', options=options
    )
    assert scanner.scan(b"x", {"extension": ".exe", "filename": "a"}).kind == (
        MATCH
    )
    # Leaving one out must not quietly reuse the previous file's value.
    outcome = scanner.scan(b"x", {"filename": "b"})
    assert (outcome.kind, outcome.reason) == (ERROR, "externals_incomplete")
    assert scanner.scan(b"x").kind == ERROR


def test_wrongly_typed_external_is_an_error_and_drops_the_scanner():
    options = yarax.Options(externals=("extension",))
    scanner = scanner_for(
        'rule exe { condition: extension == ".exe" }', options=options
    )
    outcome = scanner.scan(b"x", {"extension": 5})
    assert (outcome.kind, outcome.reason) == (
        ERROR,
        "scanner_setup:ValueError",
    )
    assert scanner.scan(b"x", {"extension": ".exe"}).kind == MATCH
    assert scanner.scanners_built == 2


# Match cap


def test_default_cap_silently_changes_verdicts():
    # Why the cap is always set: the stock scanner gets all four wrong.
    rules = yarax.compile_rules(DENSE_RULES).rules
    names = {r.identifier for r in rules.scan(DENSE).matching_rules}
    assert names == {"not_many"}


def test_cap_above_every_possible_match_gives_the_true_verdicts():
    scanner = scanner_for(DENSE_RULES)
    outcome = scanner.scan(DENSE)
    assert outcome.kind == MATCH
    assert outcome.rules == ("many", "many_through_private")
    # The same scanner is fine for an ordinary file right after.
    small = scanner.scan(b"abab")
    assert (small.kind, small.rules) == (MATCH, ("not_many",))
    assert scanner.scanners_built == 1


def test_cap_that_cannot_be_proven_leaves_the_file_incomplete():
    data = b"x" * 100
    # Exactly enough: size + 2.
    scanner, made = fake_scanner(cap_limit=102)
    assert scanner.scan(data).kind == NO_MATCH
    assert ("cap", 102) in made[0].calls
    # One short: no scan at all, and no verdict either way.
    scanner, made = fake_scanner(cap_limit=101)
    outcome = scanner.scan(data)
    assert (outcome.kind, outcome.reason) == (
        INCOMPLETE,
        "match_cap_unverifiable",
    )
    assert made == []


def test_a_row_of_files_ends_at_one_with_a_cap_that_cannot_be_proven(tmp_path):
    path = tmp_path / "many"
    path.write_bytes(b"ab" * 50)
    files, stamps = [str(path)], [filerecord.stamp(path.stat())]
    rule = 'rule many { strings: $a = "ab" condition: #a == 50 }'
    for cap_limit, found in (0, True), (102, True), (101, False):
        slot = memoryview(bytearray(7 * 8)).cast("d")
        at, _, results = scanner_for(rule, cap_limit=cap_limit).scan_files(
            files, stamps, 0, 1 << 20, 60, slot
        )
        assert at == 0 and slot[1] and bool(results) == found


def test_capped_scan_is_incomplete_even_when_nothing_would_match():
    scanner = scanner_for(DENSE_RULES, cap_limit=1_000_000)
    outcome = scanner.scan(DENSE)
    assert (outcome.kind, outcome.rules) == (INCOMPLETE, ())
    assert scanner.scan(b"zzzz").rules == ("not_many",)


def test_cap_bound_was_checked_for_the_installed_engine():
    # Fails on a yara-x upgrade on purpose. Re-check the bound, then bump.
    assert yarax.engine_version() == yarax.CAP_BOUND_CHECKED_FOR


def test_no_scan_file_and_no_plain_fast_scan_in_the_worker():
    # scan_file takes the size from stat and trusts a short read, and
    # fast_scan can miss the first match, which a context shows. Neither
    # belongs in this module.
    with open(yarax.__file__) as source:
        code = source.read()
    assert ".scan_file(" not in code and ".fast_scan(" not in code


def test_non_utf8_filename_external_in_scan_process_and_sweep(
    tmp_path, monkeypatch
):
    raw_dir = str(tmp_path).encode("utf-8", "surrogateescape")
    raw_path = raw_dir + b"/bad\xff.bin"
    payload = b"marker_external_payload"
    with open(raw_path, "wb") as fh:
        fh.write(payload)
    name = raw_path.decode("utf-8", "surrogateescape")

    monkeypatch.setenv("YARAX_EXTERNALS", "filename")
    app_config.yarax.clear_cache()
    try:
        options = admission.options()
        assert options.externals == ("filename",)

        # Scan process path (scanworker.verify_file).
        source = (
            'rule by_name { condition: filename == "bad\\xff.bin" }\n'
            'rule by_content { strings: $a = "marker_external" condition: $a }'
        )
        rules = yarax.compile_rules(source, options).rules
        scanner = yarax.FileScanner(rules, options, timeout=5)
        state = SimpleNamespace(
            slot=scanworker.Slot(),
            plugins=SimpleNamespace(
                filter=lambda p: p, active_plugins=[], pin=lambda pin: None
            ),
        )
        outcome, meta = scanworker.verify_file(
            state,
            scanworker.ScanJob("j0", source, time.time_ns() + 10**10),
            (scanner, None),
            name,
            scanworker.Settings(options, 180, 1 << 30),
            {},
        )
        assert outcome.kind == MATCH
        assert outcome.rules == ("by_content", "by_name")
        assert outcome.size == len(payload) and meta["sha256"]

        # Shared sweep path (sweep.scan_file + SharedScanner).
        members = [
            sweep.Member(
                1,
                "j1",
                'rule by_name { condition: filename == "bad\\xff.bin" }',
            ),
            sweep.Member(
                2,
                "j2",
                'rule by_content { strings: $a = "marker_external" condition: $a }',
            ),
        ]
        shared = sweep.SharedScanner(members, options, timeout=5)
        agent = SimpleNamespace(plugins=SimpleNamespace(filter=lambda p: p))
        sweep_job = Job(
            id="sweep-1",
            raw_yara="",
            submitted=0,
            pinned_ns=int(time.time() * 10**9) + 10**10,
        )
        outcomes, scanned_bytes, _, _, _ = sweep.scan_file(
            agent, sweep_job, shared, name
        )
        assert scanned_bytes == len(payload)
        assert outcomes[1].kind == MATCH and outcomes[1].rules == ("by_name",)
        assert outcomes[2].kind == MATCH and outcomes[2].rules == (
            "by_content",
        )
    finally:
        app_config.yarax.clear_cache()


def test_patched_wheel_uses_the_upstream_engine_version(monkeypatch):
    monkeypatch.setattr(yarax, "build_version", lambda: "1.25.0+mquery.6")
    assert yarax.engine_version() == yarax.CAP_BOUND_CHECKED_FOR
    assert (
        yarax.parser_mismatch(SimpleNamespace(PARSER_VERSION="1.25.0")) is None
    )


def test_engine_build_distinguishes_the_local_patch(monkeypatch):
    monkeypatch.setattr(yarax, "build_version", lambda: "1.25.0")
    upstream = admission._ruleset_key(RULES, yarax.Options())
    monkeypatch.setattr(yarax, "build_version", lambda: "1.25.0+mquery.6")
    patched = admission._ruleset_key(RULES, yarax.Options())
    assert patched["engine_version"] == upstream["engine_version"]
    assert patched["engine_build_hash"] != upstream["engine_build_hash"]
    assert admission._ruleset_key(RULES, yarax.Options()) == patched


def test_engine_build_distinguishes_rebuilds_of_the_same_version(
    tmp_path, monkeypatch
):
    native = tmp_path / "binding"
    monkeypatch.setattr(yarax, "build_version", lambda: "test-build")
    monkeypatch.setattr(
        yarax.importlib,
        "import_module",
        lambda _: SimpleNamespace(__file__=native),
    )
    try:
        native.write_bytes(b"first build")
        first = yarax.engine_build_hash()
        yarax._engine_build_hash.cache_clear()
        native.write_bytes(b"second build")
        assert yarax.engine_build_hash() != first
    finally:
        yarax._engine_build_hash.cache_clear()


def test_search_reuse_refuses_unclassified_compiled_imports(monkeypatch):
    compiled = yarax.compile_rules(
        'import "console"\nrule r { condition: true }'
    )
    assert compiled.imports == ("console",)
    with Session() as session:
        monkeypatch.setattr(
            session, "exec", lambda _: SimpleNamespace(all=lambda: [])
        )
        plan = reuse.plan_hash(session, "c", compiled.imports, "{}", "o")
        assert plan is None


def test_ledger_refuses_byte_changing_filters(tmp_path, monkeypatch):
    sample = tmp_path / "sample.gz"
    payload = b"MARKER_ABC" * 32
    sample.write_bytes(gzip.compress(payload))
    plugin = f"{scanworker.__package__}.plugins.archive:GzipPlugin"
    db = SimpleNamespace(get_plugin_config=lambda _: {})
    settings = scanworker.Settings.now()
    scanner = scanner_for(RULES)
    job = scanworker.ScanJob(
        "j",
        RULES,
        time.time_ns(),
        raw_stamps={str(sample): filerecord.stamp(sample.stat())},
    )

    def scan(spec):
        plugins = PluginManager(spec, db)
        state = SimpleNamespace(plugins=plugins, slot=scanworker.Slot())
        try:
            outcome, _ = scanworker.verify_file(
                state, job, (scanner, None), str(sample), settings, {}
            )
            return outcome.kind
        finally:
            plugins.cleanup()

    assert scan("") == NO_MATCH
    assert scan(plugin) == MATCH
    monkeypatch.setenv("MQUERY_PLUGINS", plugin)
    app_config.mquery.clear_cache()
    try:
        with Session() as session:
            monkeypatch.setattr(
                session, "exec", lambda _: SimpleNamespace(all=lambda: [])
            )
            assert (
                reuse.plan_hash(session, "compiled", [], "{}", "owner") is None
            )
    finally:
        app_config.mquery.clear_cache()


def test_ledger_refuses_candidate_limited_searches(monkeypatch):
    with Session() as session:
        monkeypatch.setattr(
            session, "exec", lambda _: SimpleNamespace(all=lambda: [])
        )
        assert (
            reuse.plan_hash(
                session, "compiled", [], "{}", "owner", files_limit=10
            )
            is None
        )
        monkeypatch.setenv("MQUERY_YARA_LIMIT", "10")
        app_config.mquery.clear_cache()
        try:
            assert (
                reuse.plan_hash(session, "compiled", [], "{}", "owner") is None
            )
        finally:
            app_config.mquery.clear_cache()


@pytest.mark.parametrize("imports", [None, ["time"], ["env"], ["new_module"]])
def test_unclassified_rulesets_have_no_ledger_plan(imports):
    with Session() as session:
        plan = reuse.plan_hash(session, "compiled", imports, "{}", "owner")
    assert plan is None


def test_ledger_plan_depends_on_verdict_inputs_and_owner(monkeypatch):
    plugins = [["filter", "pattern", "old"]]
    with Session() as session:

        def plan(
            artifact="compiled",
            options="{}",
            owner="owner",
            required=("filter",),
        ):
            return reuse.plan_hash(
                session,
                artifact,
                ["hash"],
                options,
                owner,
                required_plugins=required,
                plugin_config=plugins,
            )

        original = plan()
        assert original
        assert plan(required=("filter", "filter")) == original
        assert plan(artifact="changed") != original
        assert plan(options='{"externals": ["filename"]}') != original
        assert plan(owner="other") != original
        plugins[0] = ["filter", "pattern", "new"]
        assert plan() != original
        plugins[0] = ["filter", "pattern", "old"]
        try:
            with monkeypatch.context() as worker:
                worker.setenv(
                    "YARAX_MAX_FILE_SIZE",
                    str(app_config.yarax.max_file_size + 1),
                )
                app_config.yarax.clear_cache()
                assert plan() != original
        finally:
            app_config.yarax.clear_cache()


def test_stored_sample_scans_under_its_source_name(tmp_path, monkeypatch):
    payload = b"marker_external_payload"
    raw = tmp_path / "sample.exe"
    raw.write_bytes(payload)
    with samples.PackWriter(str(tmp_path / "store")) as writer:
        name = samples.store_filename(sha256(payload).hexdigest(), str(raw))
        stored = writer.append(samples.encode(payload), name)
        writer.sync()
    monkeypatch.setenv("YARAX_EXTERNALS", "filename")
    app_config.yarax.clear_cache()
    try:
        options = admission.options()
        named = 'rule by_name { condition: filename == "sample.exe" }'
        content = 'rule by_content { strings: $a = "marker" condition: $a }'
        rules = yarax.compile_rules(f"{named}\n{content}", options).rules
        state = SimpleNamespace(
            slot=scanworker.Slot(),
            plugins=SimpleNamespace(
                filter=lambda p: p, active_plugins=[], pin=lambda pin: None
            ),
        )
        pin = time.time_ns() + 10**10
        outcome, meta = scanworker.verify_file(
            state,
            scanworker.ScanJob("j0", "", pin, {stored: str(raw)}),
            (yarax.FileScanner(rules, options, timeout=5), None),
            stored,
            scanworker.Settings(options, 180, 1 << 30),
            {},
        )
        assert outcome.rules == ("by_content", "by_name")
        assert outcome.size == len(payload)
        assert meta["sha256"]["display_text"] == sha256(payload).hexdigest()

        members = [
            sweep.Member(1, "j1", named),
            sweep.Member(2, "j2", content),
        ]
        shared = sweep.SharedScanner(members, options, timeout=5)
        agent = SimpleNamespace(plugins=SimpleNamespace(filter=lambda p: p))
        sweep_job = Job(id="s", raw_yara="", submitted=0, pinned_ns=pin)
        outcomes, size, _, _, digest = sweep.scan_file(
            agent, sweep_job, shared, stored, str(raw)
        )
        assert [outcomes[i].kind for i in (1, 2)] == [MATCH, MATCH]
        assert (size, digest) == (len(payload), sha256(payload).hexdigest())
    finally:
        app_config.yarax.clear_cache()


@pytest.fixture
def engine(monkeypatch):
    monkeypatch.setenv("YARAX_EXTERNALS", "filename")
    monkeypatch.setenv("YARAX_MAX_FILE_SIZE", str(2 * yarax.SMALL_FILE))
    app_config.yarax.clear_cache()
    scanner = sweep.Engine()
    scanner.load(
        ("test",),
        [
            sweep.Member(
                1,
                "first",
                'rule a { strings: $a = "marker" '
                'condition: filename == "sample.bin" and $a }',
            ),
            sweep.Member(2, "second", "rule b { condition: false }"),
        ],
    )
    yield scanner
    scanner.stop()
    app_config.yarax.clear_cache()


@pytest.mark.parametrize("location", ["local", "stored", "s3"])
def test_sweep_sends_paths_for_local_samples(
    engine, tmp_path, monkeypatch, location
):
    data = b"marker".ljust(yarax.SMALL_FILE + 1, b"\0")
    stored = location == "stored"
    blob = samples.encode(data) if stored else data
    file = tmp_path / ("stored.zst" if stored else "sample.bin")
    file.write_bytes(blob)
    path = str(file)
    name = "s3://test/sample.bin" if location == "s3" else path
    source = "/original/sample.bin" if stored else None
    agent = SimpleNamespace(plugins=SimpleNamespace(filter=lambda _: path))
    job = Job(
        id="s", raw_yara="", submitted=0, pinned_ns=time.time_ns() + 10**10
    )
    requests = []
    scan_many = engine.scan_many

    def record(batch):
        requests.extend(request for request, _ in batch)
        return scan_many(batch)

    monkeypatch.setattr(engine, "scan_many", record)
    outcomes, size, disk, scanned_path, digest = sweep.scan_file(
        agent, job, engine, name, source
    )
    assert len(requests) == 1
    if location == "s3":
        assert requests[0] == data
    else:
        assert not isinstance(requests[0], bytes)
    assert outcomes is not None
    assert outcomes[1].kind == yarax.MATCH and outcomes[1].rules == ("a",)
    assert outcomes[2].kind == yarax.NO_MATCH
    assert (size, disk, scanned_path) == (len(data), len(blob), path)
    assert digest == sha256(data).hexdigest()


def test_sweep_child_checks_candidate_after_handoff(
    engine, tmp_path, monkeypatch
):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"marker")
    pin = path.stat().st_ctime_ns + 50_000_000
    agent = SimpleNamespace(plugins=SimpleNamespace(filter=lambda p: p))
    job = Job(id="s", raw_yara="", submitted=0, pinned_ns=pin)
    scan_many = engine.scan_many

    def replace(batch):
        time.sleep(max(0, (pin - time.time_ns()) / 10**9) + 0.03)
        path.write_bytes(b"marker replacement")
        return scan_many(batch)

    monkeypatch.setattr(engine, "scan_many", replace)
    outcomes, size, disk, _, _ = sweep.scan_file(agent, job, engine, str(path))
    assert path.read_bytes() == b"marker replacement"
    assert outcomes is not None and set(outcomes) == {1, 2}
    for outcome in outcomes.values():
        assert outcome.kind == yarax.ERROR
        assert "changed after the search was submitted" in outcome.reason
    assert (size, disk) == (0, 0)


@pytest.mark.parametrize("failure", ["hang", "die"])
def test_a_child_lost_mid_request_costs_only_the_file_it_was_on(
    engine, tmp_path, monkeypatch, failure
):
    requests = []
    for index in range(6):
        folder = tmp_path / str(index)
        folder.mkdir()
        path, stuck = folder / "sample.bin", index == 2
        if stuck:  # the child blocks opening its pack
            os.mkfifo(folder / "0.pack")
            path = folder / "0.pack" / "0+18" / "sample.bin"
        else:
            path.write_bytes(b"marker" if index % 2 else b"clean")
        externals = yarax.externals_for(str(path), admission.options())
        requests.append(
            (sweep.ScanPath(str(path), str(path), 0, 0, stuck), externals)
        )
    monkeypatch.setattr(engine, "limit", lambda: 2)
    results = []
    for result in engine.scan_many(requests):
        results.append(result.outcomes)
        if failure == "die" and len(results) == 2:
            engine.process.kill()
    lost = (
        (TIMEOUT, "hard_timeout")
        if failure == "hang"
        else (ERROR, "engine_died")
    )
    assert len(results) == 6
    for index, outcomes in enumerate(results):
        kinds = {(o.kind, o.reason) for o in outcomes.values()}
        if index == 2:
            assert kinds == {lost}
        else:
            assert outcomes[1].kind == (MATCH if index % 2 else NO_MATCH)
            assert outcomes[2].kind == NO_MATCH


def test_filter_files_are_cleaned_up_after_each_chunk(tmp_path, monkeypatch):
    monkeypatch.setattr(sweep, "CHUNK", 2)
    cleanups, fetched = [], []
    agent = SimpleNamespace(
        plugins=SimpleNamespace(
            filter=lambda p: p, cleanup=lambda: cleanups.append(len(fetched))
        )
    )
    names = []
    for index in range(5):
        path = tmp_path / f"f{index}"
        path.write_bytes(b"x")
        names.append(str(path))
    scanner = sweep.SharedScanner(
        [sweep.Member(1, "s", "rule a { condition: true }")],
        yarax.Options(),
        5,
    )
    job = Job(id="s", raw_yara="", submitted=0)
    scanned = list(
        sweep.scan_files(
            agent, job, scanner, names, {}, lambda: fetched.append(1)
        )
    )
    assert [name for name, _ in scanned] == names
    assert all(entry[0][1].kind == MATCH for _, entry in scanned)
    # Each file is announced before it is fetched; each chunk cleaned up.
    assert cleanups == [2, 4, 5]


@pytest.mark.parametrize("file_kind", ["local", "stored", "missing"])
def test_sweep_child_reports_read_failures(engine, tmp_path, file_kind):
    path = tmp_path / "sample.bin"
    stored = file_kind == "stored"
    if file_kind == "missing":
        expected = (yarax.ERROR, f"open_failed:{errno.ENOENT}")
    else:
        data = b"marker".ljust(app_config.yarax.max_file_size + 1, b"\0")
        path.write_bytes(samples.encode(data) if stored else data)
        expected = (yarax.INCOMPLETE, "size_budget")
    agent = SimpleNamespace(plugins=SimpleNamespace(filter=lambda p: p))
    job = Job(id="s", raw_yara="", submitted=0)
    source = "/original/sample.bin" if stored else None
    outcomes, size, disk, _, digest = sweep.scan_file(
        agent, job, engine, str(path), source
    )
    assert engine.process is not None and engine.process.is_alive()
    assert outcomes is not None and set(outcomes) == {1, 2}
    assert {(o.kind, o.reason) for o in outcomes.values()} == {expected}
    assert (size, disk, digest) == (0, 0, None)


def _wide(text: str) -> bytes:
    return text.encode("utf-16-le")


@pytest.mark.parametrize(
    "strings, condition, data, matches",
    [
        # The first pattern is only used in a loop without a pass.
        (
            '$a = "EVILCFG" $b = "BEACON"',
            "(for any s in pe.sections : ($a at s.raw_data_offset)) or $b",
            b"xx BEACON",
            True,
        ),
        (
            "$a = /abcd.{0,300}wxyz/s wide",
            "$a",
            _wide("abcd" + "q" * 200 + "wxyz"),
            True,
        ),
        (
            "$a = /abcd.{250,400}wxyz/s wide",
            "$a",
            _wide("abcd" + "q" * 150 + "wxyz"),
            False,
        ),
        ('$a = "foo"', "none of them at pe.entry_point", b"hello", False),
        ("", "any of (pe.number_of_sections > 3, filesize > 0)", b"x", True),
    ],
)
def test_results_that_the_release_gets_wrong(
    strings, condition, data, matches
):
    strings = strings and f"strings: {strings}"
    rules = yara_x.compile(
        f'import "pe" rule t {{ {strings} condition: {condition} }}'
    )
    assert bool(yarax.FileScanner(rules).scan(data).rules) is matches
