"""The YARA-X engine layer: every way a scan can end has its own outcome."""

import os
import time
from types import SimpleNamespace

import pytest
import yara_x

from .. import scanworker, shadow, sweep
from ..config import app_config
from ..lib import yarax
from ..lib.yarax import ERROR, INCOMPLETE, MATCH, NO_MATCH, TIMEOUT
from ..models.job import Job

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


def test_good_rule_compiles_and_round_trips():
    compiled = yarax.compile_rules(RULES)
    rules = yarax.load_rules(
        compiled.blob, compiled.sha256, yarax.engine_version()
    )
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


def test_artifact_is_refused_when_it_cannot_be_trusted():
    compiled = yarax.compile_rules(RULES)
    version = yarax.engine_version()
    with pytest.raises(yarax.ArtifactError):
        yarax.load_rules(compiled.blob + b"x", compiled.sha256, version)
    with pytest.raises(yarax.ArtifactError):
        yarax.load_rules(compiled.blob, compiled.sha256, "0.0.1")
    garbage = b"not rules"
    with pytest.raises(yarax.ArtifactError):
        yarax.load_rules(
            garbage, yarax.hashlib.sha256(garbage).hexdigest(), version
        )


def test_isolated_compile_gives_the_same_artifact_or_the_same_error():
    here = yarax.compile_rules(RULES)
    there = yarax.compile_isolated(RULES, load=True)
    assert there.sha256 == here.sha256 and there.blob == here.blob
    assert yarax.FileScanner(there.rules).scan(b"MARKER_ABC").kind == MATCH
    assert yarax.compile_isolated(RULES).rules is None
    with pytest.raises(yarax.RuleRejected) as rejected:
        yarax.compile_isolated("rule a { condition: no_such_thing }")
    assert "E009" in str(rejected.value) and rejected.value.errors
    relaxed = yarax.Options(legacy_regex=True, externals=("extension",))
    source = 'rule a { condition: extension == ".exe" }'
    assert yarax.compile_isolated(source, relaxed).blob


def test_artifact_signature_covers_everything_it_was_made_from():
    args = ["key", "source digest", "1.25.0", "{}", b"blob"]
    good = yarax.artifact_mac(*args)
    for position, other in enumerate(["k", "s", "1.26.0", "{ }", b"blob2"]):
        changed = list(args)
        changed[position] = other
        assert yarax.artifact_mac(*changed) != good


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


# Scanning: outcome mapping


def test_match_and_no_match():
    scanner = scanner_for(RULES)
    hit = scanner.scan(b"..MARKER_ABC..")
    assert (hit.kind, hit.rules, hit.size) == (MATCH, ("has_marker",), 14)
    assert set(hit.context["has_marker"]["$a"]) == {
        "before",
        "matching",
        "after",
    }
    miss = scanner.scan(b"nothing here")
    assert (miss.kind, miss.rules, miss.size) == (NO_MATCH, (), 12)
    assert scanner.scanners_built == 1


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


def test_exceptions_meant_for_the_caller_pass_through():
    class JobTimeout(Exception):
        pass

    scanner, _ = fake_scanner(fail=JobTimeout(), passthrough=(JobTimeout,))
    with pytest.raises(JobTimeout):
        scanner.scan(b"abc")


def test_caller_exception_during_match_context_passes_through(monkeypatch):
    class JobTimeout(Exception):
        pass

    def interrupted(*args):
        raise JobTimeout()

    scanner = scanner_for(RULES, passthrough=(JobTimeout,))
    monkeypatch.setattr(yarax, "match_context", interrupted)
    with pytest.raises(JobTimeout):
        scanner.scan(b"MARKER_ABC")
    # Any other failure there costs the context, not the verdict.
    scanner = scanner_for(RULES)
    outcome = scanner.scan(b"MARKER_ABC")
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
        ("timeout", 7),
        ("cap", 7),
        ("global", "extension", ".exe"),
        ("global", "filename", "a.exe"),
        ("scan", 5),
        ("timeout", 7),
        ("cap", 3),
        ("global", "extension", ""),
        ("global", "filename", "b"),
        ("scan", 1),
    ]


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


def test_capped_scan_is_incomplete_even_when_nothing_would_match():
    scanner = scanner_for(DENSE_RULES, cap_limit=1_000_000)
    outcome = scanner.scan(DENSE)
    assert (outcome.kind, outcome.rules) == (INCOMPLETE, ())
    assert scanner.scan(b"zzzz").rules == ("not_many",)


def test_cap_bound_was_checked_for_the_installed_engine():
    # Fails on a yara-x upgrade on purpose. Re-check the bound, then bump.
    assert yarax.engine_version() == yarax.CAP_BOUND_CHECKED_FOR


# Cache


def test_scanner_cache_loads_once_and_evicts_the_oldest():
    cache = yarax.ScannerCache(size=2)
    loads = []

    def loader(key):
        def load():
            loads.append(key)
            return scanner_for(RULES)

        return load

    first = cache.get(1, loader(1))
    assert cache.get(1, loader(1)) is first
    cache.get(2, loader(2))
    cache.get(1, loader(1))
    cache.get(3, loader(3))
    assert len(cache) == 2 and loads == [1, 2, 3]
    cache.get(2, loader(2))
    assert loads == [1, 2, 3, 2] and cache.loads == 4


def test_no_scan_file_and_no_fast_scan_in_the_worker():
    # scan_file takes the size from stat and trusts a short read, and
    # fast_scan drops match context. Neither belongs in this module.
    with open(yarax.__file__) as source:
        code = source.read()
    assert ".scan_file" not in code and ".fast_scan" not in code


def test_non_utf8_filename_external_in_shadow_and_sweep(tmp_path, monkeypatch):
    raw_dir = str(tmp_path).encode("utf-8", "surrogateescape")
    raw_path = raw_dir + b"/bad\xff.bin"
    payload = b"marker_external_payload"
    with open(raw_path, "wb") as fh:
        fh.write(payload)
    name = raw_path.decode("utf-8", "surrogateescape")

    monkeypatch.setenv("YARAX_EXTERNALS", "filename")
    app_config.yarax.clear_cache()
    try:
        options = shadow.options()
        assert options.externals == ("filename",)

        # Shadow scan path (scanworker.verify_file).
        source = (
            'rule by_name { condition: filename == "bad\\xff.bin" }\n'
            'rule by_content { strings: $a = "marker_external" condition: $a }'
        )
        rules = yarax.compile_rules(source, options).rules
        scanner = yarax.FileScanner(rules, options, timeout=5)
        state = SimpleNamespace(
            slot=SimpleNamespace(
                begin=lambda *a: None,
                stage=lambda *a: None,
                end=lambda: None,
            ),
            plugins=SimpleNamespace(filter=lambda p: p),
        )
        outcome, data, _ = scanworker.verify_file(
            state,
            scanner,
            name,
            hard_timeout=180,
            max_file_size=1 << 30,
            records={},
        )
        assert outcome.kind == MATCH
        assert outcome.rules == ("by_content", "by_name")
        assert data == payload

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
        outcomes, scanned_bytes, _ = sweep.scan_file(
            agent, sweep_job, shared, name
        )
        assert scanned_bytes == len(payload)
        assert outcomes[1].kind == MATCH and outcomes[1].rules == ("by_name",)
        assert outcomes[2].kind == MATCH and outcomes[2].rules == (
            "by_content",
        )
    finally:
        app_config.yarax.clear_cache()
