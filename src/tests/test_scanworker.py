"""The scan process's bookkeeping: what the worker can read of it from
outside, and what it settles when the process is lost. The process
itself is exercised in test_completion."""

import gc
import hashlib
import json
import mmap
import multiprocessing
import os
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import yara_x

from .. import scanworker
from ..lib import filerecord, samples, yarax
from ..plugins import PluginManager
from ..tasks import opened_once
from .conftest import one_by_one

MATCH = yarax.Outcome(yarax.MATCH, size=3)
FAILED = yarax.Outcome(yarax.ERROR, "missing_file")


def sha256(row):
    """The digest in the metadata of a match's row."""
    return json.loads(row)["meta"]["sha256"]["display_text"]


def test_slot_shows_the_file_in_flight():
    slot = scanworker.Slot()
    assert slot.read().at is None
    until = slot.begin(3, 60)
    slot.stage("scan")
    assert slot.read() == (3, until, "scan")
    # The scanner ended at this one: the time it took so far counts.
    assert slot.begin(3, 90) == until
    slot.end()
    assert slot.read().at is None
    assert slot.begin(4, 60) >= until
    assert slot.read().stage == "fetch"


def test_journal_reuses_its_file(tmp_path, monkeypatch):
    path = tmp_path / "journal"
    journal = scanworker.Journal(str(path))
    journal.start(["first", "second"])
    journal.add((0, MATCH, '{"meta": {"sha256": "ab"}}'))
    journal.add((1, None, None))
    capacity = path.stat().st_size
    monkeypatch.setattr(
        os, "truncate", lambda *args: pytest.fail("truncated journal")
    )
    journal.finish()
    assert scanworker.Journal.read(str(path)) is None

    journal.start(["third"])
    journal.add((0, FAILED, None))
    assert path.stat().st_size == capacity
    assert scanworker.Journal.read(str(path)) == (
        ["third"],
        [(0, FAILED, None)],
    )


def test_journal_keeps_what_was_published_before_a_torn_write(tmp_path):
    path = tmp_path / "journal"
    journal = scanworker.Journal(str(path))
    journal.start(["first", "second"])
    journal.add((0, MATCH, None))
    end = path.read_bytes().index(b"\0")
    with path.open("r+b") as handle:
        # The payload can reach the file before its first byte is published.
        handle.seek(end + 1)
        handle.write(b'[1, ["match", ')
    assert scanworker.Journal.read(str(path)) == (
        ["first", "second"],
        [(0, MATCH, None)],
    )


def lost_process(tmp_path, files, listed, at, others=None):
    """One that was on the file `at` its place, with `listed` in its journal
    and `others` files that it says have to be there."""
    process = scanworker.ScanProcess()
    process.journal = str(tmp_path / "journal")
    journal = scanworker.Journal(process.journal)
    journal.start(files)
    for result in listed:
        journal.add(result)
    process.slot.numbers[0] = at
    process.slot.numbers[5] = len(listed) if others is None else others
    return process


def flight(at, stage="scan"):
    return scanworker.InFlight(at, 1.0, stage)


LOST = yarax.Outcome(yarax.ERROR, "worker_exit")


def test_lost_process_keeps_what_it_finished(tmp_path):
    """The files before the one it was on that its journal does not have are
    those without a match."""
    files = ["a", "b", "c", "d"]
    process = lost_process(tmp_path, files, [(1, MATCH, None)], 2)
    settled = process._lost(files, flight(2), yarax.TIMEOUT, "watchdog:scan")
    lost = yarax.Outcome(yarax.TIMEOUT, "watchdog:scan")
    assert settled == (3, [(1, MATCH, None), (2, lost, None)])


@pytest.mark.parametrize("others", (0, 1))
def test_lost_process_between_files_keeps_what_it_finished(tmp_path, others):
    """Also the last one, which it may have noted but not counted yet."""
    files = ["a", "b", "c"]
    process = lost_process(tmp_path, files, [(1, MATCH, None)], 1, others)
    settled = process._lost(files, flight(None), yarax.ERROR, "worker_exit")
    assert settled == (2, [(1, MATCH, None)])


def test_a_file_that_is_missing_in_the_journal_is_not_without_a_match(
    tmp_path,
):
    files = ["a", "b", "c"]
    process = lost_process(tmp_path, files, [(0, MATCH, None)], 2, others=2)
    assert process._finished(files) == (0, [])
    with pytest.raises(scanworker.ScanError):
        process._lost(files, flight(2), yarax.ERROR, "worker_exit")


def test_journal_of_another_batch_is_not_trusted(tmp_path):
    process = lost_process(tmp_path, ["x", "a"], [(0, MATCH, None)], 0)
    settled = process._lost(["a", "b"], flight(0), yarax.ERROR, "worker_exit")
    assert settled == (1, [(0, LOST, None)])


@pytest.mark.parametrize("at", [None, -1, 1])
def test_process_lost_before_it_finished_a_file_fails_the_batch(tmp_path, at):
    """In the compile, or on a file that is not the next one: nothing is
    settled, so the batch can't go round forever."""
    process = lost_process(tmp_path, ["a", "b"], [], -1)
    with pytest.raises(scanworker.ScanError):
        process._lost(["a", "b"], flight(at), yarax.ERROR, "worker_exit")


class Child:
    def __init__(self):
        self.killed = False

    def is_alive(self):
        return not self.killed

    def kill(self):
        self.killed = True

    def join(self, timeout=None):
        pass


@pytest.mark.parametrize(
    "reason, replaced", [("engine_panic", True), ("", False)]
)
def test_process_is_replaced_after_an_engine_fault(
    monkeypatch, reason, replaced
):
    process = scanworker.ScanProcess()
    child = process.process = Child()
    outcome = yarax.Outcome(yarax.ERROR, reason)
    reply = [(0, outcome, None)], None, {}, True, {}, 1
    monkeypatch.setattr(process, "_wait", lambda *args: (reply, None))
    assert process.run(None, ["a"], {}, lambda: None) == [(0, outcome, None)]
    assert child.killed == replaced


def test_what_a_lost_process_did_counts(monkeypatch):
    process = scanworker.ScanProcess()
    process.process = Child()
    monkeypatch.setattr(process, "start", lambda: None)
    answers = [
        ((None, (2, [(1, LOST, None)])), (2, 0, 0, 30, -3, 1, 500)),
        ((([(0, MATCH, None)], None, {}, True, {}, 2), None), (3, 0) * 3),
    ]

    def wait(job, files, *args):
        assert list(process.slot.numbers) == [-1] + [0] * 6
        assert files == ["a", "b", "c", "d"][-2 * len(answers) :]
        answer, numbers = answers.pop(0)
        process.slot.numbers[: len(numbers)] = numbers
        return answer

    monkeypatch.setattr(process, "_wait", wait)
    job = scanworker.ScanJob("query", NEEDLE, 0)
    batch = process.run(job, ["a", "b", "c", "d"], {}, lambda: None)
    assert batch == [(1, LOST, None), (2, MATCH, None)]
    assert (batch.done, batch.size, batch.disk) == (4, 30, 30)
    assert batch.cpu_ns == 500 and not batch.exact


def test_a_batch_that_makes_way_keeps_what_it_finished(tmp_path, monkeypatch):
    files = ["a", "b", "c"]
    process = lost_process(tmp_path, files, [(1, MATCH, None)], 2)
    process.process = Child()

    def wait(*args):
        process.slot.numbers[0], process.slot.numbers[5] = 2, 1
        raise scanworker.Crowded("c")

    monkeypatch.setattr(process, "_wait", wait)
    batch = process.run(None, files, {}, lambda: None)
    assert batch == [(1, MATCH, None)]
    assert batch.done == 2 and batch.crowded


def test_a_process_that_goes_on_just_in_time_is_not_killed(monkeypatch):
    """The first file took too long, but is done at the second look."""
    process = scanworker.ScanProcess()
    child = process.process = Child()
    reply, answers = ([], None, {}, True, {}, 2), [False, True]
    process.conn = SimpleNamespace(
        send=lambda batch: None,
        poll=lambda timeout: answers.pop(0),
        recv=lambda: reply,
    )
    flights, kept = [flight(0), flight(1)], Mock()
    monkeypatch.setattr(process.slot, "read", lambda: flights.pop(0))
    assert process._wait(None, ["a", "b"], {}, kept)[0] == reply
    assert not child.killed
    assert kept.call_count == 2  # At the start, and for the first file.


def test_scan_process_reports_batch_cpu_time(tmp_path):
    path = tmp_path / "sample"
    path.write_bytes(b"needle!")
    job = scanworker.ScanJob(
        "query", 'rule marker { strings: $a = "needle" condition: $a }', 0
    )
    process = scanworker.ScanProcess()
    try:
        process.start()  # As a worker does before its first batch.
        started = process.process.pid
        batch = process.run(job, [str(path)], {}, lambda: None)
        assert process.process.pid == started
        assert [out.kind for _, out, _ in batch] == [yarax.MATCH]
        assert batch.cpu_ns > 0
    finally:
        process.stop()


@pytest.mark.parametrize(
    "data",
    [
        b"xxneedlezz",
        b"haystack",
        b"",
        b"x" * 32,
        b"x" * 33,
        b"needle".rjust(yarax.SMALL_FILE, b"x"),
        b"needle".rjust(yarax.SMALL_FILE + 1, b"x"),
    ],
)
def test_worker_scan_matches_buffered_read(tmp_path, data):
    path = tmp_path / "sample"
    path.write_bytes(data)
    rules = yarax.compile_rules(
        'rule marker { strings: $a = "needle" condition: $a } '
        "rule empty { condition: filesize == 0 }"
    ).rules
    scanner = yarax.FileScanner(rules)
    limit = 32 if len(data) <= 33 else 0
    settings = scanworker.Settings(yarax.Options(), 60, limit)
    try:
        expected = scanner.scan(
            yarax.read_file(str(path), settings.max_file_size)
        )
    except yarax.ReadFailed as failed:
        expected = failed.outcome

    with opened_once(str(path)) as fd:
        actual, _ = scanworker.scan(
            SimpleNamespace(slot=scanworker.Slot()),
            scanner,
            fd,
            os.fstat(fd),
            str(path),
            settings,
            float("inf"),
        )
    # The worker also notes what it read from disk, and a match's type.
    file_type = "other" if expected.kind == yarax.MATCH else ""
    assert actual._replace(disk=0) == expected._replace(file_type=file_type)


@pytest.mark.parametrize("when", ["after_mapping", "after_scan"])
def test_worker_reports_truncation(tmp_path, monkeypatch, when):
    path = tmp_path / "sample"
    # Big enough to be mapped.
    original_size = yarax.SMALL_FILE + 1
    path.write_bytes(b"x" * original_size)
    scanner = yarax.FileScanner(
        yarax.compile_rules("rule hit { condition: true }").rules
    )
    real_mmap = mmap.mmap

    def truncate_and_map(*args, **kwargs):
        mapping = real_mmap(*args, **kwargs)
        if when == "after_mapping":
            path.write_bytes(b"")
        return mapping

    scan_buffer = scanner.scan

    def truncate_after_scan(*args, **kwargs):
        outcome = scan_buffer(*args, **kwargs)
        path.write_bytes(b"")
        return outcome

    monkeypatch.setattr(yarax, "mmap", truncate_and_map, raising=False)
    if when == "after_scan":
        monkeypatch.setattr(scanner, "scan", truncate_after_scan)
    with opened_once(str(path)) as fd:
        outcome, _ = scanworker.scan(
            SimpleNamespace(slot=scanworker.Slot()),
            scanner,
            fd,
            os.fstat(fd),
            str(path),
            scanworker.Settings(yarax.Options(), 60, 0),
            float("inf"),
        )
    assert outcome.kind == yarax.ERROR
    assert outcome.reason in {"short_read", "changed_while_reading"}
    assert outcome.size == original_size


def test_worker_reports_small_file_that_grows_while_read(
    tmp_path, monkeypatch
):
    path = tmp_path / "sample"
    path.write_bytes(b"x" * 100)
    pread = os.pread

    def grow_then_read(*args):
        with open(path, "ab") as handle:
            handle.write(b"y")
        return pread(*args)

    monkeypatch.setattr(os, "pread", grow_then_read)
    with opened_once(str(path)) as fd:
        with pytest.raises(yarax.ReadFailed) as failed:
            with yarax.scan_open(fd, os.fstat(fd)):
                pass
    assert failed.value.outcome.reason == "changed_while_reading"


def test_a_large_match_is_hashed_once_while_its_stamp_holds(
    tmp_path, monkeypatch
):
    hashed = []
    real = yarax.digest
    monkeypatch.setattr(
        yarax, "digest", lambda *args: hashed.append(1) or real(*args)
    )
    large, small = tmp_path / "large", tmp_path / "small"
    large.write_bytes(b"needle" + bytes(yarax.SMALL_FILE))
    small.write_bytes(b"needle")
    files = [str(large), str(small)]
    now = time.time_ns() - 3600 * 10**9
    monkeypatch.setattr(scanworker.time, "time_ns", lambda: now)
    no_config = SimpleNamespace(get_plugin_config=lambda name: {})
    state = scanworker.ProcessState(None, PluginManager("", no_config))

    def scan(digests):
        job = scanworker.ScanJob(
            "query",
            'rule marker { strings: $a = "needle" condition: $a }',
            0,
            digests=digests,
        )
        results, error, new, *_ = scanworker.scan_batch(state, job, files, {})
        assert error is None
        assert [sha256(row) for _, _, row in results] == [
            hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (large, small)
        ]
        return new

    assert scan({}) == {}  # Written after "now": it may change yet.
    now += 7200 * 10**9
    known = scan({})
    assert list(known) == [str(large)]
    hashed.clear()
    assert scan(known) == {} and len(hashed) == 1  # the small one
    large.write_bytes(b"needle!" + bytes(yarax.SMALL_FILE))
    assert list(scan(known)) == [str(large)]


def test_a_kept_hash_is_of_the_form_that_was_scanned(tmp_path, monkeypatch):
    """One path can be a stored sample and, for another group, a raw file."""
    content = b"needle" + os.urandom(2 * yarax.SMALL_FILE)
    path = tmp_path / ("sample" + samples.SUFFIX)
    path.write_bytes(samples.encode(content))
    now = time.time_ns() + 3600 * 10**9
    monkeypatch.setattr(scanworker.time, "time_ns", lambda: now)
    no_config = SimpleNamespace(get_plugin_config=lambda name: {})
    state = scanworker.ProcessState(None, PluginManager("", no_config))

    def scan(stored, digests):
        job = scanworker.ScanJob(
            "query",
            "rule every { condition: filesize > 0 }",
            0,
            stored=stored,
            digests=digests,
        )
        results, error, new, *_ = scanworker.scan_batch(
            state, job, [str(path)], {}
        )
        assert error is None
        return sha256(results[0][2]), new

    forms = [
        ({str(path): "original"}, hashlib.sha256(content).hexdigest()),
        ({}, hashlib.sha256(path.read_bytes()).hexdigest()),
    ]
    for (one, digest), (other, unlike) in (forms, forms[::-1]):
        shown, known = scan(one, {})
        assert shown == digest and known
        assert scan(one, known) == (digest, {})
        assert scan(other, known)[0] == unlike
    assert scan({}, None)[1] == {}  # Not asked for: none kept.


def test_a_process_started_early_reads_its_settings_at_the_first_batch(
    monkeypatch, tmp_path
):
    made = threading.Event()

    def refuse(*args):  # This process must not offer itself to the OOM killer.
        raise OSError

    monkeypatch.setattr(scanworker, "open", refuse, raising=False)
    monkeypatch.setattr(scanworker, "setup_logging", lambda: None)
    monkeypatch.setattr(scanworker, "Database", lambda: None)
    monkeypatch.setattr(
        scanworker, "ProcessState", lambda *args, **kwargs: made.set() or 1
    )
    monkeypatch.setattr(scanworker, "scan_batch", lambda state, job: job)
    monkeypatch.setattr(scanworker.resource, "setrlimit", lambda *args: None)
    conn, child = multiprocessing.Pipe()
    main = threading.Thread(
        target=scanworker._main, args=(child, None, str(tmp_path / "journal"))
    )
    frozen = gc.get_freeze_count()
    main.start()
    assert not made.wait(0.2)
    conn.send(("batch",))
    said, skipped = conn.recv(), gc.get_freeze_count()
    gc.unfreeze()
    conn.close()
    main.join()
    assert said == "batch" and made.is_set()
    # The collector skips what was loaded by then.
    assert skipped > frozen


def test_worker_opens_each_file_once(tmp_path, monkeypatch):
    files = []
    for size in (0, 100, yarax.SMALL_FILE + 1):
        path = tmp_path / f"sample{size}"
        path.write_bytes(b"x" * size)
        files.append(str(path))

    class NoConfig:
        def get_plugin_config(self, name):
            return {}

    state = SimpleNamespace(
        plugins=PluginManager("", NoConfig()),
        cache=scanworker.Cache(1),
        slot=scanworker.Slot(),
        journal=scanworker.Journal(),
    )
    job = scanworker.ScanJob("job", "rule hit { condition: true }", 0)
    opened = []
    real_open = os.open

    def counting_open(path, *args, **kwargs):
        opened.append(path)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", counting_open)
    results = scanworker.settle(scanworker.scan_batch(state, job, files, {}))
    assert [outcome.kind for _, outcome, _ in results] == [yarax.MATCH] * 3
    assert opened == files


def test_a_worker_compiles_rules_only_to_run_them(monkeypatch):
    # The serialized rules are an identity for admission; a worker only
    # scans, so it never pays for building them.
    asked = []
    compile_rules = yarax.compile_rules

    def spy(source, options, serialize=True, learns=()):
        asked.append(serialize)
        return compile_rules(source, options, serialize, learns)

    monkeypatch.setattr(yarax, "compile_rules", spy)
    state = SimpleNamespace(
        slot=SimpleNamespace(begin=lambda *args: None, end=lambda: None)
    )
    settings = scanworker.Settings(yarax.Options(), 60, 1 << 20)
    scanner, _ = scanworker.load_scanner(
        state, "rule r { condition: true }", settings
    )
    assert scanner.scan(b"x", {}).kind == yarax.MATCH
    assert asked == [False]


@pytest.mark.parametrize("case", ("same", "written", "elsewhere"))
def test_a_batch_says_if_every_raw_file_was_the_registered_one(tmp_path, case):
    path, other = tmp_path / "a", tmp_path / "b"
    path.write_bytes(b"needle")
    os.link(path, other)
    stamp = filerecord.stamp(path.stat())
    if case == "written":
        path.write_bytes(b"another")
    fetched = str(other if case == "elsewhere" else path)
    fetcher = SimpleNamespace(is_extractor=False)
    plugins = SimpleNamespace(
        active_plugins=[fetcher] if case == "elsewhere" else [],
        pin=lambda pin: None,
        cleanup=lambda: None,
        filter=lambda name: fetched,
    )
    job = scanworker.ScanJob(
        "query",
        'rule marker { strings: $a = "needle" condition: $a }',
        time.time_ns() + 10**10,
        raw_stamps={str(path): stamp},
    )
    state = scanworker.ProcessState(None, plugins)
    reply = scanworker.scan_batch(state, job, [str(path)], {})
    assert reply[1] is None and reply[3] == (case == "same")


@pytest.fixture
def state(tmp_path):
    no_config = SimpleNamespace(get_plugin_config=lambda name: {})
    return scanworker.ProcessState(None, PluginManager("", no_config))


NEEDLE = 'rule marker { strings: $a = "needle" condition: $a }'


def registered(folder, contents):
    """Write some files: their paths, and the stamp of each."""
    paths = [os.path.join(folder, name) for name in contents]
    for path, content in zip(paths, contents.values(), strict=True):
        with open(path, "wb") as handle:
            handle.write(content)
    return paths, {path: filerecord.stamp(os.stat(path)) for path in paths}


def test_plain_files_are_scanned_in_a_row(tmp_path, monkeypatch, state):
    """With the results that they have one by one. A file that is not as it
    was registered, or too large, still goes the usual way, and so does a
    large one with a match only if it changed after the scan."""
    contents = dict(
        large=b"needle".rjust(yarax.SMALL_FILE + 1, b"x"),
        next=b"needle".rjust(yarax.SMALL_FILE + 2, b"x"),
        dull=b"x" * (yarax.SMALL_FILE + 1),
        flat=b"x" * (yarax.SMALL_FILE + 1),
        empty=b"",
        hit=b"needle",
        miss=b"hay",
        small=b"needle".rjust(yarax.SMALL_FILE, b"x"),
        written=b"hay",
        replaced=b"hay",
        lost=b"needle",
        unknown=b"needle",
        last=b"hay",
    )
    contents["odd\udcff"] = b"needle"
    paths, stamps = registered(tmp_path, contents)
    # The second one says that it is empty.
    others = [os.devnull, "/proc/version"]
    stamps.update((path, filerecord.stamp(os.stat(path))) for path in others)
    del stamps[str(tmp_path / "unknown")]
    (tmp_path / "written").write_bytes(b"needle and hay")
    (tmp_path / "new").write_bytes(b"needle")
    (tmp_path / "new").rename(tmp_path / "replaced")
    (tmp_path / "lost").unlink()
    (tmp_path / "folder").mkdir()
    stamps[str(tmp_path / "folder")] = filerecord.stamp(tmp_path.stat())
    now = time.time_ns() + 3600 * 10**9
    monkeypatch.setattr(scanworker.time, "time_ns", lambda: now)
    opened, scanned = [], []
    scan_open, scan_one = yarax.scan_open, yarax.FileScanner.scan

    def spy(fd, *args):
        opened.append(os.path.basename(os.readlink(f"/proc/self/fd/{fd}")))
        return scan_open(fd, *args)

    def spy_scan(*args, given=None):
        scanned.append(given is None)
        return scan_one(*args, given=given)

    monkeypatch.setattr(yarax, "scan_open", spy)
    monkeypatch.setattr(yarax.FileScanner, "scan", spy_scan)
    files = [*paths, *others, str(tmp_path / "folder")]

    def scan(limit):
        settings = scanworker.Settings(yarax.Options(), 60, limit)
        monkeypatch.setattr(scanworker.Settings, "now", lambda: settings)
        opened.clear()
        scanned.clear()
        job = scanworker.ScanJob(
            "query", NEEDLE, 0, raw_stamps=stamps, digests={}
        )
        state.slot = scanworker.Slot()
        reply = scanworker.scan_batch(state, job, files, {})
        assert reply[1] is None and reply[5] == len(files)
        return *reply, state.slot.numbers[3:6]

    usual = ["written", "replaced", "unknown", "odd\udcff"]
    usual += ["null", "version", "folder"]
    for limit, large, by_hand in (
        # Even consecutive large hits use the bytes that matched in the loop.
        (0, [], 4),
        (6, ["large", "next", "dull", "flat", "small"], 3),
        (3, ["large", "next", "dull", "flat", "hit", "small"], 0),
    ):
        reply = scan(limit)
        assert opened == [*large, *usual]
        assert sum(scanned) == by_hand
        with monkeypatch.context() as patch:
            patch.setattr(yarax.FileScanner, "scan_files", one_by_one)
            assert scan(limit) == reply


def test_files_without_a_match_are_only_counted(tmp_path, state):
    files, noted, cpu = [str(tmp_path / name) for name in "abcd"], [], []

    def add(result):
        noted.append(result)
        cpu.append(state.slot.numbers[6])

    for name, content in dict(a=b"no", b=b"needle", c=b"none").items():
        (tmp_path / name).write_bytes(content)
    (tmp_path / "d").write_bytes(samples.encode(b"haystack" * 100))
    state.journal = SimpleNamespace(
        start=lambda files: None, add=add, finish=lambda: None
    )
    # The path of a stored sample can be that of a raw file as well.
    stamps = {files[3]: filerecord.stamp(os.stat(files[3]))}
    job = scanworker.ScanJob("query", NEEDLE, 0, {files[3]: "/a/file"}, stamps)
    results, *_, done = scanworker.scan_batch(state, job, files, {})
    ((at, hit, _),) = results
    assert (at, hit.kind, hit.size, hit.disk) == (1, yarax.MATCH, 6, 6)
    assert noted == results and done == 4
    assert state.slot.numbers[5] == len(noted)
    assert cpu[0] > 0  # The worker has it when the process is lost.
    batch = scanworker.ScanResults()
    batch.settle(done, results, state.slot)
    disk = os.path.getsize(files[3])
    assert (batch.size, batch.disk) == (6 + 800, 6 + disk)


def test_a_process_lost_between_two_files_counts_none_twice(tmp_path, state):
    files, _ = registered(tmp_path, dict.fromkeys("ab", b"hay"))
    process = scanworker.ScanProcess()
    process.slot, process.journal = state.slot, str(tmp_path / "journal")
    state.journal = scanworker.Journal(process.journal)
    state.journal.finish = lambda: None  # It did not get that far.
    job = scanworker.ScanJob("query", NEEDLE, 0, share_after=0)
    *_, done = scanworker.scan_batch(state, job, files, {})
    assert done == 1 and state.slot.numbers[3] == len(b"hay")
    assert process._finished(files) == (1, [])


def test_a_pipe_in_place_of_a_file_is_not_waited_for(tmp_path, state):
    path = tmp_path / "sample"
    path.write_bytes(b"needle")
    job = scanworker.ScanJob(
        "query",
        NEEDLE,
        0,
        raw_stamps={str(path): filerecord.stamp(path.stat())},
    )
    path.unlink()
    os.mkfifo(path)
    replies = []

    def scan():
        replies.append(scanworker.scan_batch(state, job, [str(path)], {}))
        state.cache = None  # A scanner stays in its thread.

    thread = threading.Thread(target=scan, daemon=True)
    thread.start()
    thread.join(10)
    ((((_, outcome, _),), *_),) = replies
    assert outcome.reason == "not_a_regular_file"


def test_a_pipe_in_place_of_a_file_is_an_error(tmp_path):
    path = tmp_path / "sample"
    os.mkfifo(path)
    failures = []

    def read():
        with opened_once(str(path)) as fd:
            try:
                with yarax.scan_open(fd, os.fstat(fd)):
                    pass
            except yarax.ReadFailed as failed:
                failures.append(failed.outcome.reason)

    thread = threading.Thread(target=read, daemon=True)
    thread.start()
    thread.join(10)
    assert failures == ["not_a_regular_file"]


@pytest.mark.parametrize("word", (b"needle", b"thread"))
@pytest.mark.parametrize("size", (6, 2 * yarax.SMALL_FILE))
@pytest.mark.parametrize("when", ("before", "scanning", "after", "extracting"))
def test_a_file_written_meanwhile(
    tmp_path, monkeypatch, state, when, size, word
):
    """One written before it is read is not the one the search was pinned
    to, and a large one not until its scan is over. The bytes of a small one
    have been read by then, and have a verdict, unless a plugin may read it
    too. A large match still needs its mapping for context and hashing."""
    path, found = tmp_path / "sample", word == b"needle"
    path.write_bytes(content := word.ljust(size, b"x"))
    os.utime(path, (0, 0))
    stamp = filerecord.stamp(path.stat())
    learns: tuple = ()

    def write():
        path.write_bytes(b"cactus".ljust(size, b"x"))

    if when == "before":
        write()
    elif when == "scanning":
        learns = ("md5",)
        hear = yarax.FileScanner._hear
        monkeypatch.setattr(
            yarax.FileScanner, "_hear", lambda *args: write() or hear(*args)
        )
    elif when == "after":
        scan_files = yarax.FileScanner.scan_files

        def write_then(*args):
            ended = scan_files(*args)
            write()
            return ended

        monkeypatch.setattr(yarax.FileScanner, "scan_files", write_then)
    else:
        extractor = SimpleNamespace(
            filter=lambda name, path: path,
            is_filter=False,
            is_extractor=True,
            run=lambda *_: write() or {},
            cleanup=lambda: None,
        )
        state.plugins.active_plugins.append(extractor)
    job = scanworker.ScanJob(
        "query",
        NEEDLE,
        1,
        raw_stamps={str(path): stamp},
        digests={},
        learns=learns,
    )
    results, error, _, exact, _, done = scanworker.scan_batch(
        state, job, [str(path)], {}
    )
    if (
        when == "before"
        or (when == "extracting" and found)
        or (size > 6 and (when == "scanning" or found))
    ):
        assert error[0] == "changed" and results == []
        return
    assert error is None and exact and done == 1 and len(results) == found
    for _, outcome, row in results:
        assert outcome.kind == yarax.MATCH
        assert sha256(row) == hashlib.sha256(content).hexdigest()


def test_a_mapping_must_still_have_its_stamp_after_hashing(
    tmp_path, monkeypatch, state
):
    files, stamps = registered(tmp_path, {"large": b"needle".ljust(100_000)})
    job = scanworker.ScanJob("query", NEEDLE, 1, raw_stamps=stamps, digests={})
    digest = scanworker.match_digest
    mapped = []

    def replace_after_hash(*args):
        mapped.append(
            isinstance(args[-1].obj, yara_x.MappedMatch) and args[-1].readonly
        )
        value = digest(*args)
        other = tmp_path / "new"
        other.write_bytes(b"cactus")
        other.replace(files[0])
        return value

    monkeypatch.setattr(scanworker, "match_digest", replace_after_hash)
    results, error, kept, exact, told, done = scanworker.scan_batch(
        state, job, files, {}
    )
    assert mapped == [True] and error and error[0] == "changed"
    assert (results, kept, exact, told, done) == ([], {}, False, {}, 0)


def test_a_file_cut_before_it_is_hashed_is_not_read(
    tmp_path, monkeypatch, state
):
    """Reading a mapping past the end of its file kills the process."""
    files, stamps = registered(tmp_path, {"large": b"needle".ljust(100_000)})
    job = scanworker.ScanJob("query", NEEDLE, 1, raw_stamps=stamps, digests={})
    result, hashed = yarax.FileScanner.result, []

    def then_cut(*args, **kwargs):
        value = result(*args, **kwargs)
        os.truncate(files[0], 10)
        return value

    monkeypatch.setattr(yarax.FileScanner, "result", then_cut)
    monkeypatch.setattr(
        scanworker, "match_digest", lambda *a: hashed.append(a)
    )
    results, error, *_ = scanworker.scan_batch(state, job, files, {})
    assert error and error[0] == "changed" and results == hashed == []


def test_a_match_is_of_the_bytes_it_was_found_in(tmp_path, monkeypatch, state):
    """A livehunt scans files as they are. A large one that is written after
    it matched in a row is scanned again."""
    data = b"needle".ljust(2 * yarax.SMALL_FILE)
    files, stamps = registered(tmp_path, dict(a=data))
    scan_files = yarax.FileScanner.scan_files

    def write_then(*args):
        ended = scan_files(*args)
        (tmp_path / "a").write_bytes(b"cactus")
        return ended

    monkeypatch.setattr(yarax.FileScanner, "scan_files", write_then)
    job = scanworker.ScanJob("query", NEEDLE, 0, raw_stamps=stamps)
    results, error, _, exact, _, done = scanworker.scan_batch(
        state, job, files, {}
    )
    assert (results, error, exact, done) == ([], None, False, 1)


def test_all_matches_count_and_all_files_have_their_time_in_a_row(
    tmp_path, monkeypatch, state
):
    contents = dict(new=b"x", none=b"x", many=b"needle" * 99)
    files, stamps = registered(tmp_path, contents)
    del stamps[files[0]]
    rule = 'rule many { strings: $a = "needle" condition: #a == 99 }'
    job = scanworker.ScanJob("query", rule, 0, raw_stamps=stamps)

    # The scan of the first one, by hand, only had to keep its few matches.
    results, *_, done = scanworker.scan_batch(state, job, files, {})
    ((at, outcome, _),) = results
    assert (at, outcome.kind, done) == (2, yarax.MATCH, 3)

    settings = scanworker.Settings(yarax.Options(), 0, 0)
    monkeypatch.setattr(scanworker.Settings, "now", lambda: settings)
    results, *_ = scanworker.scan_batch(state, job, files, {})
    assert [outcome.kind for _, outcome, _ in results] == [yarax.TIMEOUT] * 3


def test_each_file_of_a_row_has_externals_of_its_own(
    tmp_path, monkeypatch, state
):
    contents = dict.fromkeys(("a.txt", "b.exe", "c.txt", "d.exe"), b"same")
    files, stamps = registered(tmp_path, contents)
    options = yarax.Options(externals=("extension",))
    settings = scanworker.Settings(options, 60, 0)
    monkeypatch.setattr(scanworker.Settings, "now", lambda: settings)
    rule = 'rule exe { condition: extension == ".exe" }'
    job = scanworker.ScanJob("query", rule, 0, raw_stamps=stamps)
    results, *_, done = scanworker.scan_batch(state, job, files, {})
    assert [at for at, _, _ in results] == [1, 3] and done == 4


class PanicException(BaseException):
    """As pyo3 has it."""


@pytest.mark.parametrize(
    "error, kind, reason",
    [
        (yara_x.TimeoutError("late"), yarax.TIMEOUT, "engine"),
        (yara_x.ScanError("broken"), yarax.ERROR, "scan_error:broken"),
        (MemoryError(), yarax.ERROR, "memory_limit"),
        (PanicException(), yarax.ERROR, "engine_panic"),
    ],
)
def test_an_error_in_a_row_is_that_of_its_file(
    tmp_path, monkeypatch, state, error, kind, reason
):
    """The files before it are done, and it is not scanned again. Those
    after it get another scanner."""
    files, stamps = registered(tmp_path, dict.fromkeys("abc", b"hay"))

    class Scanner:
        def __init__(self, rules):
            self.real = yara_x.Scanner(rules)

        def scan_files(self, *args, **kwargs):
            *_, limit, slot = args
            if slot[3]:
                return self.real.scan_files(*args, **kwargs)
            slot[0], slot[1], slot[3] = 1, time.monotonic() + limit, 3
            raise error

        def scan(self, data):
            pytest.fail("scanned again")

        def __getattr__(self, name):
            return getattr(self.real, name)

    scanner = yarax.FileScanner(
        yarax.compile_rules(NEEDLE).rules, scanner_factory=Scanner
    )
    monkeypatch.setattr(scanworker, "load_scanner", lambda *_: (scanner, None))
    job = scanworker.ScanJob("query", NEEDLE, 0, raw_stamps=stamps)
    reply = scanworker.scan_batch(state, job, files, {})
    ((at, outcome, _),) = reply[0]
    assert (at, outcome.kind, outcome.reason) == (1, kind, reason)
    assert reply[5] == 3 and state.slot.numbers[3] == 6
    assert scanner.scanners_built > 1


def test_an_interrupt_in_a_row_is_no_error_of_a_file():
    engine = Mock()
    engine.scan_files.side_effect = KeyboardInterrupt
    scanner = yarax.FileScanner(None, scanner_factory=lambda rules: engine)
    slot = scanworker.Slot().view()
    with pytest.raises(KeyboardInterrupt):
        scanner.scan_files(["a"], [None], 0, 9, 1, slot)


def test_a_row_of_files_ends_for_a_look_at_the_time(
    tmp_path, monkeypatch, state
):
    files, stamps = registered(tmp_path, dict.fromkeys("abcde", b"hay"))
    monkeypatch.setattr(yarax, "STRETCH", 0)
    for share_after, done in (60, 5), (0, 1):
        job = scanworker.ScanJob(
            "query", NEEDLE, 0, raw_stamps=stamps, share_after=share_after
        )
        reply = scanworker.scan_batch(state, job, files, {})
        assert reply[:2] == ([], None) and reply[5] == done


@pytest.mark.parametrize(
    "name",
    [
        "changed_files",
        "changed_rows",
        "keep_module_outputs",
        "scan_files",
        "MappedMatch",
    ],
)
def test_a_worker_needs_what_our_yara_x_adds(monkeypatch, name):
    names = {*dir(yara_x), *dir(yara_x.Scanner)} - {name, *dir(None)}
    other = SimpleNamespace(**dict.fromkeys(names))
    monkeypatch.setattr(scanworker, "yara_x", other)
    with pytest.raises(SystemExit, match=name):
        scanworker.check_config()
