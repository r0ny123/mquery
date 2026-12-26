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

import pytest
import yara_x

from .. import scanworker
from ..lib import filerecord, samples, yarax
from ..plugins import PluginManager
from ..tasks import opened_once

MATCH = yarax.Outcome(yarax.MATCH, size=3)
NO_MATCH = yarax.Outcome(yarax.NO_MATCH, size=42)


def sha256(row):
    """The digest in the metadata of a match's row."""
    return json.loads(row)["meta"]["sha256"]["display_text"]


def test_slot_shows_the_file_in_flight():
    slot = scanworker.Slot()
    assert slot.read() is None
    slot.batch(True)
    assert slot.read().name is None
    slot.begin("/samples/ü", 12.5)
    slot.stage("scan")
    flight = slot.read()
    assert (flight.name, flight.deadline, flight.stage) == (
        "/samples/ü",
        12.5,
        "scan",
    )
    slot.end()
    assert slot.read().name is None
    slot.begin("x" * 10000, 1.0)
    assert len(slot.read().name) == scanworker.NAME_BYTES
    # A writer that died in the middle of an update: there is a batch,
    # but no file to name.
    slot._seq.value += 1
    assert slot.read().name is None
    slot._seq.value += 1
    slot.batch(False)
    assert slot.read() is None


def test_journal_reuses_its_file(tmp_path, monkeypatch):
    path = tmp_path / "journal"
    journal = scanworker.Journal(str(path))
    journal.start(["first", "second"])
    journal.add(("first", MATCH, '{"meta": {"sha256": "ab"}}'))
    journal.add(("second", None, None))
    capacity = path.stat().st_size
    monkeypatch.setattr(
        os, "truncate", lambda *args: pytest.fail("truncated journal")
    )
    journal.finish()
    assert scanworker.Journal.read(str(path)) is None

    journal.start(["third"])
    journal.add(("third", NO_MATCH, None))
    assert path.stat().st_size == capacity
    assert scanworker.Journal.read(str(path)) == (
        ["third"],
        [("third", NO_MATCH, None)],
    )


def test_journal_keeps_what_was_published_before_a_torn_write(tmp_path):
    path = tmp_path / "journal"
    journal = scanworker.Journal(str(path))
    journal.start(["first", "second"])
    journal.add(("first", MATCH, None))
    end = path.read_bytes().index(b"\0")
    with path.open("r+b") as handle:
        # The payload can reach the file before its first byte is published.
        handle.seek(end + 1)
        handle.write(b'["second", ["match", ')
    assert scanworker.Journal.read(str(path)) == (
        ["first", "second"],
        [("first", MATCH, None)],
    )


def lost_process(tmp_path, files, done):
    process = scanworker.ScanProcess()
    process.journal = str(tmp_path / "journal")
    journal = scanworker.Journal(process.journal)
    journal.start(files)
    for result in done:
        journal.add(result)
    return process


def flight(name, stage="scan"):
    return scanworker.InFlight(1, name, 1.0, stage)


def test_lost_process_keeps_what_it_finished(tmp_path):
    files = ["a", "b", "c"]
    process = lost_process(tmp_path, files, [("a", MATCH, None)])
    settled = process._lost(files, flight("b"), yarax.TIMEOUT, "watchdog:scan")
    assert settled == [
        ("a", MATCH, None),
        ("b", yarax.Outcome(yarax.TIMEOUT, "watchdog:scan"), None),
    ]


def test_lost_process_between_files_keeps_what_it_finished(tmp_path):
    files = ["a", "b"]
    process = lost_process(tmp_path, files, [("a", MATCH, None)])
    settled = process._lost(files, flight(None), yarax.ERROR, "worker_exit")
    assert settled == [("a", MATCH, None)]


def test_journal_of_another_batch_is_not_trusted(tmp_path):
    process = lost_process(tmp_path, ["x", "a"], [("x", MATCH, None)])
    settled = process._lost(
        ["a", "b"], flight("a"), yarax.ERROR, "worker_exit"
    )
    assert settled == [("a", yarax.Outcome(yarax.ERROR, "worker_exit"), None)]


@pytest.mark.parametrize("name", [None, "", "b"])
def test_process_lost_before_it_finished_a_file_fails_the_batch(
    tmp_path, name
):
    """In the compile (no name), or on a file that is not the next one:
    nothing is settled, so the batch can't go round forever."""
    process = lost_process(tmp_path, ["a", "b"], [])
    with pytest.raises(scanworker.ScanError):
        process._lost(["a", "b"], flight(name), yarax.ERROR, "worker_exit")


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
    outcome = yarax.Outcome(yarax.ERROR if reason else yarax.NO_MATCH, reason)
    monkeypatch.setattr(
        process,
        "_wait",
        lambda *args: (
            ([("a", outcome, None)], None, {}, True, {}, (0, 0)),
            [],
        ),
    )
    assert process.run(None, ["a"], {}, lambda: None) == [("a", outcome, None)]
    assert child.killed == replaced


def test_the_bytes_of_clean_files_outlast_a_lost_process(monkeypatch):
    process = scanworker.ScanProcess()
    process.process = Child()
    monkeypatch.setattr(process, "start", lambda: None)
    kept = yarax.Outcome(yarax.NO_MATCH, size=3, disk=2)
    clean = yarax.Outcome(yarax.NO_MATCH)
    answers = [
        (None, [("a", kept, None)]),
        (([("b", clean, None)], None, {}, True, {}, (5, 4)), []),
    ]
    monkeypatch.setattr(process, "_wait", lambda *args: answers.pop(0))
    job = scanworker.ScanJob("query", NEEDLE, 0)
    batch = process.run(job, ["a", "b"], {}, lambda: None)
    assert batch == [("a", kept, None), ("b", clean, None)]
    assert batch.clean == (5, 4)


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

    def truncate_after_scan(*args):
        outcome = scan_buffer(*args)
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
    plugins = SimpleNamespace(
        active_plugins=[],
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


def test_a_small_registered_file_is_read_at_once(tmp_path, monkeypatch, state):
    """Its result is that of the usual way, which a file that is large or
    not as it was registered still goes."""
    contents = dict(
        empty=b"",
        hit=b"needle",
        miss=b"hay",
        small=b"needle".rjust(yarax.SMALL_FILE, b"x"),
        large=b"needle".rjust(yarax.SMALL_FILE + 1, b"x"),
        written=b"hay",
        replaced=b"hay",
        lost=b"needle",
        unknown=b"needle",
    )
    stamps = {}
    for name, content in contents.items():
        path = tmp_path / name
        path.write_bytes(content)
        stamps[str(path)] = filerecord.stamp(path.stat())
    stamps[os.devnull] = filerecord.stamp(os.stat(os.devnull))
    del stamps[str(tmp_path / "unknown")]
    (tmp_path / "written").write_bytes(b"needle and hay")
    (tmp_path / "new").write_bytes(b"needle")
    (tmp_path / "new").rename(tmp_path / "replaced")
    (tmp_path / "lost").unlink()
    now = time.time_ns() + 3600 * 10**9
    monkeypatch.setattr(scanworker.time, "time_ns", lambda: now)
    opened = []
    scan_open = yarax.scan_open

    def spy(fd, *args):
        opened.append(os.path.basename(os.readlink(f"/proc/self/fd/{fd}")))
        return scan_open(fd, *args)

    monkeypatch.setattr(yarax, "scan_open", spy)
    files = [*(str(tmp_path / name) for name in contents), os.devnull]

    def scan(limit):
        settings = scanworker.Settings(yarax.Options(), 60, limit)
        monkeypatch.setattr(scanworker.Settings, "now", lambda: settings)
        opened.clear()
        job = scanworker.ScanJob(
            "query", NEEDLE, 0, raw_stamps=stamps, digests={}
        )
        reply = scanworker.scan_batch(state, job, files, {})
        assert reply[1] is None
        return reply

    for limit, usual in (
        (0, ["large", "written", "replaced"]),
        (3, ["hit", "small", "large", "written", "replaced"]),
    ):
        reply = scan(limit)
        assert opened == [*usual, "unknown", "null"]
        with monkeypatch.context() as patch:
            patch.setattr(scanworker, "read_registered", lambda *_: None)
            assert scan(limit) == reply


def test_files_without_a_match_share_one_outcome(tmp_path, state):
    """Their bytes come apart from it. A lost process leaves its journal,
    which has those of each file."""
    files, noted = [str(tmp_path / name) for name in "abc"], []
    for name, content in dict(a=b"no", b=b"needle", c=b"none").items():
        (tmp_path / name).write_bytes(content)
    state.journal = SimpleNamespace(
        start=lambda files: None, add=noted.append, finish=lambda: None
    )
    job = scanworker.ScanJob("query", NEEDLE, 0)
    results, *_, clean = scanworker.scan_batch(state, job, files, {})
    one, hit, other = (outcome for _, outcome, _ in results)
    assert one is other and one.kind == yarax.NO_MATCH
    assert (hit.kind, hit.size, hit.disk) == (yarax.MATCH, 6, 6)
    assert clean == (6, 6)
    sizes = [(name, out.size, out.disk) for name, out, _ in noted]
    assert sizes == list(zip(files, (2, 6, 4), (2, 6, 4), strict=True))


def test_a_small_file_read_short_is_read_again(tmp_path, monkeypatch, state):
    path = tmp_path / "sample"
    path.write_bytes(b"needle")
    stamps = {str(path): filerecord.stamp(path.stat())}
    pread = os.pread
    monkeypatch.setattr(os, "pread", lambda *args: pread(*args)[:3])
    job = scanworker.ScanJob("query", NEEDLE, 0, raw_stamps=stamps)
    ((_, outcome, _),), *_ = scanworker.scan_batch(state, job, [str(path)], {})
    assert outcome.kind == yarax.MATCH


def test_a_pipe_in_place_of_a_small_file_is_not_waited_for(tmp_path, state):
    path = tmp_path / "sample"
    path.write_bytes(b"needle")
    stamp = filerecord.stamp(path.stat())
    path.unlink()
    os.mkfifo(path)
    read = []
    thread = threading.Thread(
        target=lambda: read.append(
            scanworker.read_registered(state, str(path), stamp, 0)
        ),
        daemon=True,
    )
    thread.start()
    thread.join(10)
    assert read == [None]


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


@pytest.mark.parametrize("when", ("reading", "scanning", "extracting"))
def test_a_small_file_written_meanwhile(tmp_path, monkeypatch, state, when):
    """One written while it is read is not the one the search was pinned
    to. Later, its registered bytes have been read, and have a verdict,
    unless a plugin may read it too."""
    path = tmp_path / "sample"
    path.write_bytes(b"needle")
    os.utime(path, (0, 0))
    stamp = filerecord.stamp(path.stat())
    pread, scan = os.pread, yarax.FileScanner.scan

    def write():
        path.write_bytes(b"cactus")

    def read_late(*args):
        write()
        return pread(*args)

    def scan_late(*args):
        write()
        return scan(*args)

    if when == "reading":
        monkeypatch.setattr(os, "pread", read_late)
    elif when == "scanning":
        monkeypatch.setattr(yarax.FileScanner, "scan", scan_late)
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
        "query", NEEDLE, 1, raw_stamps={str(path): stamp}, digests={}
    )
    results, error, _, exact, *_ = scanworker.scan_batch(
        state, job, [str(path)], {}
    )
    if when != "scanning":
        assert error[0] == "changed" and results == []
    else:
        ((_, outcome, row),) = results
        assert error is None and exact and outcome.kind == yarax.MATCH
        assert sha256(row) == hashlib.sha256(b"needle").hexdigest()


@pytest.mark.parametrize("name", ["changed_files", "keep_module_outputs"])
def test_a_worker_needs_what_our_yara_x_adds(monkeypatch, name):
    names = {*dir(yara_x), *dir(yara_x.Scanner)} - {name, *dir(None)}
    other = SimpleNamespace(**dict.fromkeys(names))
    monkeypatch.setattr(scanworker, "yara_x", other)
    with pytest.raises(SystemExit, match=name):
        scanworker.check_config()
