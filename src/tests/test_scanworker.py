"""The scan process's bookkeeping: what the worker can read of it from
outside, and what it settles when the process is lost. The process
itself is exercised in test_completion."""

import mmap
import os
from types import SimpleNamespace

import pytest

from .. import scanworker
from ..lib import yarax
from ..plugins import PluginManager
from ..tasks import opened_once

MATCH = yarax.Outcome(yarax.MATCH, rules=("marker",), context={}, size=3)
NO_MATCH = yarax.Outcome(yarax.NO_MATCH, size=42)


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
    journal.add(("first", MATCH, {"sha256": "ab"}))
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
        process, "_wait", lambda *args: (([("a", outcome, None)], None), [])
    )
    assert process.run(None, ["a"], {}, lambda: None) == [("a", outcome, None)]
    assert child.killed == replaced


def test_scan_process_reports_batch_cpu_time(tmp_path):
    path = tmp_path / "sample"
    path.write_bytes(b"needle!")
    job = scanworker.ScanJob(
        "query", 'rule marker { strings: $a = "needle" condition: $a }', 0
    )
    process = scanworker.ScanProcess()
    try:
        batch = process.run(job, [str(path)], {}, lambda: None)
        assert [out.kind for _, out, _ in batch] == [yarax.MATCH]
        assert batch.cpu_ns > 0
    finally:
        process.stop()


@pytest.mark.parametrize(
    "data", [b"xxneedlezz", b"haystack", b"", b"x" * 32, b"x" * 33]
)
def test_worker_scan_matches_buffered_read(tmp_path, monkeypatch, data):
    path = tmp_path / "sample"
    path.write_bytes(data)
    rules = yarax.compile_rules(
        'rule marker { strings: $a = "needle" condition: $a } '
        "rule empty { condition: filesize == 0 }"
    ).rules
    scanner = yarax.FileScanner(rules)
    settings = scanworker.Settings(yarax.Options(), 60, 32)
    try:
        expected = scanner.scan(
            yarax.read_file(str(path), settings.max_file_size)
        )
    except yarax.ReadFailed as failed:
        expected = failed.outcome

    calls = []
    original_scan = scanner.scan

    def scan_buffer(buffer, *args):
        if data:
            assert isinstance(buffer, memoryview) and buffer.readonly
        else:
            assert buffer == b""
        calls.append(buffer)
        return original_scan(buffer, *args)

    monkeypatch.setattr(scanner, "scan", scan_buffer)
    with opened_once(str(path)) as (_, handle):
        actual, _ = scanworker.scan(
            SimpleNamespace(slot=scanworker.Slot()),
            scanner,
            handle,
            str(path),
            settings,
            float("inf"),
        )
    assert actual == expected
    if expected.is_verdict and data:
        with pytest.raises(ValueError, match="released memoryview"):
            len(calls[0])
    elif expected.kind == yarax.INCOMPLETE:
        assert calls == []


@pytest.mark.parametrize(
    "when", ["before_mapping", "after_mapping", "after_scan"]
)
def test_worker_reports_truncation(tmp_path, monkeypatch, when):
    path = tmp_path / "sample"
    original_size = 8192
    path.write_bytes(b"x" * original_size)
    scanner = yarax.FileScanner(
        yarax.compile_rules("rule hit { condition: true }").rules
    )
    real_mmap = mmap.mmap

    def truncate_and_map(*args, **kwargs):
        if when == "before_mapping":
            path.write_bytes(b"")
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
    with opened_once(str(path)) as (_, handle):
        outcome, _ = scanworker.scan(
            SimpleNamespace(slot=scanworker.Slot()),
            scanner,
            handle,
            str(path),
            scanworker.Settings(yarax.Options(), 60, 0),
            float("inf"),
        )
    assert outcome.kind == yarax.ERROR
    assert outcome.reason in {"short_read", "changed_while_reading"}
    assert outcome.size == original_size


def test_worker_prefetches_only_the_next_file_in_the_batch(
    tmp_path, monkeypatch
):
    paths = [tmp_path / name for name in ("first", "second", "third")]
    for path in paths:
        path.write_bytes(b"sample")
    hints = []

    def advise(fd, offset, length, advice):
        if advice == os.POSIX_FADV_WILLNEED:
            hints.append(os.readlink(f"/proc/self/fd/{fd}"))

    monkeypatch.setattr(os, "posix_fadvise", advise)
    db = scanworker.Database()
    state = scanworker.ProcessState(db, plugins=PluginManager("", db))
    job = scanworker.ScanJob("query", "rule miss { condition: false }", 0)
    result, error = scanworker.scan_batch(
        state, job, list(map(str, paths)), {}
    )
    assert error is None
    assert [out.kind for _, out, _ in result] == [yarax.NO_MATCH] * 3
    assert hints == list(map(str, paths[1:]))
