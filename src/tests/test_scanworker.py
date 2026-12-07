"""The scan process's bookkeeping: what the worker can read of it from
outside, and what it settles when the process is lost. The process
itself is exercised in test_completion."""

import os

import pytest

from .. import scanworker
from ..lib import yarax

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
