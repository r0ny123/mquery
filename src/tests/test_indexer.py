"""Indexer must not die (and loop forever) on one bad file."""

import importlib
import os
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

import pytest  # type: ignore
from typedconfig.source import DictConfigSource
from zmq.error import Again

_src = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_src.parent))
_pkg = _src.name
indexer = importlib.import_module(f"{_pkg}.indexer")
ursadb = importlib.import_module(f"{_pkg}.lib.ursadb")
AppConfig = importlib.import_module(f"{_pkg}.config").AppConfig


class FakePlugins:
    def __init__(self, bad=(), dropped=()):
        self.bad, self.dropped = set(bad), set(dropped)
        self.cleaned = 0

    def filter(self, path):
        if path in self.bad:
            raise RuntimeError("s3 object is gone")
        if path in self.dropped:
            return None
        return path + ".out"

    def cleanup(self):
        self.cleaned += 1


def test_filter_paths_skips_failing_files():
    plugins = FakePlugins(bad={"b"}, dropped={"c"})
    assert indexer.filter_paths(plugins, ["a", "b", "c", "d"], 1) == [
        "a.out",
        "d.out",
    ]


def run_batch(
    plugins,
    ursa,
    paths=("a", "b"),
    min_age=0,
    index_empty=None,
    searching=False,
    clock_ahead=3600,
):
    """The indexer's clock is an hour ahead: a file's age is taken from
    its ctime, which a test cannot set back. So every file made before
    the call has settled, and one written during it has not."""
    files = [mock.Mock(path=p, id=n) for n, p in enumerate(paths)]
    settings = {"index_min_file_age": str(min_age)}
    if index_empty is not None:
        settings["index_empty_files"] = index_empty
    config = AppConfig(sources=[DictConfigSource({"mquery": settings})])
    real_time = time.time
    with (
        mock.patch.object(indexer, "Database") as database,
        mock.patch.object(indexer, "UrsaDb", return_value=ursa),
        mock.patch.object(indexer, "PluginManager", return_value=plugins),
        mock.patch.object(indexer, "app_config", config),
        mock.patch.object(indexer, "time", lambda: real_time() + clock_ahead),
    ):
        database.return_value.searches_running.return_value = searching
        return files, indexer.index_batch((files, ["gram3"], []))


def make_ursa():
    ursa = mock.Mock()
    ursa.datasets.return_value = []
    ursa.status.return_value = {"result": {}}
    return ursa


def test_batch_with_a_bad_file_still_completes():
    plugins, ursa = FakePlugins(bad={"b"}), make_ursa()
    files, done = run_batch(plugins, ursa)
    assert done == files  # so the caller removes them from the queue
    assert ursa.index.call_args[0][0] == ["a.out"]
    assert plugins.cleaned == 1


def test_batch_with_only_bad_files_does_not_call_ursadb():
    plugins, ursa = FakePlugins(bad={"a", "b"}), make_ursa()
    files, done = run_batch(plugins, ursa)
    assert done == files
    ursa.index.assert_not_called()


def test_cleanup_runs_when_indexing_fails():
    plugins, ursa = FakePlugins(), make_ursa()
    ursa.index.side_effect = RuntimeError("boom")
    with pytest.raises(RuntimeError):
        run_batch(plugins, ursa)
    assert plugins.cleaned == 1


def test_index_error_is_not_swallowed():
    db = ursadb.UrsaDb("ipc:///nowhere")
    with mock.patch.object(
        db, "execute_command", return_value={"error": {"message": "no"}}
    ):
        with pytest.raises(RuntimeError):
            db.index(["/a"], index_types=["gram3"])


def test_file_still_being_written_stays_queued(tmp_path):
    # An entry is never refreshed, so a file indexed while its producer
    # is still writing it (empty, or half there) would stay wrong.
    fresh, settled = tmp_path / "fresh", tmp_path / "settled"
    settled.write_bytes(b"done")
    time.sleep(1.1)
    fresh.write_bytes(b"")
    plugins, ursa = FakePlugins(), make_ursa()
    files, done = run_batch(
        plugins, ursa, (str(fresh), str(settled)), min_age=1, clock_ahead=0
    )
    assert done == [files[1]]  # the fresh one is not removed from the queue
    assert ursa.index.call_args[0][0] == [str(settled) + ".out"]


def test_file_dated_in_the_future_does_not_wait_for_that_day(tmp_path):
    # Unpacked from an archive that says so. Nobody is writing it.
    sample = tmp_path / "from-an-archive"
    sample.write_bytes(b"done")
    future = time.time() + 10 * 365 * 86400
    os.utime(sample, (future, future))
    assert not indexer.still_being_written(str(sample), 0)
    plugins, ursa = FakePlugins(), make_ursa()
    files, done = run_batch(plugins, ursa, (str(sample),), min_age=60)
    assert done == files
    assert ursa.index.call_args[0][0] == [str(sample) + ".out"]


def test_old_mtime_does_not_hide_a_file_that_was_just_written(tmp_path):
    # Copied with its timestamps kept, and the copy may still be running.
    sample = tmp_path / "copied"
    sample.write_bytes(b"first part")
    old = time.time() - 3600
    os.utime(sample, (old, old))
    assert indexer.still_being_written(str(sample), 60)


def test_no_compaction_while_a_search_runs():
    # A search holds its datasets by id. Compaction replaces them.
    plugins, ursa = FakePlugins(), make_ursa()
    ursa.datasets.return_value = ["one", "two"]
    files, done = run_batch(plugins, ursa, searching=True)
    assert done == files
    ursa.execute_command.assert_not_called()
    ursa.index.assert_called_once()


def test_compaction_when_no_search_runs():
    plugins, ursa = FakePlugins(), make_ursa()
    ursa.datasets.side_effect = [["one", "two"], []]
    files, done = run_batch(plugins, ursa)
    assert done == files
    ursa.execute_command.assert_called_once_with("compact smart;")


def test_pool_job_says_which_files_stay_queued(tmp_path):
    empty = settled(tmp_path / "empty", b"")
    full = settled(tmp_path / "full", b"x")
    files = [mock.Mock(path=empty, id=1), mock.Mock(path=full, id=2)]
    plugins, ursa = FakePlugins(), make_ursa()
    plugins.filter = lambda path: path
    with (
        mock.patch.object(indexer, "Database"),
        mock.patch.object(indexer, "UrsaDb", return_value=ursa),
        mock.patch.object(indexer, "PluginManager", return_value=plugins),
        mock.patch.object(indexer, "app_config") as config,
    ):
        config.mquery.index_min_file_age = 0
        config.mquery.index_empty_files = False
        done, left = indexer.index_batch_job((files, ["gram3"], []))
    assert (done, left) == ([files[1]], [files[0]])


def test_only_unfinished_files_means_nothing_is_indexed(tmp_path):
    fresh = tmp_path / "fresh"
    fresh.write_bytes(b"")
    plugins, ursa = FakePlugins(), make_ursa()
    _, done = run_batch(
        plugins, ursa, (str(fresh),), min_age=60, clock_ahead=0
    )
    assert done == []
    ursa.index.assert_not_called()


def settled(path, content):
    path.write_bytes(content)
    return str(path)


def test_empty_file_waits_for_an_ursadb_that_indexes_it(tmp_path):
    # Older ursadb releases skip an empty file without failing the
    # command. Taking it off the queue then would lose it for good.
    empty = settled(tmp_path / "empty", b"")
    full = settled(tmp_path / "full", b"x")
    plugins, ursa = FakePlugins(), make_ursa()
    plugins.filter = lambda path: path
    files, done = run_batch(plugins, ursa, (empty, full), min_age=60)
    assert done == [files[1]]
    assert ursa.index.call_args[0][0] == [full]


@pytest.mark.parametrize(
    "status, supported",
    [
        ({"result": {}}, False),
        ({"result": {"capabilities": ["filesize"]}}, False),
        (
            {
                "result": {
                    "capabilities": [
                        "empty_files",
                        "filesize",
                        "quarantine_flag",
                    ]
                }
            },
            True,
        ),
    ],
    ids=["legacy", "unsupported", "supported"],
)
@pytest.mark.parametrize("setting", [None, "true", "false"])
def test_empty_file_indexing_uses_capability_unless_configured(
    tmp_path, status, supported, setting
):
    paths = (
        settled(tmp_path / "first", b""),
        settled(tmp_path / "second", b""),
    )
    plugins, ursa = FakePlugins(), make_ursa()
    plugins.filter = lambda path: path
    ursa.status.return_value = status

    files, done = run_batch(plugins, ursa, paths, index_empty=setting)

    expect_indexed = supported if setting is None else setting == "true"
    if expect_indexed:
        assert done == files
        assert ursa.index.call_args[0][0] == list(paths)
    else:
        assert done == []
        ursa.index.assert_not_called()
    if setting is None:
        ursa.status.assert_called_once_with()
    else:
        ursa.status.assert_not_called()


def test_empty_file_support_is_checked_again_after_a_timeout(tmp_path):
    empty = settled(tmp_path / "empty", b"")
    full = settled(tmp_path / "full", b"x")
    plugins, ursa = FakePlugins(), make_ursa()
    plugins.filter = lambda path: path
    ursa.status.side_effect = [
        Again(),
        {"result": {"capabilities": ["empty_files"]}},
    ]

    files, done = run_batch(plugins, ursa, (empty, full))
    assert done == [files[1]]
    ursa.index.assert_called_once_with(
        [full], index_types=["gram3"], tags=[], verify_duplicates=False
    )

    files, done = run_batch(plugins, ursa, (empty,))
    assert done == files
    assert ursa.index.call_args[0][0] == [empty]
    assert ursa.status.call_count == 2


def test_file_written_after_the_age_check_goes_back_to_the_queue(tmp_path):
    # The check at the start is old news by the time ursadb is asked:
    # compaction and the plugins come in between.
    late = settled(tmp_path / "late", b"first part")
    calm = settled(tmp_path / "calm", b"done")
    plugins, ursa = FakePlugins(), make_ursa()

    def filter_and_meanwhile(path):
        if path == calm:
            with open(late, "ab") as file:
                file.write(b", and the producer carries on")
        return path

    plugins.filter = filter_and_meanwhile
    files, done = run_batch(plugins, ursa, (late, calm), min_age=60)
    assert done == [files[1]]
    assert ursa.index.call_args[0][0] == [calm]


def test_same_age_but_other_content_goes_back_to_the_queue(tmp_path):
    # Rewritten while the plugins were busy.
    sample = settled(tmp_path / "swapped", b"one")
    plugins, ursa = FakePlugins(), make_ursa()

    def swap(path):
        settled(tmp_path / "swapped", b"another")
        return path

    plugins.filter = swap
    _, done = run_batch(plugins, ursa, (sample,), min_age=60)
    assert done == []
    ursa.index.assert_not_called()


def test_name_the_index_cannot_hold_is_skipped():
    plugins, ursa = FakePlugins(), make_ursa()
    files, done = run_batch(plugins, ursa, ("a", "b\nc"))
    assert done == files
    assert ursa.index.call_args[0][0] == ["a.out"]


def test_batch_manifest_keeps_native_bytes_under_a_non_utf8_locale(tmp_path):
    root = tmp_path / "files"
    root.mkdir()
    raw = os.fsencode(root) + b"/caf\xc3\xa9"
    for name in (raw, os.fsencode(root) + b"/caf\xe9"):
        with open(name, "wb") as fh:
            fh.write(b"x" * 100)
    script = """
import sys
from pathlib import Path
from unittest import mock
sys.path.insert(0, sys.argv[1])
from utils import index
sent = []
ursa = mock.Mock()
ursa.iter_files.return_value = []
ursa.execute_command.side_effect = lambda c: sent.append(c) or {
    "result": {"datasets": []}
}
index.UrsaDb = lambda url: ursa
work = Path(sys.argv[3])
index.prepare("x", work, Path(sys.argv[2]), 10, 0, 1000, "/mnt")
index.index_files(("x", [], [], next(work.glob("batch_*.txt")), 100))
print(sent[-1])
"""
    work = tmp_path / "work"
    out = subprocess.run(
        [sys.executable, "-c", script, str(_src), str(root), str(work)],
        env={"LC_ALL": "C", "PYTHONCOERCECLOCALE": "0", "PYTHONUTF8": "0"},
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert out.count("caf\\xc3\\xa9") == 1
    assert out.count("caf\\xe9") == 1
