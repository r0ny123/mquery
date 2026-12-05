"""Indexer must not die (and loop forever) on one bad file."""

import importlib
import sys
from pathlib import Path
from unittest import mock

import pytest  # type: ignore

_src = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_src.parent))
_pkg = _src.name
indexer = importlib.import_module(f"{_pkg}.indexer")
ursadb = importlib.import_module(f"{_pkg}.lib.ursadb")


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


def run_batch(plugins, ursa):
    files = [mock.Mock(path=p) for p in ("a", "b")]
    with (
        mock.patch.object(indexer, "Database"),
        mock.patch.object(indexer, "UrsaDb", return_value=ursa),
        mock.patch.object(indexer, "PluginManager", return_value=plugins),
        mock.patch.object(indexer, "app_config"),
    ):
        return files, indexer.index_batch((files, ["gram3"], []))


def make_ursa():
    ursa = mock.Mock()
    ursa.datasets.return_value = []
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
