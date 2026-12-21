"""The gzip plugin has to release its temporary files on cleanup()."""

import gzip
import importlib
import os
import sys
from pathlib import Path
from unittest import mock

_src = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_src.parent))
archive = importlib.import_module(f"{_src.name}.plugins.archive")
blacklist = importlib.import_module(f"{_src.name}.plugins.blacklist")
plugins = importlib.import_module(f"{_src.name}.plugins")


def test_only_filters_that_keep_the_bytes_leave_the_index_usable():
    def manager(*active):
        found = plugins.PluginManager.__new__(plugins.PluginManager)
        found.active_plugins = list(active)
        found.plugin_classes = [type(p) for p in active]
        return found

    gzip_plugin = archive.GzipPlugin(mock.MagicMock(), {})
    skip = blacklist.RegexBlacklistPlugin(
        mock.MagicMock(), {"blacklist_pattern": "x"}
    )
    assert not manager().changes_bytes
    assert not manager(skip).changes_bytes
    assert manager(skip, gzip_plugin).changes_bytes
    # One that failed to start here may run on another worker: the index
    # can't narrow for its bytes either.
    failed = manager(skip)
    failed.plugin_classes.append(archive.GzipPlugin)
    assert failed.changes_bytes


def test_cleanup_removes_extracted_files(tmp_path):
    packed = tmp_path / "a.gz"
    packed.write_bytes(gzip.compress(b"hello"))
    plugin = archive.GzipPlugin(mock.MagicMock(), {})

    out = plugin.filter(str(packed), str(packed))
    assert out and open(out, "rb").read() == b"hello"

    plugin.cleanup()  # this is what PluginManager calls
    assert not os.path.exists(out)
    assert plugin.tmpfiles == []


def test_gzip_plugin_opens_undecodable_names_as_bytes(tmp_path, monkeypatch):
    raw_path = os.fsencode(str(tmp_path)) + b"/za\xc5\xbc\xff.gz"
    with open(raw_path, "wb") as fh:
        fh.write(gzip.compress(b"hello_nonutf8"))
    decoded = raw_path.decode("utf-8", "surrogateescape")
    opened = []
    real_open = gzip.open

    def spy(path, *args, **kwargs):
        opened.append(path)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(gzip, "open", spy)

    plugin = archive.GzipPlugin(mock.MagicMock(), {})
    out = plugin.filter(decoded, decoded)
    try:
        assert opened == [raw_path]
        assert out is not None
        with open(out, "rb") as fh:
            assert fh.read() == b"hello_nonutf8"
    finally:
        plugin.cleanup()
