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


def test_cleanup_removes_extracted_files(tmp_path):
    packed = tmp_path / "a.gz"
    packed.write_bytes(gzip.compress(b"hello"))
    plugin = archive.GzipPlugin(mock.MagicMock(), {})

    out = plugin.filter(str(packed), str(packed))
    assert out and open(out, "rb").read() == b"hello"

    plugin.cleanup()  # this is what PluginManager calls
    assert not os.path.exists(out)
    assert plugin.tmpfiles == []


def test_gzip_plugin_handles_mixed_utf8_without_locale(tmp_path, monkeypatch):
    raw_path = os.fsencode(str(tmp_path)) + b"/za\xc5\xbc\xff.gz"
    with open(raw_path, "wb") as fh:
        fh.write(gzip.compress(b"hello_nonutf8"))
    decoded = raw_path.decode("utf-8", "surrogateescape")

    def ascii_locale_fail(_):
        raise UnicodeEncodeError("ascii", "", 0, 1, "ordinal not in range")

    monkeypatch.setattr(os, "fsencode", ascii_locale_fail)

    plugin = archive.GzipPlugin(mock.MagicMock(), {})
    out = plugin.filter(decoded, decoded)
    try:
        assert out is not None
        with open(out, "rb") as fh:
            assert fh.read() == b"hello_nonutf8"
    finally:
        plugin.cleanup()
