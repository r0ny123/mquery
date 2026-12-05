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
