"""S3 plugin must not let a crafted path escape the target directory."""

import importlib
import sys
import types
from pathlib import Path
from unittest import mock

import pytest  # type: ignore

_src = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_src.parent))
_pkg = _src.name

try:
    import minio  # type: ignore # noqa
except ImportError:  # the plugin only needs the names at import time
    stub = types.ModuleType("minio")
    stub.Minio = mock.MagicMock  # type: ignore
    stub.S3Error = Exception  # type: ignore
    sys.modules["minio"] = stub

s3_plugin = importlib.import_module(f"{_pkg}.plugins.s3_plugin")


@pytest.fixture
def plugin(tmp_path):
    target = tmp_path / "samples"
    target.mkdir()
    config = {
        "s3_host": "localhost:9000",
        "s3_access_key": "a",
        "s3_secret_key": "b",
        "s3_secure": "false",
        "s3_bucket": "mwdb",
        "s3_source_dir": "/s3/mwdb/",
        "s3_target_dir": str(target),
    }
    p = s3_plugin.S3Plugin(mock.MagicMock(), config)
    p.minio = mock.MagicMock()
    return p


@pytest.mark.parametrize(
    "path",
    [
        "/s3/mwdb/../../etc/passwd",
        "/s3/mwdb/0/../../../outside",
        "/s3/mwdb/..",
        "/s3/mwdb/",
    ],
)
def test_traversal_is_refused(plugin, path):
    with pytest.raises(RuntimeError):
        plugin.filter(path, path)
    plugin.minio.get_object.assert_not_called()


def test_existing_file_outside_root_is_not_returned(plugin, tmp_path):
    (tmp_path / "secret").write_text("x")
    path = "/s3/mwdb/../secret"
    with pytest.raises(RuntimeError):
        plugin.filter(path, path)


def test_normal_path_still_downloads(plugin, tmp_path):
    body = mock.MagicMock()
    body.read.side_effect = [b"abc", b""]
    plugin.minio.get_object.return_value = body
    path = "/s3/mwdb/0/1/2/0123"
    out = plugin.filter(path, path)
    assert out == str(tmp_path / "samples" / "0/1/2/0123")
    assert Path(out).read_bytes() == b"abc"
    plugin.minio.get_object.assert_called_once_with("mwdb", "0/1/2/0123")
