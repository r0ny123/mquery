"""S3 plugin must not let a crafted path escape the target directory."""

import importlib
import io
import os
import sys
import time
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


def plugin_config(tmp_path):
    return {
        "s3_host": "localhost:9000",
        "s3_access_key": "a",
        "s3_secret_key": "b",
        "s3_secure": "false",
        "s3_bucket": "mwdb",
        "s3_source_dir": "/s3/mwdb/",
        "s3_target_dir": str(tmp_path / "samples"),
    }


@pytest.fixture
def plugin(tmp_path):
    (tmp_path / "samples").mkdir()
    p = s3_plugin.S3Plugin(mock.MagicMock(), plugin_config(tmp_path))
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


class Body(io.BytesIO):
    """An S3 response: a stream, and the length S3 announced for it."""

    def __init__(self, sent, announced=None):
        super().__init__(sent)
        size = len(sent) if announced is None else announced
        self.headers = {"Content-Length": str(size)}

    def release_conn(self):
        pass


def staged_files(tmp_path):
    return [
        p
        for p in (tmp_path / "samples").rglob("*")
        if p.is_file() and p.name != s3_plugin.LOCK_NAME
    ]


def test_normal_path_still_downloads(plugin, tmp_path):
    plugin.minio.get_object.return_value = Body(b"abc")
    path = "/s3/mwdb/0/1/2/0123"
    out = plugin.filter(path, path)
    assert Path(out).read_bytes() == b"abc"
    assert out.endswith("/0/1/2/0123")
    # In this instance's own directory, not at a path others share.
    assert Path(out).is_relative_to(tmp_path / "samples" / ".mquery-s3")
    plugin.minio.get_object.assert_called_once_with("mwdb", "0/1/2/0123")
    plugin.cleanup()
    assert staged_files(tmp_path) == []


def test_download_that_stops_early_is_not_a_file(plugin, tmp_path):
    # S3 announced 10 bytes and the stream ended after 4 without an error.
    plugin.minio.get_object.return_value = Body(b"MARK", announced=10)
    path = "/s3/mwdb/sample"
    with pytest.raises(RuntimeError, match="downloading"):
        plugin.filter(path, path)
    assert staged_files(tmp_path) == []
    # Asking again fetches again; nothing half-written is handed out.
    plugin.minio.get_object.return_value = Body(b"MARKER_ABC")
    assert Path(plugin.filter(path, path)).read_bytes() == b"MARKER_ABC"


def test_size_comes_from_stat_when_the_response_has_none(plugin):
    body = Body(b"abc")
    body.headers = {}
    plugin.minio.get_object.return_value = body
    plugin.minio.stat_object.return_value = mock.MagicMock(size=5)
    path = "/s3/mwdb/sample"
    with pytest.raises(RuntimeError):
        plugin.filter(path, path)
    plugin.minio.stat_object.assert_called_once_with("mwdb", "sample")


def test_leftover_of_a_killed_download_is_never_reused(plugin, tmp_path):
    # What a process killed in the middle of a download used to leave
    # behind: a truncated file at the path the next scan would look at.
    target = tmp_path / "samples"
    (target / "sample").write_bytes(b"MARK")
    dead = target / ".mquery-s3" / "tmpdead"
    dead.mkdir(parents=True)
    (dead / "sample").write_bytes(b"MARK")
    plugin.minio.get_object.return_value = Body(b"MARKER_ABC")
    path = "/s3/mwdb/sample"
    assert Path(plugin.filter(path, path)).read_bytes() == b"MARKER_ABC"
    plugin.minio.get_object.assert_called_once()


def test_two_fetchers_do_not_share_or_delete_each_others_file(
    plugin, tmp_path
):
    other = s3_plugin.S3Plugin(mock.MagicMock(), plugin_config(tmp_path))
    other.minio = mock.MagicMock()
    path = "/s3/mwdb/sample"
    plugin.minio.get_object.return_value = Body(b"content")
    other.minio.get_object.return_value = Body(b"content")
    mine, theirs = plugin.filter(path, path), other.filter(path, path)
    assert mine != theirs
    other.cleanup()
    assert Path(mine).read_bytes() == b"content"


def test_indexed_staging_path_resolves_after_cleanup(plugin, tmp_path):
    path = "/s3/mwdb/nested/item"
    plugin.minio.get_object.return_value = Body(b"content")
    stored = plugin.filter(path, path)
    plugin.cleanup()
    plugin.minio.get_object.return_value = Body(b"content")
    again = plugin.filter(stored, stored)
    assert Path(again).read_bytes() == b"content"
    assert plugin.minio.get_object.call_args_list == [
        mock.call("mwdb", "nested/item"),
        mock.call("mwdb", "nested/item"),
    ]


def old(path, seconds=None):
    then = time.time() - (seconds or 2 * s3_plugin.STALE_STAGING_SECONDS)
    os.utime(path, (then, then))


def test_stale_staging_folders_are_swept_at_start(tmp_path):
    target = tmp_path / "samples"
    root = target / ".mquery-s3"
    stale, fresh = root / "tmpstale", root / "tmpfresh"
    for folder in (stale, fresh):
        (folder / "sub").mkdir(parents=True)
        (folder / "sub" / "sample").write_bytes(b"x")
    (root / "notes.txt").write_text("not a staging folder")
    old(stale)
    (target / "sample").write_bytes(b"kept")

    s3_plugin.S3Plugin(mock.MagicMock(), plugin_config(tmp_path))

    assert not stale.exists()
    assert (fresh / "sub" / "sample").exists()
    assert (root / "notes.txt").exists()
    assert (target / "sample").read_bytes() == b"kept"


def test_idle_live_instance_keeps_its_files(plugin, tmp_path):
    # An indexer can sit on staged files for longer than the threshold
    # (ursadb busy). A second instance starting must not take them.
    plugin.minio.get_object.return_value = Body(b"MARKER_ABC")
    staged = Path(plugin.filter("/s3/mwdb/sample", "/s3/mwdb/sample"))
    old(plugin.staging_dir.name)
    old(staged.parent)
    s3_plugin.S3Plugin(mock.MagicMock(), plugin_config(tmp_path))
    assert staged.read_bytes() == b"MARKER_ABC"
    # Once it is done (or killed) its folder is fair game.
    folder = Path(plugin.staging_dir.name)
    os.close(plugin._lock_fd)
    plugin._lock_fd = None
    old(folder)
    s3_plugin._swept_roots.clear()
    s3_plugin.S3Plugin(mock.MagicMock(), plugin_config(tmp_path))
    assert not folder.exists()


def test_folder_is_kept_when_the_lock_cannot_be_tested(plugin, tmp_path):
    plugin.minio.get_object.return_value = Body(b"MARKER_ABC")
    plugin.filter("/s3/mwdb/sample", "/s3/mwdb/sample")
    folder = Path(plugin.staging_dir.name)
    os.close(plugin._lock_fd)
    plugin._lock_fd = None
    old(folder)
    s3_plugin._swept_roots.clear()
    with mock.patch.object(s3_plugin.fcntl, "flock", side_effect=OSError):
        s3_plugin.S3Plugin(mock.MagicMock(), plugin_config(tmp_path))
    assert folder.exists()


def test_sweep_threshold_is_configurable(tmp_path):
    root = tmp_path / "samples" / ".mquery-s3"
    young = root / "tmpyoung"
    young.mkdir(parents=True)
    old(young, 2 * 3600)
    config = dict(plugin_config(tmp_path), s3_stale_staging_hours="1")
    s3_plugin.S3Plugin(mock.MagicMock(), config)
    assert not young.exists()
