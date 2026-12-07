"""Raw file paths, from the scan to the stored match, and the CLI."""

import hashlib
import os
import time
from types import SimpleNamespace

import pytest

from .. import scanworker, tasks, util
from ..lib import filerecord, yarax
from ..lib.paths import decode_path, encode_path
from ..models.match import FsPath, Match
from ..utils import mquery as mquery_cli


def test_non_utf8_name_to_scan(tmp_path):
    raw_dir = encode_path(str(tmp_path))
    raw_path = raw_dir + b"/bad\xff\x80name.bin"
    payload = b"unique_marker_0xff_payload"
    with open(raw_path, "wb") as fh:
        fh.write(payload)

    names = [decode_path(raw_path)]
    # Through the real scan process: the name crosses its pipe and its
    # journal.
    try:
        ((name, outcome, meta),) = scanworker.run(
            scanworker.ScanJob(
                "job1",
                'rule hit { strings: $a = "unique_marker_0xff" condition: $a }',
                time.time_ns() + 10**10,
            ),
            names,
            {},
            lambda: None,
        )
    finally:
        scanworker._process.stop()
    assert encode_path(name) == raw_path
    assert outcome.kind == yarax.MATCH and outcome.size == len(payload)
    assert meta["sha256"]
    matches = [Match(file=name, meta=meta, matches=["hit"], context={})]

    fspath = FsPath()
    stored_bytes = fspath.process_bind_param(matches[0].file, None)
    assert stored_bytes == raw_path
    assert fspath.process_result_value(stored_bytes, None) == decode_path(
        raw_path
    )


def test_filesystem_boundary_handles_mixed_utf8_without_locale(
    tmp_path, monkeypatch
):
    raw_dir = encode_path(str(tmp_path))
    raw_path = raw_dir + b"/za\xc5\xbc\xff.bin"
    payload = b"mixed_utf8_nonutf8_payload"
    with open(raw_path, "wb") as fh:
        fh.write(payload)

    decoded = decode_path(raw_path)

    def ascii_locale_fail(_):
        raise UnicodeEncodeError("ascii", "", 0, 1, "ordinal not in range")

    monkeypatch.setattr(os, "fsencode", ascii_locale_fail)

    assert yarax.read_file_stat(decoded)[0] == payload
    assert filerecord.current_stamp(decoded) is not None
    assert util.make_sha256_tag(decoded)["display_text"]
    with tasks.opened_once(decoded) as (fd, handle):
        with open(handle, "rb") as fh:
            assert fh.read() == payload


LEGACY_422 = {
    "detail": [
        {
            "loc": ["query", "file_path"],
            "msg": "field required",
            "type": "value_error.missing",
        }
    ]
}


def cli_server(monkeypatch, by_id, by_path, listing=None):
    """Fake mquery server: `by_id` and `by_path` are (status, body, json)."""
    calls = []

    def fake_get(url, params):
        if "/api/matches/" in url:
            return SimpleNamespace(
                json=lambda: (
                    {"matches": listing, "job": {"status": "done"}}
                    if params["offset"] == 0
                    else {"matches": [], "job": {"status": "done"}}
                )
            )
        calls.append(params)
        status, content, detail = by_id if "match_id" in params else by_path
        return SimpleNamespace(
            status_code=status,
            content=content,
            json=lambda: detail,
            raise_for_status=lambda: (
                None
                if status < 400
                else (_ for _ in ()).throw(RuntimeError(f"HTTP {status}"))
            ),
        )

    monkeypatch.setattr(mquery_cli.requests, "get", fake_get)
    return calls


def cli_match(content):
    return {
        "id": 7,
        "file": "/tmp/sample\ufffd",
        "meta": {
            "sha256": {"display_text": hashlib.sha256(content).hexdigest()}
        },
    }


def test_cli_download_falls_back_only_on_legacy_missing_parameter(monkeypatch):
    data = b"sample-bytes"
    calls = cli_server(monkeypatch, (422, b"", LEGACY_422), (200, data, None))
    assert (
        mquery_cli.download_match("http://m", "j1", 3, cli_match(data)) == data
    )
    assert calls[1] == {
        "job_id": "j1",
        "ordinal": 3,
        "file_path": "/tmp/sample\ufffd",
    }

    # Any other 422 is a real refusal, not an old server.
    calls = cli_server(
        monkeypatch, (422, b"", {"detail": "bad id"}), (200, data, None)
    )
    with pytest.raises(RuntimeError, match="HTTP 422"):
        mquery_cli.download_match("http://m", "j1", 3, cli_match(data))
    assert len(calls) == 1

    cli_server(monkeypatch, (422, b"", LEGACY_422), (404, b"", None))
    with pytest.raises(RuntimeError, match="HTTP 404"):
        mquery_cli.download_match("http://m", "j1", 3, cli_match(data))


def test_cli_refuses_bytes_with_the_wrong_sha256(tmp_path, monkeypatch):
    # An old server maps U+FFFD to some other file with the same display name.
    cli_server(
        monkeypatch, (422, b"", LEGACY_422), (200, b"another file", None)
    )
    match = cli_match(b"wanted file")
    with pytest.raises(RuntimeError, match="does not match"):
        mquery_cli.download_match("http://m", "j1", 0, match)

    cli_server(
        monkeypatch,
        (200, b"another file", None),
        (200, b"another file", None),
        listing=[match],
    )
    settings = mquery_cli.OutputSettings()
    settings.save_to_directory = str(tmp_path)
    with pytest.raises(RuntimeError, match="does not match"):
        mquery_cli.process_job("http://m", "j1", settings)
    assert list(tmp_path.iterdir()) == []
