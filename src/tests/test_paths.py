"""Raw file paths, from the scan to the stored match, and the CLI."""

import hashlib
import os
import time
from functools import partial

import httpx
import pytest

from mquery_client import Client

from .. import scanworker, tasks
from ..lib import yarax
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
    with tasks.opened_once(decoded) as fd:
        assert os.pread(fd, len(payload) + 1, 0) == payload


def cli_server(monkeypatch, content, listing=()):
    """Fake mquery server serving `listing` and downloading `content`."""
    job = {"status": "done", "retry_at": None}

    def handle(request):
        if request.url.path == "/api/matches/j1":
            matches = [] if request.url.params.get("after") else listing
            cursor = matches[-1]["id"] if matches else None
            return httpx.Response(
                200,
                json={"job": job, "matches": matches, "next_cursor": cursor},
            )
        assert request.url.path == "/api/download"
        assert dict(request.url.params) == {"job_id": "j1", "match_id": "7"}
        return httpx.Response(200, content=content)

    monkeypatch.setattr(
        mquery_cli,
        "Client",
        partial(Client, transport=httpx.MockTransport(handle)),
    )


def cli_match(content):
    return {
        "id": 7,
        "file": "/tmp/sample\ufffd",
        "meta": {
            "sha256": {"display_text": hashlib.sha256(content).hexdigest()}
        },
        "matches": ["rule"],
    }


def test_cli_downloads_by_match_id(monkeypatch):
    data = b"sample-bytes"
    cli_server(monkeypatch, data)
    assert mquery_cli.download_match("http://m", "j1", cli_match(data)) == data


def test_cli_refuses_bytes_with_the_wrong_sha256(tmp_path, monkeypatch):
    match = cli_match(b"wanted file")
    cli_server(monkeypatch, b"another file", [match])
    with pytest.raises(RuntimeError, match="does not match"):
        mquery_cli.download_match("http://m", "j1", match)

    settings = mquery_cli.OutputSettings()
    settings.save_to_directory = str(tmp_path)
    with pytest.raises(RuntimeError, match="does not match"):
        mquery_cli.process_job("http://m", "j1", settings)
    assert list(tmp_path.iterdir()) == []


def test_cli_process_job_streams_and_returns_status(monkeypatch, capsys):
    cli_server(monkeypatch, b"", [cli_match(b"x")])
    assert (
        mquery_cli.process_job("http://m", "j1", mquery_cli.OutputSettings())
        == "done"
    )
    assert len(capsys.readouterr().out.split()) == 1


@pytest.mark.parametrize("status, code", [("done", None), ("cancelled", 2)])
def test_cli_script_exit_code_follows_final_status(
    monkeypatch, capsys, status, code
):
    replies = iter(
        [
            {"status": "processing", "retry_at": None},
            {"status": status, "retry_at": None},
        ]
    )

    def handle(request):
        return httpx.Response(
            200,
            json={"job": next(replies), "matches": [], "next_cursor": None},
        )

    monkeypatch.setattr(
        mquery_cli,
        "Client",
        partial(Client, transport=httpx.MockTransport(handle)),
    )
    monkeypatch.setattr(mquery_cli.time, "sleep", lambda _: None)
    monkeypatch.setattr("sys.argv", ["mquery", "--job", "j1"])
    if code is None:
        mquery_cli.main()
    else:
        with pytest.raises(SystemExit) as exc:
            mquery_cli.main()
        assert exc.value.code == code
        assert status in capsys.readouterr().err
