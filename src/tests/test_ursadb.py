"""Unit-tests for the ursadb library."""

import base64
import hashlib
import json
import os
import time
from types import SimpleNamespace

import pytest

from .. import scanworker, tasks, util
from ..lib import filerecord, yarax
from ..lib.ursadb import (
    QuarantinedDatasetsError,
    UrsaDb,
    decode_path,
    encode_path,
    escape,
)
from ..models.match import FsPath, Match
from ..utils import mquery as mquery_cli


@pytest.fixture
def reply(monkeypatch):
    def setup(request, response):
        def execute(self, command, *args, **kwargs):
            assert command == request
            return response

        monkeypatch.setattr(UrsaDb, "_UrsaDb__execute", execute)
        return UrsaDb("inproc://unused")

    return setup


def test_successful_iterator_pop(reply):
    db = reply(
        'iterator "iter_id" pop 3;',
        {
            "result": {
                "files": ["hmm", "xyz", "www"],
                "iterator_position": 3,
                "total_files": 100,
            }
        },
    )
    result = db.pop("iter_id", 3)
    assert not result.iterator_empty
    assert result.files == ["hmm", "xyz", "www"]
    assert not result.was_locked


def test_incomplete_iterator_pop(reply):
    db = reply(
        'iterator "iter_id" pop 3;',
        {
            "result": {
                "files": ["hmm"],
                "iterator_position": 3,
                "total_files": 100,
            }
        },
    )
    with pytest.raises(RuntimeError, match="pop"):
        db.pop("iter_id", 3)


def test_iterator_pop_error(reply):
    db = reply(
        'iterator "iter_id" pop 3;',
        {"error": {"message": "something didn't work"}},
    )
    with pytest.raises(RuntimeError, match="something didn't work"):
        db.pop("iter_id", 3)


def test_locked_iterator(reply):
    db = reply(
        'iterator "iter_id" pop 3;',
        {
            "error": {
                "message": "Can't acquire lock, try again later",
                "retry": True,
            }
        },
    )
    result = db.pop("iter_id", 3)
    assert not result.iterator_empty
    assert result.files == []
    assert result.was_locked


def test_iterator_file_listing_requests_exact_remainder(monkeypatch):
    db = UrsaDb("inproc://unused")
    responses = {
        "select into iterator {};": {
            "result": {"mode": "iterator", "iterator": "i", "file_count": 3}
        },
        'iterator "i" pop 2;': {
            "result": {
                "files": ["a", "b"],
                "iterator_position": 2,
                "total_files": 3,
            }
        },
        'iterator "i" pop 1;': {
            "result": {
                "files": ["c"],
                "iterator_position": 3,
                "total_files": 3,
            }
        },
    }
    monkeypatch.setattr(
        db, "_UrsaDb__execute", lambda cmd, **kwargs: responses.pop(cmd)
    )
    assert list(db.iter_files("{}", 2)) == ["a", "b", "c"]
    assert not responses


def test_query(reply):
    db = reply(
        'select into iterator "abc";',
        {"result": {"mode": "iterator", "iterator": "it", "file_count": 2}},
    )
    result = db.query('"abc"')
    assert result["iterator"] == "it"
    assert result["file_count"] == 2


def test_query_with_quarantined_datasets_fails(reply):
    db = reply(
        'select into iterator "abc";',
        {
            "result": {
                "mode": "iterator",
                "iterator": "it",
                "file_count": 0,
                "quarantined_datasets": ["set.1.db.ursa", "set.2.db.ursa"],
            }
        },
    )
    with pytest.raises(QuarantinedDatasetsError) as error:
        db.query('"abc"')
    assert error.value.datasets == ["set.1.db.ursa", "set.2.db.ursa"]
    assert "set.1.db.ursa, set.2.db.ursa" in str(error.value)


def test_topology_with_quarantined_datasets_cannot_be_pinned(reply):
    db = reply(
        "topology;",
        {"result": {"datasets": {}, "quarantined_datasets": ["set.1"]}},
    )
    with pytest.raises(QuarantinedDatasetsError):
        db.searchable_datasets([])


@pytest.mark.parametrize(
    "response",
    [
        # Not the refusal ursadb sends before it touches the iterator.
        {"error": {"retry": True}, "result": {"files": []}},
        {"error": "locked"},
        {"error": {"retry": "true", "message": "locked"}},
        # Some other error that happens to say "retry": nobody knows
        # whether ursadb had moved the iterator by then.
        {"error": {"retry": True, "message": "disk is full"}},
    ],
)
def test_only_a_clean_lock_refusal_is_retryable(reply, response):
    db = reply('iterator "iter_id" pop 1;', response)
    with pytest.raises(RuntimeError):
        db.pop("iter_id", 1)


@pytest.mark.parametrize("name", ["", " ", "a\nb", "a\x00b", "a\rb"])
def test_pop_rejects_names_no_index_can_hold(reply, name):
    db = reply(
        'iterator "iter_id" pop 1;',
        {
            "result": {
                "files": [name],
                "iterator_position": 1,
                "total_files": 1,
            }
        },
    )
    with pytest.raises(RuntimeError, match="pop"):
        db.pop("iter_id", 1)


def test_send_and_receive_share_one_deadline(monkeypatch):
    """A command gets its timeout once, not once per socket call."""
    from ..lib import ursadb

    options = []
    clock = [100.0]

    class Socket:
        def setsockopt(self, option, value):
            options.append((option, value))

        def connect(self, address):
            pass

        def send_string(self, command):
            clock[0] += 1.5  # The send alone took that long.

        def recv_string(self):
            return '{"result": {}}'

        def close(self):
            pass

    monkeypatch.setattr(
        ursadb,
        "get_context",
        lambda: SimpleNamespace(socket=lambda kind: Socket()),
    )
    monkeypatch.setattr(ursadb.time, "monotonic", lambda: clock[0])
    UrsaDb("tcp://unused")._UrsaDb__execute("ping;", recv_timeout=5000)
    assert (ursadb.zmq.SNDTIMEO, 2000) in options
    assert (ursadb.zmq.RCVTIMEO, 3500) in options


def test_pop_decodes_raw_names_without_status(monkeypatch):
    raw_bad = b"/tmp/bad\xff\x80name"
    replies = [
        {
            "result": {
                "files": ["/tmp/bad\\xff\\x80name", "/tmp/zażółć"],
                "iterator_position": 2,
                "total_files": 4,
            }
        },
        {
            "result": {
                "files": ["/tmp/bad\\xff\\x80name", "/tmp/zażółć"],
                "raw_names": {"0": base64.b64encode(raw_bad).decode("ascii")},
                "iterator_position": 4,
                "total_files": 4,
            }
        },
    ]
    seen = []
    db = UrsaDb("inproc://unused")

    def execute(cmd, **kwargs):
        seen.append(cmd)
        assert cmd != "status;"
        return json.loads(json.dumps(replies.pop(0)))

    monkeypatch.setattr(db, "_UrsaDb__execute", execute)
    first = db.pop("it", 2)
    second = db.pop("it", 2)
    assert first.files == ["/tmp/bad\\xff\\x80name", "/tmp/zażółć"]
    assert second.files == ["/tmp/bad\udcff\udc80name", "/tmp/zażółć"]
    assert len(seen) == 2


@pytest.mark.parametrize(
    "raw_names",
    [
        ["not-a-dict"],
        {"1": "L3RtcC9h"},
        {"bad": "L3RtcC9h"},
        {"0": "not_base64!"},
        {"0": base64.b64encode(b"bad\nname").decode("ascii")},
    ],
)
def test_pop_rejects_invalid_raw_names(reply, raw_names):
    db = reply(
        'iterator "iter_id" pop 1;',
        {
            "result": {
                "files": ["/tmp/bad\\xffname"],
                "raw_names": raw_names,
                "iterator_position": 1,
                "total_files": 1,
            }
        },
    )
    with pytest.raises(RuntimeError, match="raw_names"):
        db.pop("iter_id", 1)


def test_pop_rejects_high_surrogates(reply):
    db = reply(
        'iterator "iter_id" pop 1;',
        {
            "result": {
                "files": ["/tmp/bad\ud800name"],
                "iterator_position": 1,
                "total_files": 1,
            }
        },
    )
    with pytest.raises(RuntimeError, match="pop"):
        db.pop("iter_id", 1)


def test_non_utf8_wire_to_scan(tmp_path, monkeypatch):
    raw_dir = encode_path(str(tmp_path))
    raw_path = raw_dir + b"/bad\xff\x80name.bin"
    payload = b"unique_marker_0xff_payload"
    with open(raw_path, "wb") as fh:
        fh.write(payload)

    wire_reply = {
        "result": {
            "files": [str(tmp_path) + "/bad\\xff\\x80name.bin"],
            "raw_names": {"0": base64.b64encode(raw_path).decode("ascii")},
            "iterator_position": 1,
            "total_files": 1,
        }
    }

    ursa = UrsaDb("inproc://unused")
    monkeypatch.setattr(
        ursa,
        "_UrsaDb__execute",
        lambda cmd, **kwargs: json.loads(json.dumps(wire_reply)),
    )
    popped = ursa.pop("it", 1)
    assert encode_path(popped.files[0]) == raw_path

    # Through the real scan process: the name crosses its pipe and its
    # journal.
    try:
        ((name, outcome, meta),) = scanworker.run(
            scanworker.ScanJob(
                "job1",
                'rule hit { strings: $a = "unique_marker_0xff" condition: $a }',
                time.time_ns() + 10**10,
            ),
            popped.files,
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
    assert escape(decoded).endswith('\\xc5\\xbc\\xff.bin"')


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
