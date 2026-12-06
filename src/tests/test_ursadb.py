"""Unit-tests for the ursadb library."""

import base64
import json
import os
import time
from types import SimpleNamespace

import pytest

from .. import tasks, util
from ..lib import filerecord, yarax
from ..lib.ursadb import (
    QuarantinedDatasetsError,
    UrsaDb,
    decode_path,
    encode_path,
    escape,
)
from ..models.job import Job
from ..models.match import FsPath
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

    agent = tasks.Agent.__new__(tasks.Agent)
    agent.plugins = SimpleNamespace(
        filter=lambda p: p,
        cleanup=lambda: None,
        active_plugins=[],
    )
    job = Job(
        id="job1",
        raw_yara='rule hit { strings: $a = "unique_marker_0xff" condition: $a }',
        submitted=int(time.time()) + 10,
        pinned_ns=time.time_ns() + 10**10,
    )
    matches, filtered, scanned_bytes = agent.execute_yara(
        job, popped.files, {}
    )
    assert filtered == 0
    assert scanned_bytes == len(payload)
    assert len(matches) == 1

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


def test_cli_download_falls_back_on_422_and_checks_status(
    tmp_path, monkeypatch
):
    calls = []
    match = {
        "id": 7,
        "file": "/tmp/sample.bin",
        "meta": {"sha256": {"display_text": "abc123"}},
        "matches": ["r1"],
    }

    def resp(status_code, content=b"", json_data=None):
        def raise_for_status():
            if status_code >= 400:
                raise RuntimeError(f"HTTP {status_code}")

        return SimpleNamespace(
            status_code=status_code,
            content=content,
            json=lambda: json_data,
            raise_for_status=raise_for_status,
        )

    def fake_get(url, params=None):
        calls.append((url, params))
        if url.endswith("/api/matches/j1"):
            payload = (
                {"matches": [], "job": {"status": "done"}}
                if len(calls) > 1
                else {"matches": [match], "job": {"status": "done"}}
            )
            return resp(200, json_data=payload)
        if params and "match_id" in params:
            return resp(422, content=b'{"detail":"missing"}')
        return resp(200, content=b"sample-bytes")

    monkeypatch.setattr(mquery_cli.requests, "get", fake_get)
    settings = mquery_cli.OutputSettings()
    settings.save_to_directory = str(tmp_path)
    mquery_cli.process_job("http://mquery", "j1", settings)
    assert (tmp_path / "abc123").read_bytes() == b"sample-bytes"
    assert calls[2][1] == {
        "job_id": "j1",
        "ordinal": 0,
        "file_path": "/tmp/sample.bin",
    }

    monkeypatch.setattr(
        mquery_cli.requests,
        "get",
        lambda url, params=None: resp(404, content=b"not found"),
    )
    with pytest.raises(RuntimeError, match="HTTP 404"):
        mquery_cli.download_match("http://mquery", "j1", 0, match)
