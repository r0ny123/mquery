"""Unit-tests for the ursadb library."""

from types import SimpleNamespace

import pytest

from ..lib.ursadb import QuarantinedDatasetsError, UrsaDb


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
