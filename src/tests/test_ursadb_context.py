"""UrsaDb must share one zmq context per process (and not across fork)."""

import importlib
import json
import sys
import threading
from pathlib import Path
from unittest import mock

import pytest  # type: ignore
import zmq  # type: ignore

_src = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_src.parent))
ursadb = importlib.import_module(f"{_src.name}.lib.ursadb")


@pytest.fixture(autouse=True)
def fresh_context(monkeypatch):
    monkeypatch.setattr(ursadb, "_context", None)


def serve(endpoint, n):
    """Answer n requests on a REP socket, in the background."""
    ctx = zmq.Context()
    sock = ctx.socket(zmq.REP)
    sock.bind(endpoint)

    def run():
        for _ in range(n):
            sock.recv_string()
            sock.send_string(json.dumps({"result": {}}))
        sock.close(linger=0)
        ctx.term()

    t = threading.Thread(target=run)
    t.start()
    return t


def test_one_context_for_many_calls(tmp_path):
    endpoint = f"ipc://{tmp_path}/sock"
    server = serve(endpoint, 6)
    db = ursadb.UrsaDb(endpoint)
    with mock.patch.object(ursadb.zmq, "Context", wraps=zmq.Context) as ctor:
        for _ in range(3):
            db.status()
        db2 = ursadb.UrsaDb(endpoint)
        for _ in range(3):
            db2.status()
    server.join()
    assert ctor.call_count == 1


def test_context_is_shared_between_threads():
    seen = []
    threads = [
        threading.Thread(target=lambda: seen.append(ursadb.get_context()))
        for _ in range(8)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len({id(c) for c in seen}) == 1


def test_context_is_not_reused_after_fork():
    first = ursadb.get_context()
    with mock.patch.object(ursadb.os, "getpid", return_value=-5):
        assert ursadb.get_context() is not first
