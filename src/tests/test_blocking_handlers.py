"""Handlers that hit the database must not stall the web server's loop.

FastAPI runs a plain `def` handler or dependency in a thread pool, but an
`async def` one on the event loop itself. A blocking database call in an
`async def` freezes every other request until it returns.
"""

import asyncio
import importlib
import time
from types import SimpleNamespace

import pytest

# Loaded by name: ty checks tests with src/ on the search path, where a
# relative `from .. import app` can't be resolved.
app = importlib.import_module("..app", __package__)

DB_CALL = 0.5


class SlowConfig:
    @property
    def auth_enabled(self):
        time.sleep(DB_CALL)
        return False


class SlowMatches:
    config = SimpleNamespace(auth_enabled=False)

    def get_job_matches(self, job_id):
        time.sleep(DB_CALL)
        return SimpleNamespace(matches=[])


async def call_app(path: str) -> None:
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [],
        "client": ("127.0.0.1", 1),
        "server": ("127.0.0.1", 80),
    }
    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await asyncio.sleep(3600)

    async def send(message):
        pass

    try:
        await app.app(scope, receive, send)
    except Exception:
        pass  # Only the event loop matters here, not the answer.


def loop_stall(path: str) -> float:
    """The longest the event loop was stuck while the request ran."""

    async def scenario():
        request = asyncio.create_task(call_app(path))
        worst = 0.0
        while not request.done():
            start = time.monotonic()
            await asyncio.sleep(0.01)
            worst = max(worst, time.monotonic() - start)
        await request
        return worst

    return asyncio.run(scenario())


@pytest.mark.parametrize(
    "path, fake_db",
    [
        ("/api/job", SimpleNamespace(config=SlowConfig())),
        ("/api/download/files/x", SlowMatches()),
    ],
)
def test_database_calls_do_not_block_the_event_loop(
    monkeypatch, path, fake_db
):
    monkeypatch.setattr(app, "db", fake_db)
    monkeypatch.setattr(
        app,
        "PluginManager",
        lambda *args: SimpleNamespace(
            cleanup=lambda: None, filter=lambda path: path
        ),
    )
    assert loop_stall(path) < DB_CALL / 2
