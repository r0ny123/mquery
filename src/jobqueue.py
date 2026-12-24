"""What a worker process needs around the Postgres work queue: a step
timeout, a heartbeat that keeps its lease, and a way to sleep until there
is work."""

import logging
import selectors
import signal
import threading
from contextlib import contextmanager
from time import sleep
from typing import Any, Callable, Generator, Optional

from sqlalchemy.engine import Engine

CHANNEL = "mquery_queue"
# For the indexers: an add has registered its last file.
FILES_ADDED = "mquery_files_added"
# Seconds an idle worker waits before it looks for work again, when no
# notification woke it up earlier (one may have been missed).
POLL_SECONDS = 1.0


class StepTimeout(Exception):
    """A step ran past its timeout. Raised in the worker's main thread."""


@contextmanager
def time_limit(seconds: int) -> Generator[Callable[..., None], None, None]:
    """Raise StepTimeout in this thread after `seconds`. Like the death
    penalty of a queue worker, it lands between two Python instructions,
    so code that blocks in C is stopped when it comes back. The lease
    deadline covers a step that never comes back at all.

    Yields a function that starts the `seconds` (or as many as it is
    given, if more) over, for a step that renews its deadline as it makes
    progress."""
    if (
        seconds <= 0
        or threading.current_thread() is not threading.main_thread()
    ):
        yield lambda at_least=0: None
        return

    def expire(signum, frame):
        raise StepTimeout(f"Search step ran past its timeout of {seconds} s")

    def renew(at_least: float = 0) -> None:
        signal.setitimer(signal.ITIMER_REAL, max(seconds, at_least))

    previous = signal.signal(signal.SIGALRM, expire)
    renew()
    try:
        yield renew
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class Heartbeat:
    """Extend a lease every `interval` seconds from a thread of its own,
    until stopped or until the lease is found gone."""

    def __init__(self, beat: Callable[[], bool], interval: float) -> None:
        self.beat = beat
        self.interval = interval
        self.lost = threading.Event()
        """Set once the lease is found gone."""
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                if not self.beat():
                    self.lost.set()
                    return
            except Exception:
                # The database is away for a moment. The lease may still
                # run out, and then the step is fenced off anyway.
                logging.exception("Heartbeat failed")

    def __enter__(self) -> "Heartbeat":
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        self._thread.join()


def serve(
    engine: Engine,
    work_once: Callable[[], bool],
    stopping: Callable[[], bool] = lambda: False,
) -> None:
    """Body of a worker process: run `work_once` until told to stop, and
    sleep until there is work whenever it found none."""
    waiter = Waiter(engine)
    try:
        while not stopping():
            try:
                busy = work_once()
            except Exception:
                logging.exception("Cannot take work from the queue")
                busy = False
            if not busy:
                waiter.wait(POLL_SECONDS)
    finally:
        waiter.close()


class Waiter:
    """Sleep until new work is queued (a Postgres NOTIFY on `channel`) or
    `timeout` passes.

    The LISTEN connection is switched to autocommit, so it never goes
    back to the engine's pool: closing it closes it for good."""

    def __init__(self, engine: Engine, channel: str = CHANNEL) -> None:
        self.engine = engine
        self.channel = channel
        self.connection: Optional[Any] = None

    def _listen(self):
        if self.connection is None:
            connection = self.engine.raw_connection()
            try:
                dbapi: Any = connection.dbapi_connection
                dbapi.autocommit = True
                with dbapi.cursor() as cursor:
                    cursor.execute(f"LISTEN {self.channel}")
            except BaseException:
                _discard(connection)
                raise
            self.connection = connection
        return self.connection

    def wait(self, timeout: float) -> None:
        try:
            connection = self._listen()
        except Exception:
            logging.exception("Cannot listen for queue notifications")
            connection = None
        if connection is None:
            sleep(timeout)
            return
        dbapi = connection.dbapi_connection  # type: ignore
        try:
            if not dbapi.notifies:
                # Not select.select: it fails for descriptors past 1023.
                with selectors.DefaultSelector() as selector:
                    selector.register(dbapi, selectors.EVENT_READ)
                    selector.select(timeout)
            dbapi.poll()
            dbapi.notifies.clear()
        except Exception:
            logging.exception("Lost the queue notification connection")
            self.close()
            sleep(timeout)

    def close(self) -> None:
        if self.connection is not None:
            _discard(self.connection)
            self.connection = None


def _discard(connection: Any) -> None:
    """Close a pooled connection for good instead of returning it."""
    try:
        connection.invalidate()
    except Exception:
        logging.exception("Cannot close the queue notification connection")
