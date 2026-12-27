"""Tests that touch the database run on Postgres, the only database
mquery runs on. Set MQUERY_TEST_DATABASE_URL to a throwaway database (it
gets wiped), or have Postgres installed (initdb and pg_ctl) and a
throwaway server is started for the run."""

import glob
import importlib
import os
import shutil
import subprocess
import tempfile
import time
from collections import Counter
from contextlib import contextmanager

from psycopg2.extensions import TRANSACTION_STATUS_INERROR
import pytest
from sqlalchemy import create_engine, event, text

URL_VARIABLE = "MQUERY_TEST_DATABASE_URL"
# The test image builds the ursadb engine in, so there a missing engine is a
# failure, not a reason to skip.
REQUIRE_URSADB = bool(os.environ.get("MQUERY_REQUIRE_URSADB"))


def ursadb_or_skip():
    """The ursadb binding, or a skip when it isn't installed."""
    if REQUIRE_URSADB:
        return importlib.import_module("ursadb")
    return pytest.importorskip("ursadb")


def _postgres_tool(name):
    found = shutil.which(name)
    if found:
        return found
    candidates = sorted(glob.glob(f"/usr/lib/postgresql/*/bin/{name}"))
    return candidates[-1] if candidates else None


def _start_postgres(tmp):
    """Start a throwaway server in `tmp`, listening on a Unix socket there
    and on no TCP port. Returns its URL and a function that stops it, or
    None when it can't be started here."""
    initdb, pg_ctl = _postgres_tool("initdb"), _postgres_tool("pg_ctl")
    if not initdb or not pg_ctl or os.geteuid() == 0:
        return None  # initdb refuses to run as root.
    data = os.path.join(tmp, "data")
    log = os.path.join(tmp, "log")

    def stop():
        subprocess.run(
            [pg_ctl, "-D", data, "-m", "immediate", "stop"],
            capture_output=True,
        )

    try:
        subprocess.run(
            [
                initdb,
                "-D",
                data,
                "-U",
                "postgres",
                "--auth=trust",
                "-E",
                "UTF8",
            ],
            check=True,
            capture_output=True,
        )
        options = f"-k {tmp} -c listen_addresses='' -c fsync=off"
        subprocess.run(
            [pg_ctl, "-D", data, "-o", options, "-l", log, "-w", "start"],
            check=True,
            capture_output=True,
        )
        engine = create_engine(f"postgresql://postgres@/postgres?host={tmp}")
        with engine.connect() as connection:
            connection.execution_options(isolation_level="AUTOCOMMIT")
            connection.execute(text("CREATE DATABASE mqtest"))
        engine.dispose()
    except Exception as exc:
        stop()
        said = ""
        if os.path.exists(log):
            with open(log, errors="replace") as fh:
                said = fh.read()[-2000:]
        raise RuntimeError(f"Could not start Postgres: {exc}\n{said}") from exc
    return f"postgresql://postgres@/mqtest?host={tmp}", stop


@pytest.fixture(scope="session")
def database_url():
    if os.environ.get(URL_VARIABLE):
        yield os.environ[URL_VARIABLE]
        return
    tmp = tempfile.mkdtemp(prefix="mquery-test-pg-")
    stop = None
    try:
        started = _start_postgres(tmp)
        if started is None:
            pytest.fail(
                f"These tests need Postgres: set {URL_VARIABLE} to a "
                "throwaway database, or install Postgres (initdb, pg_ctl) "
                "and run them as a user other than root"
            )
        url, stop = started
        os.environ[URL_VARIABLE] = url  # For the alembic subprocesses.
        yield url
    finally:
        if stop is not None:
            stop()
        os.environ.pop(URL_VARIABLE, None)
        shutil.rmtree(tmp, ignore_errors=True)


@pytest.fixture(autouse=True)
def forget_corpus_totals():
    """Each test starts on a new catalog, so totals cached for another
    one's ids don't apply."""
    importlib.import_module("..lanes", __package__)._corpus.clear()
    importlib.import_module("..costestimate", __package__).forget()


@pytest.fixture(autouse=True)
def workers_select(monkeypatch):
    """Workers do every select, as they do big ones: tests look at a
    search between its submission and its select. Those of the selects a
    submission does itself set ADMIT_FILES."""
    db = importlib.import_module("..db", __package__)
    monkeypatch.setattr(db, "ADMIT_FILES", -1)


def move_clock(engine, moved):
    """From here on, every statement that reads the time claims are measured
    by reads what `moved` makes of it: a function of SQL to SQL."""
    clock = importlib.import_module("..db", __package__).CLOCK
    prepared = {}

    def asked(conn, cursor, statement, params, context, many):
        if statement.startswith("PREPARE ") and clock in statement:
            prepared[statement.split()[1]] = statement.replace("%", "%%")
        for name, prepare in prepared.items():
            if f"EXECUTE {name}(" in statement:
                statement = f"DEALLOCATE {name}; {prepare}; {statement}"
        if clock in statement:
            statement = statement.replace(clock, f"({moved(clock)})")
        return statement, params

    event.listen(engine, "before_cursor_execute", asked, retval=True)


@contextmanager
def rows_read(engine):
    """The rows of each table that `engine` reads in the meantime, by
    transactions that do not fail."""
    before, read = {}, Counter()

    def rows(raw):
        with raw.cursor() as cursor:
            cursor.execute(
                "SELECT relname, seq_tup_read + coalesce(idx_tup_fetch, 0)"
                " FROM pg_stat_xact_user_tables"
            )
            return Counter(dict(cursor.fetchall()))

    def begin(conn):
        raw = conn.connection.driver_connection
        before[raw] = rows(raw)

    def end(conn):
        raw = conn.connection.driver_connection
        start = before.pop(raw, None)
        failed = raw.info.transaction_status == TRANSACTION_STATUS_INERROR
        if start is not None and not failed:
            read.update(rows(raw) - start)

    hooks = ("begin", begin), ("commit", end), ("rollback", end)
    for name, hook in hooks:
        event.listen(engine, name, hook)
    try:
        yield read
    finally:
        for name, hook in hooks:
            event.remove(engine, name, hook)


def reset_database(engine):
    """An empty database for the models to be created in."""
    with engine.begin() as connection:
        connection.execute(text("drop schema public cascade"))
        connection.execute(text("create schema public"))
        connection.execute(
            text(
                "CREATE TYPE jobstatus AS ENUM ('done', 'new', "
                "'cancelled', 'processing', 'incomplete')"
            )
        )


def one_by_one(scanner, files, stamps, at, largest, limit, slot):
    """FileScanner.scan_files, if every file needed a closer look."""
    slot[0], slot[1] = at, time.monotonic() + limit
    return at, None, None


def scan_here(db, job, files, records):
    """The scan process's work, done in this process: what scanworker.run
    has of it, and the rest of its reply."""
    scanworker = importlib.import_module("..scanworker", __package__)
    state = scanworker.ProcessState(db)
    listed, error, *reply, done = scanworker.scan_batch(
        state, job, files, records
    )
    results = scanworker.ScanResults()
    results.settle(done, scanworker.settle((listed, error)), state.slot)
    return results, reply
