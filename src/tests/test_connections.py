"""The statements that connections to Postgres prepare."""

from contextlib import ExitStack

import pytest
from sqlalchemy import String, bindparam, create_engine, event, func, text
from sqlalchemy.exc import NotSupportedError, OperationalError
from sqlmodel import select

from .. import db as dbmodule
from ..config import app_config
from ..db import Database
from ..lib.prepared import Prepared

PID = Prepared("pid", "SELECT pg_backend_pid(), CAST(:value AS text)")
# The same from SQLAlchemy, as those that select models are.
OWN = Prepared(
    "own", select(func.pg_backend_pid(), bindparam("value", type_=String))
)


@pytest.fixture
def db(database_url, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", database_url)
    app_config.database.clear_cache()
    db = Database()
    yield db
    db.engine.dispose()
    app_config.database.clear_cache()


@pytest.fixture
def other(database_url):
    engine = create_engine(database_url)
    with engine.connect() as connection:
        yield connection
    engine.dispose()


def connections(db, statement=PID, some=2):
    """The connections that `some` sessions at once get, by process."""
    with ExitStack() as stack:
        sessions = [stack.enter_context(db.session()) for _ in range(some)]
        asked = [
            statement(session, value="100%").one() for session in sessions
        ]
    assert [value for _, value in asked] == ["100%"] * some
    return {pid for pid, _ in asked}


@pytest.mark.parametrize("statement", [PID, OWN])
def test_a_statement_is_prepared_once_by_each_connection(db, statement):
    ran = []

    def note(conn, cursor, statement, *_):
        ran.append(statement.split()[0])

    event.listen(db.engine, "before_cursor_execute", note)
    assert connections(db, statement) == connections(db, statement)
    assert sorted(ran) == ["EXECUTE"] * 4 + ["PREPARE"] * 2


def test_the_connections_of_a_burst_are_kept(db):
    """A new one would have to plan every statement again."""
    assert connections(db, some=12) == connections(db, some=12)


def test_connections_left_idle_are_pinged(db, monkeypatch):
    pinged, ping = [], db.engine.dialect.do_ping
    monkeypatch.setattr(
        db.engine.dialect, "do_ping", lambda c: pinged.append(c) or ping(c)
    )
    connections(db)
    connections(db)
    assert not pinged
    monkeypatch.setattr(dbmodule, "PING_IDLE", 0)
    connections(db)
    assert len(pinged) == 2


def test_a_new_connection_prepares_its_own(db, other, monkeypatch):
    """As all have to after a restart of Postgres, which they learn of by a
    ping."""
    monkeypatch.setattr(dbmodule, "PING_IDLE", 0)
    ended = connections(db)
    end = text("SELECT pg_terminate_backend(:pid, 5000)")
    for pid in ended:
        assert other.execute(end, {"pid": pid}).scalar()
    assert not connections(db) & ended


def test_a_lost_connection_costs_one_read_not_the_whole_pool(
    db, other, monkeypatch
):
    monkeypatch.setattr(dbmodule, "PING_IDLE", 3600)
    end = text("SELECT pg_terminate_backend(:pid, 5000)")
    for pid in connections(db, some=3):
        assert other.execute(end, {"pid": pid}).scalar()
    with pytest.raises(OperationalError):
        PID.read(db.engine, value="a")
    assert len(connections(db, some=3)) == 3


def test_a_statement_that_was_interrupted_is_prepared_anew(db, other):
    """It may be prepared or not, so its connection is not used again. The
    transaction goes on, and can be taken back to before it."""
    count = Prepared(
        "count_below", "SELECT count(*) FROM interrupted WHERE id < :end"
    )
    other.execute(text("CREATE TABLE interrupted (id int)"))
    other.commit()
    try:
        other.execute(text("LOCK TABLE interrupted"))
        with db.session() as session:
            pid = PID(session, value="").scalar()
            session.execute(
                text("SAVEPOINT start; SET LOCAL statement_timeout = 50")
            )
            with pytest.raises(OperationalError):
                count(session, end=1)
            session.execute(text("ROLLBACK TO SAVEPOINT start"))
            assert PID(session, value="").scalar() == pid
        other.commit()
        with db.session() as session:
            assert count(session, end=1).scalar() == 0
            assert PID(session, value="").scalar() != pid
    finally:
        other.rollback()
        other.execute(text("DROP TABLE interrupted"))
        other.commit()


def test_a_migration_costs_a_connection_one_statement(db, other):
    """One that changes the type of a column which the statement returns."""
    total = Prepared("totals", "SELECT total FROM migrated WHERE total < :end")
    other.execute(text("CREATE TABLE migrated AS SELECT 1 AS total"))
    other.commit()
    try:
        with db.session() as session:
            assert total(session, end=2).scalar() == 1
        other.execute(text("ALTER TABLE migrated ALTER total TYPE bigint"))
        other.commit()
        with pytest.raises(NotSupportedError), db.session() as session:
            total(session, end=2)
        with db.session() as session:
            assert total(session, end=2).scalar() == 1
    finally:
        other.execute(text("DROP TABLE migrated"))
        other.commit()
