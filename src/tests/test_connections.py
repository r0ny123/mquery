"""The statements that connections to Postgres prepare."""

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import NotSupportedError, OperationalError

from ..config import app_config
from ..db import Database
from ..lib.prepared import Prepared

PID = Prepared("pid", "SELECT pg_backend_pid(), CAST(:value AS text)")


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


def connections(db):
    """The two connections of the pool, by process."""
    with db.session() as first, db.session() as second:
        asked = [
            PID(session, value="100%").one() for session in (first, second)
        ]
    assert [value for _, value in asked] == ["100%"] * 2
    return {pid for pid, _ in asked}


def test_a_statement_is_prepared_once_by_each_connection(db):
    ran = []

    def note(conn, cursor, statement, *_):
        ran.append(statement.split()[0])

    event.listen(db.engine, "before_cursor_execute", note)
    assert len(connections(db) | connections(db)) == 2
    assert sorted(ran) == ["EXECUTE"] * 4 + ["PREPARE"] * 2


def test_a_new_connection_prepares_its_own(db, other):
    """As all have to after a restart of Postgres."""
    ended = connections(db)
    end = text("SELECT pg_terminate_backend(:pid, 5000)")
    for pid in ended:
        assert other.execute(end, {"pid": pid}).scalar()
    assert not connections(db) & ended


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
