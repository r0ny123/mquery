"""Tests for the group selection and match paging queries in db.py.

The first two tests only compile the queries, so they run anywhere. The
rest need a real Postgres (arrays and enums don't work on sqlite): set
MQUERY_TEST_DATABASE_URL to a throwaway database to run them, they are
skipped otherwise.
"""

import importlib
import os
import sys
from pathlib import Path

import pytest  # type: ignore
from sqlalchemy import text
from sqlalchemy.dialects import postgresql

# src/ is a package, but its name depends on where it was copied to.
_src = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_src.parent))
_pkg = _src.name
db = importlib.import_module(f"{_pkg}.db")
Job = importlib.import_module(f"{_pkg}.models.job").Job
Match = importlib.import_module(f"{_pkg}.models.match").Match
QueuedFile = importlib.import_module(f"{_pkg}.models.queuedfile").QueuedFile


def sql(query) -> str:
    return str(query.compile(dialect=postgresql.dialect()))


def test_group_query_is_scoped_to_ursadb():
    # M3: the biggest group used to be picked across all ursadbs.
    query = sql(db.pending_group_query("a", 0))
    assert "queuedfile.ursadb_id" in query
    # and files the indexer has put off don't make a group the biggest
    assert "queuedfile.held_until" in query


def test_matches_query_is_ordered_and_keyset():
    job = Job(id="x", internal_id=1)
    plain = sql(db.job_matches_query(job, offset=10, limit=5))
    assert "ORDER BY match.id" in plain and "OFFSET" in plain
    keyset = sql(db.job_matches_query(job, limit=5, after=7))
    assert "match.id >" in keyset and "OFFSET" not in keyset


DB_URL = os.environ.get("MQUERY_TEST_DATABASE_URL")
needs_pg = pytest.mark.skipif(not DB_URL, reason="needs Postgres")


@pytest.fixture
def database(monkeypatch):
    from sqlmodel import SQLModel, create_engine

    assert DB_URL
    engine = create_engine(
        DB_URL.replace("postgresql://", "postgresql+psycopg2://", 1)
    )
    SQLModel.metadata.drop_all(engine)
    with engine.begin() as c:
        c.execute(text("DROP TYPE IF EXISTS jobstatus"))
        c.execute(
            text(
                "CREATE TYPE jobstatus AS ENUM "
                "('done', 'new', 'cancelled', 'processing')"
            )
        )
    SQLModel.metadata.create_all(engine)
    d = db.Database.__new__(db.Database)
    d.engine = engine
    yield d
    SQLModel.metadata.drop_all(engine)
    with engine.begin() as c:
        c.execute(text("DROP TYPE IF EXISTS jobstatus"))


def queue(d, ursadb_id, n, tags):
    from sqlmodel import Session

    with Session(d.engine) as s:
        for i in range(n):
            s.add(
                QueuedFile(
                    ursadb_id=ursadb_id,
                    path=f"/{ursadb_id}/{tags}/{i}",
                    index_types=["gram3"],
                    tags=[tags],
                )
            )
        s.commit()


@needs_pg
def test_pending_files_ignore_other_ursadbs(database):
    # "other" has the biggest group overall, but "mine" must still get
    # its own files (the old code returned [] here).
    queue(database, "other", 10, "big")
    queue(database, "mine", 3, "small")
    files = database.get_pending_files("mine", 100)
    assert [f.path for f in files] == [f"/mine/small/{i}" for i in range(3)]


@needs_pg
def test_files_the_indexer_put_off_do_not_block_the_queue(
    database, monkeypatch
):
    # The indexer takes the biggest group. Files it cannot index yet
    # stay queued, so a big enough group of them was all it ever saw.
    queue(database, "mine", 3, "empty")
    queue(database, "mine", 2, "fine")
    held = database.get_pending_files("mine", 100)
    assert [f.path for f in held] == [f"/mine/empty/{i}" for i in range(3)]

    database.hold_back_pending(held, 30)
    fine = database.get_pending_files("mine", 100)
    assert [f.path for f in fine] == [f"/mine/fine/{i}" for i in range(2)]
    database.remove_from_pending(fine)
    assert database.get_pending_files("mine", 100) == []

    # and when the time is up they get another look
    clock = db.Database._clock
    monkeypatch.setattr(
        db.Database, "_clock", lambda self, session: clock(self, session) + 31
    )
    again = database.get_pending_files("mine", 100)
    assert [f.path for f in again] == [f"/mine/empty/{i}" for i in range(3)]


@needs_pg
def test_job_matches_paging(database):
    from sqlmodel import Session

    with Session(database.engine) as s:
        job = Job(
            id="j",
            status="done",
            rule_name="r",
            rule_author="a",
            raw_yara="",
            submitted=0,
            files_limit=0,
            reference="",
            taints=[],
            error=None,
            finished=None,
            files_processed=0,
            files_matched=0,
            files_in_progress=0,
            total_files=0,
            files_errored=0,
            datasets_left=0,
            total_datasets=0,
            agents_left=0,
        )
        s.add(job)
        s.commit()
        s.refresh(job)
        for i in range(7):
            s.add(
                Match(
                    file=f"f{i}",
                    meta={},
                    matches=[],
                    context={},
                    job_id=job.internal_id,
                )
            )
        s.commit()

    seen = []
    cursor = None
    while True:
        page = database.get_job_matches("j", limit=3, after=cursor)
        seen += [m["file"] for m in page.matches]
        cursor = page.next_cursor
        if cursor is None:
            break
    assert seen == [f"f{i}" for i in range(7)]

    # old offset paging still works, and is deterministic
    page = database.get_job_matches("j", offset=3, limit=3)
    assert [m["file"] for m in page.matches] == ["f3", "f4", "f5"]


def test_job_counters_are_bigint():
    # M10: files_processed and friends were int4 and overflow on big indexes.
    from sqlalchemy import BigInteger

    cols = Job.__table__.c  # type: ignore
    for name in (
        "submitted",
        "finished",
        "files_limit",
        "files_processed",
        "files_matched",
        "files_in_progress",
        "total_files",
        "files_errored",
    ):
        assert isinstance(cols[name].type, BigInteger), name
    assert cols["finished"].nullable and not cols["total_files"].nullable
