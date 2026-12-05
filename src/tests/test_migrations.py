"""Run the job counter migration against a real Postgres.

Set MQUERY_TEST_DATABASE_URL to a throwaway database (it gets wiped).
Skipped otherwise: the unit test image has no Postgres.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest  # type: ignore
from sqlalchemy import create_engine, text

SRC = Path(__file__).resolve().parents[1]
DB_URL = os.environ.get("MQUERY_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="needs Postgres")

PREVIOUS = "f623e1057b00"
REVISION = "a3c1d5e7f902"


def alembic(tmp_path, *args):
    # env.py imports the app as "mquery", whatever the directory is called.
    link = tmp_path / "mquery"
    if not link.exists():
        link.symlink_to(SRC, target_is_directory=True)
    env = dict(os.environ, PYTHONPATH=str(tmp_path), DATABASE_URL=str(DB_URL))
    subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "-c",
            str(link / "alembic.ini"),
            *args,
        ],
        check=True,
        cwd=link,
        env=env,
    )


def column_types(engine):
    with engine.connect() as c:
        rows = c.execute(
            text(
                "select column_name, data_type from information_schema.columns "
                "where table_name = 'job'"
            )
        )
        return dict(rows.all())


def test_counters_widen_and_come_back(tmp_path):
    engine = create_engine(str(DB_URL))
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))

    alembic(tmp_path, "upgrade", PREVIOUS)
    assert column_types(engine)["total_files"] == "integer"
    with engine.begin() as c:
        c.execute(
            text(
                "insert into job (id, status, rule_name, rule_author, "
                "raw_yara, submitted, files_limit, reference, "
                "files_processed, files_matched, files_in_progress, "
                "total_files, files_errored, taints, datasets_left, "
                "total_datasets, agents_left) values ('a', 'done', 'r', "
                "'a', '', 1, 3, '', 4, 5, 6, 7, 8, '{}', 0, 0, 0)"
            )
        )

    # upgrade keeps existing rows, and big values now fit
    alembic(tmp_path, "upgrade", REVISION)
    types = column_types(engine)
    for name in ("submitted", "finished", "files_processed", "total_files"):
        assert types[name] == "bigint", name
    with engine.begin() as c:
        c.execute(text("update job set total_files = 5000000000"))
        assert c.execute(text("select files_matched from job")).scalar() == 5

    # downgrade works even with such a value (clamped), NULLs stay NULL
    alembic(tmp_path, "downgrade", PREVIOUS)
    assert column_types(engine)["total_files"] == "integer"
    with engine.connect() as c:
        row = c.execute(text("select total_files, finished from job")).one()
    assert tuple(row) == (2**31 - 1, None)


def yaraxjob_columns(engine):
    with engine.connect() as c:
        rows = c.execute(
            text(
                "select column_name from information_schema.columns "
                "where table_name = 'yaraxjob'"
            )
        )
        return {row[0] for row in rows.all()}


def test_translator_columns_come_and_go(tmp_path):
    engine = create_engine(str(DB_URL))
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    new = {
        "translator_mode",
        "translator_key",
        "translation",
        "translator_note",
        "yaraparse_query",
        "translator_query",
    }

    alembic(tmp_path, "upgrade", "3b7c1f0a9e52")
    before = yaraxjob_columns(engine)
    assert not new & before
    with engine.begin() as c:
        c.execute(
            text(
                "insert into job (id, status, rule_name, rule_author, "
                "raw_yara, submitted, files_limit, reference, "
                "files_processed, files_matched, files_in_progress, "
                "total_files, files_errored, taints, datasets_left, "
                "total_datasets, agents_left) values ('a', 'done', 'r', "
                "'a', '', 1, 3, '', 4, 5, 6, 7, 8, '{}', 0, 0, 0)"
            )
        )
        c.execute(
            text(
                "insert into yaraxjob (job_id, unavailable) "
                "select internal_id, 'busy' from job"
            )
        )

    alembic(tmp_path, "upgrade", "5e2a9c4d7b18")
    assert yaraxjob_columns(engine) == before | new
    with engine.begin() as c:
        # Jobs from before the translator read as "translator off".
        row = c.execute(
            text("select unavailable, translator_mode from yaraxjob")
        ).one()
        assert tuple(row) == ("busy", None)
        c.execute(
            text(
                "update yaraxjob set translator_mode = 'on', "
                'translation = \'{"combined": "{414243}"}\', '
                "translator_query = '{414243}'"
            )
        )

    alembic(tmp_path, "downgrade", "3b7c1f0a9e52")
    assert yaraxjob_columns(engine) == before
    with engine.begin() as c:
        assert c.execute(
            text("select unavailable from yaraxjob")
        ).scalar() == ("busy")
