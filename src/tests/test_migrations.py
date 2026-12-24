"""Run the job counter migration against a real Postgres.

They run on the throwaway Postgres of conftest.py, and wipe it.
"""

import os
import subprocess
import sys
from importlib import import_module
from pathlib import Path

import pytest  # type: ignore
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

SRC = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _postgres(database_url):
    """Every test here needs it; the URL is in the environment then."""


def db_url() -> str:
    return os.environ["MQUERY_TEST_DATABASE_URL"]


PREVIOUS = "f623e1057b00"
REVISION = "a3c1d5e7f902"


def alembic(tmp_path, *args):
    # env.py imports the app as "mquery", whatever the directory is called.
    link = tmp_path / "mquery"
    if not link.exists():
        link.symlink_to(SRC, target_is_directory=True)
    env = dict(os.environ, PYTHONPATH=str(tmp_path), DATABASE_URL=db_url())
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
    engine = create_engine(db_url())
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
    engine = create_engine(db_url())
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


def jobs(engine):
    with engine.connect() as c:
        rows = c.execute(
            text(
                "select id, status, finished, error, total_files "
                "from job order by id"
            )
        )
        return {row[0]: tuple(row[1:]) for row in rows.all()}


COMPLETION = "d4a40d3bdb81"


def test_search_completion_both_ways_with_live_searches(tmp_path):
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    insert = (
        "insert into job (id, status, rule_name, rule_author, raw_yara, "
        "submitted, files_limit, reference, files_processed, "
        "files_matched, files_in_progress, total_files, files_errored, "
        "taints, datasets_left, total_datasets, agents_left{more}) values "
        "('{id}', '{status}', 'r', 'a', '', 1, 0, '', 4, 5, 6, {total}, 0, "
        "'{{}}', 0, 0, 0{values})"
    )

    alembic(tmp_path, "upgrade", "5e2a9c4d7b18")
    with engine.begin() as c:
        for name, status, total in (
            ("done", "done", 5_000_000_000),
            ("running", "processing", 7),
            ("new", "new", 0),
        ):
            c.execute(
                text(
                    insert.format(
                        id=name, status=status, total=total, more="", values=""
                    )
                )
            )

    alembic(tmp_path, "upgrade", COMPLETION)
    after = jobs(engine)
    # A finished search is history: untouched, and marked as attempt 0.
    assert after["done"] == ("done", None, None, 5_000_000_000)
    # What was running had no pinned datasets, so it cannot be finished.
    for name in ("running", "new"):
        status, finished, error, _ = after[name]
        assert status == "incomplete" and finished is not None
        assert "before datasets could be pinned" in error
    with engine.begin() as c:
        assert c.execute(text("select max(attempt_no) from job")).scalar() == 0
        # Searches of the new kind: one running with a step claimed, one
        # waiting for its retry, one that ended incomplete.
        for name, status, more in (
            ("active", "processing", "NULL, NULL, NULL"),
            ("retrying", "incomplete", "NULL, 99, 'pop failed'"),
            ("gave-up", "incomplete", "50, NULL, 'pop failed'"),
        ):
            c.execute(
                text(
                    insert.format(
                        id=name,
                        status=status,
                        total=6_000_000_000,
                        more=", attempt_no, finished, retry_at, error",
                        values=f", 2, {more}",
                    )
                )
            )
        c.execute(
            text("insert into agentgroup (name, ursadb_url) values ('g', 'u')")
        )
        c.execute(
            text(
                "insert into jobagent (task_in_progress, job_id, agent_id, "
                "ursadb_url) select 0, internal_id, "
                "(select id from agentgroup), 'tcp://u' from job "
                "where id = 'active'"
            )
        )
        c.execute(
            text(
                "insert into jobdataset (job_agent_id, dataset_id, "
                "iterator, expected, covered) select id, 'ds', 'it', "
                "6000000000, 50 from jobagent"
            )
        )
        c.execute(
            text(
                "insert into jobdelivery (dataset_id, part, count, token, "
                "timeout, state, queued_at, issued_at, deadline, filtered) "
                "select id, 1, 50, 't', 300, 'claimed', 1, 1, 2, 0 "
                "from jobdataset"
            )
        )
        # The counts are checked by the database too.
        for bad in (
            "update jobdataset set covered = expected + 1",
            "update jobdelivery set filtered = count + 1",
            "update jobdelivery set start_offset = 0, end_offset = 49",
        ):
            with pytest.raises(Exception, match="violates check"):
                with c.begin_nested():
                    c.execute(text(bad))

    alembic(tmp_path, "downgrade", "5e2a9c4d7b18")
    after = jobs(engine)
    # The older code can't carry these on: each one is closed, with a
    # finish time and a reason, and big counters are left as they are.
    for name in ("active", "retrying", "gave-up", "running"):
        status, finished, error, total = after[name]
        assert status == "cancelled" and finished is not None and error, name
    assert after["active"][2] == "Search was stopped by a downgrade of mquery"
    assert after["retrying"][2] == "pop failed"
    assert after["gave-up"][1] == 50
    assert after["active"][3] == 6_000_000_000
    assert after["done"] == ("done", None, None, 5_000_000_000)
    with engine.connect() as c:
        tables = c.execute(
            text(
                "select table_name from information_schema.tables "
                "where table_name in ('jobdataset', 'jobdelivery')"
            )
        ).all()
    assert tables == []
    assert "attempt_no" not in column_types(engine)
    with engine.connect() as c:
        assert not c.execute(
            text(
                "select 1 from information_schema.columns where "
                "table_name = 'queuedfile' and column_name = 'held_until'"
            )
        ).all()

    # And forward again, on the same database.
    alembic(tmp_path, "upgrade", COMPLETION)
    assert jobs(engine)["done"][0] == "done"


QUEUE = "b7e3f1a2c9d4"


def test_postgres_queue_both_ways_with_live_searches(tmp_path):
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", COMPLETION)
    with engine.begin() as c:
        for name, status, finished in (
            ("running", "processing", "NULL"),
            ("finished", "done", "5"),
        ):
            c.execute(
                text(
                    "insert into job (id, status, rule_name, rule_author, "
                    "raw_yara, submitted, files_limit, reference, "
                    "files_processed, files_matched, files_in_progress, "
                    "total_files, files_errored, taints, datasets_left, "
                    "total_datasets, agents_left, attempt_no, finished) "
                    f"values ('{name}', '{status}', 'r', 'a', '', 1, 0, '', "
                    f"0, 0, 50, 100, 0, '{{}}', 1, 1, 1, 1, {finished})"
                )
            )
        c.execute(
            text("insert into agentgroup (name, ursadb_url) values ('g', 'u')")
        )
        c.execute(
            text(
                "insert into jobagent (task_in_progress, job_id, agent_id, "
                "ursadb_url) select 0, internal_id, "
                "(select id from agentgroup), 'tcp://u' from job"
            )
        )
        c.execute(
            text(
                "insert into jobdataset (job_agent_id, dataset_id, "
                "iterator, expected, covered) select id, 'ds', 'it', "
                "100, 50 from jobagent"
            )
        )
        c.execute(
            text(
                "insert into jobdelivery (dataset_id, part, count, token, "
                "timeout, state, queued_at, issued_at, deadline, filtered) "
                "select id, 1, 50, 't' || id, 300, 'claimed', 1, 1, 2, 0 "
                "from jobdataset"
            )
        )
        c.execute(
            text(
                "insert into match (job_id, file, meta, matches, context) "
                "select internal_id, f, '{}', '{r}', '{}' from job, "
                "(values ('/a'), ('/a'), ('/b')) as files(f) "
                "where id = 'finished'"
            )
        )
        c.execute(
            text(
                "insert into yaraxruleset (source_sha256, engine_version, "
                "options, status, warnings, compile_seconds, created) "
                "values ('s', 'e', 'o', 'compiled', 0, 0, 0)"
            )
        )
        c.execute(
            text(
                "insert into yaraxbatch (job_id, ruleset_id, attempt, "
                "batch_key, state, files, manifest_sha256, n_match, "
                "n_no_match, n_error, n_timeout, n_incomplete, n_excluded, "
                "n_disagree, bytes_scanned, cpu_seconds, queued_at) "
                "select internal_id, (select id from yaraxruleset), 1, 'k', "
                "'queued', 50, '', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 from job "
                "where id = 'finished'"
            )
        )

    alembic(tmp_path, "upgrade", QUEUE)
    with engine.connect() as c:
        rows = c.execute(
            text("select id, status, retry_at is not null, error from job")
        ).all()
        state = {row[0]: row[1:] for row in rows}
        # The running search starts over in the new queue, at once.
        assert state["running"][:2] == ("incomplete", True)
        assert "Postgres work queue" in state["running"][2]
        assert state["finished"] == ("done", False, None)
        # Its steps meant something else; the finished one's are kept,
        # and know their job and group now.
        steps = c.execute(
            text(
                "select j.id, d.agent_id is not null from jobdelivery d "
                "join job j on j.internal_id = d.job_id"
            )
        ).all()
        assert steps == [("finished", True)]
        # One match per file.
        files = c.execute(text("select file from match order by file")).all()
        assert [row[0] for row in files] == ["/a", "/b"]
        with pytest.raises(Exception, match="duplicate key"):
            with c.begin_nested():
                c.execute(
                    text(
                        "insert into match (job_id, file, meta, matches, "
                        "context) select job_id, file, meta, matches, "
                        "context from match where file = '/a'"
                    )
                )
        # The batch YARA-X never got: its names were in Redis.
        batch = c.execute(text("select state, reason from yaraxbatch")).one()
        assert tuple(batch) == ("aborted", "queue_moved")

    alembic(tmp_path, "downgrade", COMPLETION)
    with engine.connect() as c:

        def columns(table):
            return {
                row[0]
                for row in c.execute(
                    text(
                        "select column_name from information_schema.columns "
                        "where table_name = :table"
                    ),
                    {"table": table},
                )
            }

        assert not columns("jobdelivery") & {"job_id", "lease_until", "files"}
        assert not columns("yaraxbatch") & {
            "group_id",
            "payload",
            "lease_until",
        }
        indexes = c.execute(
            text(
                "select 1 from pg_indexes where indexname = 'uq_match_job_file'"
            )
        ).all()
        assert indexes == []

    # And forward again, on the same database.
    alembic(tmp_path, "upgrade", "head")


def test_unused_queue_columns_both_ways(tmp_path):
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", "head")

    def columns(c, table):
        return {
            row[0]
            for row in c.execute(
                text(
                    "select column_name from information_schema.columns "
                    "where table_name = :table"
                ),
                {"table": table},
            )
        }

    with engine.begin() as c:
        assert "issued_at" not in columns(c, "jobdelivery")
        assert "iterator" not in columns(c, "jobdataset")
        assert "task_in_progress" not in columns(c, "jobagent")
        c.execute(
            text(
                "insert into job (id, status, rule_name, rule_author, "
                "raw_yara, submitted, files_limit, reference, "
                "files_processed, files_matched, files_in_progress, "
                "total_files, files_errored, datasets_left, "
                "total_datasets, agents_left, attempt_no) "
                "values ('j', 'processing', 'r', 'a', '', 1, 0, '', "
                "0, 0, 0, 0, 0, 1, 1, 1, 1)"
            )
        )
        c.execute(
            text("insert into agentgroup (name, ursadb_url) values ('g', 'u')")
        )
        c.execute(
            text(
                "insert into jobagent (job_id, agent_id, ursadb_url) "
                "select internal_id, (select id from agentgroup), 'u' "
                "from job"
            )
        )
        c.execute(
            text(
                "insert into jobdataset (job_agent_id, dataset_id, covered) "
                "select id, 'ds', 0 from jobagent"
            )
        )
        # A step nobody has leased yet has no token.
        c.execute(
            text(
                "insert into jobdelivery (dataset_id, job_id, agent_id, "
                "part, count, timeout, state, queued_at, filtered) "
                "select s.id, a.job_id, a.agent_id, -1, 0, 300, 'queued', "
                "7, 0 from jobdataset s join jobagent a "
                "on a.id = s.job_agent_id"
            )
        )

    alembic(tmp_path, "downgrade", QUEUE)
    with engine.connect() as c:
        step = c.execute(
            text("select token is not null, issued_at from jobdelivery")
        ).one()
        assert tuple(step) == (True, 7)
        assert "iterator" in columns(c, "jobdataset")
        assert "task_in_progress" in columns(c, "jobagent")
    alembic(tmp_path, "upgrade", "head")


UNUSED = "e1f4a7c2b9d3"
LANES = "c5d2e8f4a1b6"


def test_lanes_both_ways_with_a_sweep_waiting(tmp_path):
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", UNUSED)

    def add_job(c, name, extra_columns="", extra_values=""):
        c.execute(
            text(
                "insert into job (id, status, rule_name, rule_author, "
                "raw_yara, submitted, files_limit, reference, "
                "files_processed, files_matched, files_in_progress, "
                "total_files, files_errored, taints, datasets_left, "
                f"total_datasets, agents_left, attempt_no{extra_columns}) "
                f"values ('{name}', 'processing', 'r', 'a', '', 1, 0, '', "
                f"0, 0, 0, 0, 0, '{{}}', 0, 0, 0, 1{extra_values})"
            )
        )

    with engine.begin() as c:
        add_job(c, "old")
    alembic(tmp_path, "upgrade", LANES)
    with engine.begin() as c:
        row = c.execute(
            text("select lane, byte_budget, shared_sweep from job")
        ).one()
        assert tuple(row) == ("batch", 0, False)
        add_job(c, "sweep", ", lane, shared_sweep", ", 'sweep', true")
        add_job(
            c,
            "member",
            ", lane, sweep_id",
            ", 'sweep', (select internal_id from job where id = 'sweep')",
        )
        add_job(c, "waiting", ", lane", ", 'sweep'")

    alembic(tmp_path, "downgrade", UNUSED)
    with engine.connect() as c:
        rows = c.execute(
            text(
                "select id, status, retry_at is not null, "
                "finished is not null from job"
            )
        ).all()
        # Searches of the sweep lane end for good: they may have no
        # datasets pinned, and a retry over none would call them done.
        # The sweep itself is gone.
        assert sorted(tuple(row) for row in rows) == [
            ("member", "incomplete", False, True),
            ("old", "processing", False, False),
            ("waiting", "incomplete", False, True),
        ]
        names = {
            row[0]
            for row in c.execute(
                text(
                    "select column_name from information_schema.columns "
                    "where table_name in ('job', 'jobdelivery')"
                )
            )
        }
        assert not names & {"lane", "sweep_id", "byte_budget"}

    alembic(tmp_path, "upgrade", "head")


FILE_RECORDS = "c2d8e5f1a7b3"
MATCH_BYTEA = "f4a1c8e2b9d0"


def test_match_file_bytea_up_and_down(tmp_path):
    from sqlalchemy.exc import IntegrityError

    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", FILE_RECORDS)

    def column_type():
        with engine.connect() as c:
            return c.execute(
                text(
                    "select data_type from information_schema.columns "
                    "where table_name = 'match' and column_name = 'file'"
                )
            ).scalar_one()

    def insert_match(file_value):
        with engine.begin() as c:
            c.execute(
                text(
                    "insert into match (job_id, file, meta, matches, context) "
                    "select internal_id, :f, '{}'::json, '{}'::text[], "
                    "'{}'::json from job where id = 'j'"
                ),
                {"f": file_value},
            )

    with engine.begin() as c:
        c.execute(
            text(
                "insert into job (id, status, rule_name, rule_author, "
                "raw_yara, submitted, files_limit, reference, "
                "files_processed, files_matched, files_in_progress, "
                "total_files, files_errored, taints, datasets_left, "
                "total_datasets, agents_left, attempt_no) values ('j', "
                "'done', 'r', 'a', '', 1, 0, '', 0, 0, 0, 0, 0, '{}', 0, "
                "0, 0, 1)"
            )
        )
    insert_match("zażółć")

    alembic(tmp_path, "upgrade", MATCH_BYTEA)
    assert column_type() == "bytea"
    with engine.connect() as c:
        assert (
            bytes(c.execute(text("select file from match")).scalar_one())
            == "zażółć".encode()
        )

    alembic(tmp_path, "downgrade", FILE_RECORDS)
    assert column_type() == "character varying"
    with engine.connect() as c:
        assert (
            c.execute(text("select file from match")).scalar_one() == "zażółć"
        )

    alembic(tmp_path, "upgrade", MATCH_BYTEA)

    insert_match(b"/tmp/bad\xff")
    with pytest.raises(IntegrityError):
        insert_match(b"/tmp/bad\xff")

    with pytest.raises(subprocess.CalledProcessError):
        alembic(tmp_path, "downgrade", FILE_RECORDS)
    assert column_type() == "bytea"

    insert_match(b"/tmp/bad\\377")
    with pytest.raises(subprocess.CalledProcessError):
        alembic(tmp_path, "downgrade", FILE_RECORDS)
    with engine.connect() as c:
        files = [
            bytes(row[0])
            for row in c.execute(
                text("select file from match order by id")
            ).all()
        ]
        assert files == [
            "zażółć".encode(),
            b"/tmp/bad\xff",
            b"/tmp/bad\\377",
        ]

    alembic(tmp_path, "upgrade", "head")


INDEX_GENERATIONS = "8a3c9e1f4d20"


def test_index_generations_up_and_down(tmp_path):
    from sqlalchemy.exc import IntegrityError

    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", MATCH_BYTEA)

    def tables():
        with engine.connect() as c:
            return {
                row[0]
                for row in c.execute(
                    text(
                        "select table_name from information_schema.tables "
                        "where table_schema = 'public'"
                    )
                ).all()
            }

    assert not {"catalogfile", "indexgeneration"} & tables()

    alembic(tmp_path, "upgrade", INDEX_GENERATIONS)
    assert {"catalogfile", "indexgeneration"}.issubset(tables())

    with engine.begin() as c:
        c.execute(
            text(
                "insert into indexgeneration "
                "(agent_group, generation, watermark, manifest, current) "
                "values ('default', 1, 10, '{}', true)"
            ),
        )
        with pytest.raises(IntegrityError):
            with c.begin_nested():
                c.execute(
                    text(
                        "insert into indexgeneration "
                        "(agent_group, generation, watermark, manifest, "
                        "current) values ('default', 2, 20, '{}', true)"
                    ),
                )

    alembic(tmp_path, "downgrade", MATCH_BYTEA)
    assert not {"catalogfile", "indexgeneration"} & tables()

    alembic(tmp_path, "upgrade", "head")
    assert {"catalogfile", "indexgeneration"}.issubset(tables())


GENERATION_FILE_COUNT = "9b4d2e7c1a30"


def test_indexgeneration_file_count_up_and_down(tmp_path):
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", INDEX_GENERATIONS)

    with engine.begin() as c:
        c.execute(
            text(
                "insert into catalogfile (id, agent_group, path) values "
                "(1, 'default', '\\x61'), (2, 'default', '\\x62'), "
                "(3, 'default', '\\x63')"
            )
        )
        c.execute(
            text(
                "insert into indexgeneration "
                "(agent_group, generation, watermark, manifest, current) "
                "values ('default', 1, 2, '{}', true)"
            )
        )

    alembic(tmp_path, "upgrade", GENERATION_FILE_COUNT)
    with engine.connect() as c:
        assert (
            c.execute(text("select file_count from indexgeneration")).scalar()
            == 2
        )

    alembic(tmp_path, "downgrade", INDEX_GENERATIONS)
    with engine.connect() as c:
        cols = {
            row[0]
            for row in c.execute(
                text(
                    "select column_name from information_schema.columns "
                    "where table_name = 'indexgeneration'"
                )
            ).all()
        }
        assert not {"file_count", "previous"} & cols

    alembic(tmp_path, "upgrade", "head")


def test_catalogfile_source_up_and_down(tmp_path):
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", GENERATION_FILE_COUNT)
    with engine.begin() as c:
        c.execute(
            text(
                "insert into catalogfile (id, agent_group, path) "
                "values (1, 'default', '\\x61')"
            )
        )

    def columns():
        with engine.connect() as c:
            return {
                row[0]
                for row in c.execute(
                    text(
                        "select column_name from information_schema.columns "
                        "where table_name = 'catalogfile'"
                    )
                )
            }

    alembic(tmp_path, "upgrade", "head")
    assert "source" in columns()
    with engine.connect() as c:
        assert c.execute(text("select source from catalogfile")).all() == [
            (None,)
        ]
    alembic(tmp_path, "downgrade", GENERATION_FILE_COUNT)
    assert "source" not in columns()
    alembic(tmp_path, "upgrade", "head")


def test_raw_catalog_stamp_migration_keeps_old_registrations(tmp_path):
    before = "c4e9b1d7a3f2"
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", before)
    with engine.begin() as c:
        c.execute(
            text(
                "insert into catalogfile (agent_group, path) values ('g', :p)"
            ),
            {"p": b"old"},
        )
    alembic(tmp_path, "upgrade", "head")
    with engine.begin() as c:
        assert c.execute(text("select raw_stamp from catalogfile")).one() == (
            None,
        )
        # Long raw paths must still fit in the lookup index.
        c.execute(
            text(
                "insert into catalogfile (agent_group, path, raw_stamp) "
                "values ('g', :p, 'stamp')"
            ),
            {"p": os.urandom(3500)},
        )
    alembic(tmp_path, "downgrade", before)
    with engine.connect() as c:
        assert (
            c.execute(text("select count(*) from catalogfile")).scalar_one()
            == 2
        )
        assert (
            c.execute(
                text("select to_regclass('ix_catalogfile_raw_path')")
            ).scalar_one()
            is None
        )


CATALOG_SOURCE = "4e7a2c9d1b63"
LIVEHUNT = "d4a9e2b1c8f0"


def test_livehunt_up_and_down(tmp_path):
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", CATALOG_SOURCE)

    def tables():
        with engine.connect() as c:
            return {
                row[0]
                for row in c.execute(
                    text(
                        "select table_name from information_schema.tables "
                        "where table_schema = 'public'"
                    )
                ).all()
            }

    lh_tables = {
        "livehuntversion",
        "livehunt",
        "livehuntoutcome",
    }
    assert not (lh_tables & tables())

    alembic(tmp_path, "upgrade", LIVEHUNT)
    assert lh_tables.issubset(tables())
    with engine.connect() as c:
        key = c.execute(
            text(
                "select a.attname from pg_index i join pg_attribute a"
                " on a.attrelid = i.indrelid and a.attnum = any(i.indkey)"
                " where i.indrelid = 'livehuntoutcome'::regclass"
                " and i.indisprimary order by 1"
            )
        ).all()
    # A file has one outcome per version: recording relies on this key.
    assert key == [("catalog_file_id",), ("ruleset_version",)]

    alembic(tmp_path, "downgrade", CATALOG_SOURCE)
    assert not (lh_tables & tables())

    alembic(tmp_path, "upgrade", "head")
    assert lh_tables.issubset(tables())


def test_livehunt_lease_version_up_and_down(tmp_path):
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", LIVEHUNT)
    with engine.begin() as c:
        c.execute(
            text(
                "insert into job (id, status, rule_name, rule_author, "
                "raw_yara, submitted, files_limit, reference, "
                "files_processed, files_matched, files_in_progress, "
                "total_files, files_errored, taints, datasets_left, "
                "total_datasets, agents_left, attempt_no, livehunt) "
                "values ('live', 'processing', 'r', 'a', '', 1, 0, '', "
                "0, 0, 0, 0, 0, '{}', 1, 1, 1, 1, true), "
                "('search', 'processing', 'r', 'a', '', 1, 0, '', "
                "0, 0, 0, 0, 0, '{}', 1, 1, 1, 1, false)"
            )
        )
        c.execute(
            text("insert into agentgroup (name, ursadb_url) values ('g', 'u')")
        )
        c.execute(
            text(
                "insert into jobagent (job_id, agent_id, ursadb_url) "
                "select internal_id, (select id from agentgroup), 'u' from job"
            )
        )
        c.execute(
            text(
                "insert into jobdataset (job_agent_id, dataset_id, covered) "
                "select id, 'ds', 0 from jobagent"
            )
        )
        c.execute(
            text(
                "insert into jobdelivery (dataset_id, job_id, agent_id, "
                "part, count, timeout, state, queued_at, filtered, token, "
                "lease_until, deadline, attempts, files, livehunt_meta) "
                "select s.id, j.internal_id, a.agent_id, p.part, 2, 30, "
                "p.state, 1, 0, j.id || p.part, 20, 30, 2, "
                "json_build_array('a.bin', 'b.bin'), json_build_array(11, 12) "
                "from jobdataset s join jobagent a on a.id = s.job_agent_id "
                "join job j on j.internal_id = a.job_id "
                "cross join (values (1, 'claimed'), (2, 'queued')) p(part, state) "
                "where j.livehunt or p.part = 1"
            )
        )

    alembic(tmp_path, "upgrade", "head")
    with engine.connect() as c:
        rows = c.execute(
            text(
                "select j.id, d.part, d.state, d.token, d.lease_until, "
                "d.deadline, d.attempts, d.livehunt_version "
                "from jobdelivery d join job j on j.internal_id = d.job_id "
                "order by j.id, d.part"
            )
        ).all()
        requeued = c.execute(
            text(
                "select d.files, d.candidate_ids from jobdelivery d "
                "join job j on j.internal_id = d.job_id "
                "where j.id = 'live' and d.part = 1"
            )
        ).one()
    assert rows == [
        ("live", 1, "queued", None, None, None, 2, None),
        ("live", 2, "queued", "live2", 20, 30, 2, None),
        ("search", 1, "claimed", "search1", 20, 30, 2, None),
    ]
    assert requeued == (["a.bin", "b.bin"], [11, 12])

    alembic(tmp_path, "downgrade", LIVEHUNT)
    with engine.connect() as c:
        assert (
            c.execute(
                text(
                    "select count(*) from information_schema.columns "
                    "where table_name = 'jobdelivery' "
                    "and column_name = 'livehunt_version'"
                )
            ).scalar_one()
            == 0
        )
    alembic(tmp_path, "upgrade", "head")


BEFORE_REUSE = "2b19e43b8f76"


def test_result_reuse_up_and_down(tmp_path):
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", BEFORE_REUSE)
    with engine.begin() as c:
        c.execute(
            text(
                "insert into job (id, status, rule_name, rule_author, "
                "raw_yara, submitted, files_limit, reference, "
                "files_processed, files_matched, files_in_progress, "
                "total_files, files_errored, taints, datasets_left, "
                "total_datasets, agents_left, attempt_no) "
                "values ('old', 'done', 'r', 'a', '', 1, 0, '', "
                "0, 0, 0, 0, 0, '{}', 0, 0, 0, 1)"
            )
        )
    alembic(tmp_path, "upgrade", "head")
    with engine.connect() as c:
        row = c.execute(
            text("select reused_from, candidates_reused, reuse_key from job")
        ).one()
        # A search from before has nothing to be reused by.
        assert tuple(row) == (None, 0, None)
    alembic(tmp_path, "downgrade", BEFORE_REUSE)
    with engine.connect() as c:
        assert "candidates_reused" not in column_types(engine)
        assert (
            c.execute(
                text(
                    "select count(*) from information_schema.columns "
                    "where table_name = 'jobagent' "
                    "and column_name = 'reuse_floor'"
                )
            ).scalar_one()
            == 0
        )
    alembic(tmp_path, "upgrade", "head")


def test_hunt_accounting_migration_up_and_down(tmp_path):
    before = "e7b2d9a4c1f6"
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", before)
    alembic(tmp_path, "upgrade", "head")
    with engine.begin() as c:
        c.execute(
            text(
                "insert into agentgroup (name, ursadb_url) values ('workers', 'u')"
            )
        )
        c.execute(
            text(
                "insert into workerpresence (id, agent_id, workers, expires) "
                "select 'instance', id, 2, 123 from agentgroup"
            )
        )
        assert (
            c.execute(text("select workers from workerpresence")).scalar_one()
            == 2
        )
        assert (
            c.execute(text("select scanned_bytes from jobdelivery")).all()
            == []
        )
    alembic(tmp_path, "downgrade", before)
    assert "translate_ns" not in column_types(engine)
    with engine.connect() as c:
        assert (
            c.execute(
                text("select to_regclass('workerpresence')")
            ).scalar_one()
            is None
        )
    alembic(tmp_path, "upgrade", "head")


HUNT_ACCOUNTING = "7ac514bef223"


def test_stream_full_select_up_and_down(tmp_path):
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", HUNT_ACCOUNTING)

    def columns():
        with engine.connect() as c:
            return {
                row[0]
                for row in c.execute(
                    text(
                        "select column_name from information_schema.columns "
                        "where table_name = 'jobdataset'"
                    )
                )
            }

    assert "stream_next" not in columns()
    alembic(tmp_path, "upgrade", "head")
    assert {"stream_next", "stream_floor"} <= columns()
    alembic(tmp_path, "downgrade", HUNT_ACCOUNTING)
    assert not {"stream_next", "stream_floor"} & columns()
    alembic(tmp_path, "upgrade", "head")


def test_catalog_retirement_migration(tmp_path):
    engine = create_engine(db_url())
    before = "f1a9c8e2b406"
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", before)
    with engine.begin() as c:
        c.execute(
            text(
                "insert into job (id, status, rule_name, rule_author, "
                "raw_yara, submitted, files_limit, reference, files_processed, "
                "files_matched, files_in_progress, total_files, files_errored, "
                "taints, datasets_left, total_datasets, agents_left, attempt_no) "
                "values ('filtered', 'processing', 'r', 'a', '', 1, 0, '', "
                "0, 0, 0, 0, 0, '{tag}', 1, 1, 1, 1)"
            )
        )
        c.execute(
            text(
                "insert into catalogfile (agent_group, path) values ('g', :p)"
            ),
            {"p": b"sample"},
        )
        c.execute(
            text(
                "insert into indexgeneration "
                "(agent_group, generation, watermark, manifest, file_count, current) "
                "values ('g', 1, 1, '{}', 1, true)"
            )
        )
    alembic(tmp_path, "upgrade", "head")
    with engine.connect() as c:
        assert c.execute(
            text("select status, files_retired from job")
        ).one() == (
            "cancelled",
            0,
        )
        assert (
            c.execute(text("select retired_ns from catalogfile")).scalar_one()
            is None
        )
        assert (
            c.execute(
                text("select not_indexed from indexgeneration")
            ).scalar_one()
            == []
        )
    assert "taints" not in column_types(engine)
    alembic(tmp_path, "downgrade", before)
    assert "taints" in column_types(engine)


def test_raw_freshness_up_and_down(tmp_path):
    engine = create_engine(db_url())
    before = "6d8c3a1f2b47"
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", before)
    with engine.begin() as c:
        c.execute(
            text(
                "insert into indexgeneration "
                "(agent_group, generation, watermark, manifest, file_count, current) "
                "values ('g', 1, 1, '{}', 1, true)"
            )
        )
    added = {"imports", "superseded_by", "recheck_cursor"}

    def columns():
        with engine.connect() as c:
            return {
                row[0]
                for row in c.execute(
                    text(
                        "select column_name from information_schema.columns "
                        "where table_name in "
                        "('yaraxruleset', 'catalogfile', 'indexgeneration')"
                    )
                )
            }

    assert not added & columns()
    alembic(tmp_path, "upgrade", "head")
    assert added <= columns()
    with engine.connect() as c:
        cursor = "select recheck_cursor from indexgeneration"
        assert c.execute(text(cursor)).scalar_one() == 0
    alembic(tmp_path, "downgrade", before)
    assert not added & columns()
    alembic(tmp_path, "upgrade", "head")


HUNT_PREVIOUS = "a7c3e5d9b1f2"
HUNT_OUTCOMES = "91d3f2a6c847"


@pytest.fixture
def hunt_schema(tmp_path, _postgres):
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", HUNT_PREVIOUS)
    with engine.begin() as c:
        job_id = c.execute(
            text(
                "insert into job (id, status, rule_name, rule_author, raw_yara, "
                "submitted, files_limit, reference, files_processed, files_matched, "
                "files_in_progress, total_files, files_errored, datasets_left, "
                "total_datasets, agents_left, attempt_no) "
                "values ('old', 'done', 'r', 'a', '', 1, 0, '', "
                "0, 0, 0, 0, 0, 0, 0, 0, 1) returning internal_id"
            )
        ).scalar_one()
        old_match = c.execute(
            text(
                "insert into match (job_id, file, meta, matches, context) "
                "values (:j, :p, '{}', '{r}', '{}') returning id"
            ),
            {"j": job_id, "p": b"raw\xff"},
        ).scalar_one()
    yield engine, job_id, old_match
    engine.dispose()


def test_hunt_upgrade_preserves_duplicate_job_agents(tmp_path, hunt_schema):
    engine, job_id, _ = hunt_schema
    with engine.begin() as c:
        c.execute(
            text("insert into agentgroup (name, ursadb_url) values ('g', 'u')")
        )
        c.execute(
            text(
                "insert into jobagent (job_id, agent_id) "
                "select :job, id from agentgroup cross join generate_series(1, 2)"
            ),
            {"job": job_id},
        )
        c.execute(
            text(
                "insert into jobdataset (job_agent_id, dataset_id, covered) "
                "select id, 'ds', 0 from jobagent"
            )
        )
        query = text(
            "select d.id, b.id from jobdataset d join jobagent b "
            "on b.id = d.job_agent_id order by d.id"
        )
        bindings = c.execute(query).all()
        assert len(bindings) == 2
    alembic(tmp_path, "upgrade", HUNT_OUTCOMES)
    with engine.connect() as c:
        assert c.execute(query).all() == bindings
    alembic(tmp_path, "downgrade", HUNT_PREVIOUS)
    with engine.connect() as c:
        assert c.execute(query).all() == bindings


def test_hunt_downgrade_keeps_one_match_per_path(tmp_path, hunt_schema):
    db = import_module("..db", __package__)
    engine, job_id, old_match = hunt_schema
    alembic(tmp_path, "upgrade", HUNT_OUTCOMES)
    schema = inspect(engine)
    for table, columns in {
        "job": {"parent_job_id"},
        "jobagent": {"start_id", "high_water", "follow"},
        "jobdelivery": {"pinned_ns", "retry_at"},
        "yaraxjob": {"plan_hash", "engine_build_hash"},
        "livehuntversion": {"member_plans"},
    }.items():
        assert columns <= {col["name"] for col in schema.get_columns(table)}

    with engine.begin() as c:
        assert c.execute(text("select * from huntoutcome")).all() == []
        assert c.execute(
            text("select id, catalog_file_id from match")
        ).one() == (
            old_match,
            None,
        )
        ids = (
            c.execute(
                text(
                    "insert into catalogfile (id, agent_group, path) "
                    "values (4294967296, 'g', :p), (4294967297, 'g', :p), "
                    "(4294967298, 'g', :q), (4294967299, 'g', :q) returning id"
                ),
                {"p": b"raw\xff", "q": b"catalog\xff"},
            )
            .scalars()
            .all()
        )
        for cid, path, count in (
            (None, "raw\udcff", 0),
            (ids[0], "raw\udcff", 1),
            (ids[1], "raw\udcff", 1),
            (ids[0], "raw\udcff", 0),
            (ids[2], "catalog\udcff", 1),
            (ids[3], "catalog\udcff", 1),
        ):
            hit = db.Match(
                job_id=job_id,
                catalog_file_id=cid,
                file=path,
                matches=["g:r"],
                meta={},
                context={},
            )
            assert (
                c.execute(
                    db.ADD_MATCHES,
                    {"job": job_id, "matches": db.match_rows([hit])},
                ).rowcount
                == count
            )
        rows = c.execute(
            text("select id, catalog_file_id from match order by id")
        ).all()
        assert [cid for _, cid in rows] == [None, *ids]
        catalog_match = rows[3].id

    alembic(tmp_path, "downgrade", HUNT_PREVIOUS)
    assert not inspect(engine).has_table("huntoutcome")
    with engine.connect() as c:
        rows = c.execute(text("select id, file from match order by id")).all()
        assert [(mid, bytes(path)) for mid, path in rows] == [
            (old_match, b"raw\xff"),
            (catalog_match, b"catalog\xff"),
        ]
    alembic(tmp_path, "upgrade", HUNT_OUTCOMES)


def test_hunt_ruleset_build_survives_two_downgrades(tmp_path, hunt_schema):
    admission = import_module("..admission", __package__)
    yarax = admission.yarax
    db = admission.Database()
    db.engine, job_id, _ = hunt_schema
    source = "rule r { condition: true }"
    version = yarax.engine_version()
    build = yarax.engine_build_hash()
    with db.engine.begin() as c:
        legacy_id = c.execute(
            text(
                "insert into yaraxruleset (source_sha256, engine_version, options, "
                "status, warnings, compile_seconds, created) "
                "values ('legacy', :version, '{}', 'compiled', 0, 0, 1) returning id"
            ),
            {"version": version},
        ).scalar_one()
    alembic(tmp_path, "upgrade", HUNT_OUTCOMES)
    with db.engine.connect() as c:
        assert c.execute(
            text("select engine_build_hash from yaraxruleset")
        ).one() == (None,)
    first = admission.admit(db, source)
    assert first.ruleset_id and first.error is None
    with db.engine.begin() as c:
        c.execute(
            text(
                "insert into yaraxjob (job_id, ruleset_id, translator_key, translation) "
                "values (:job, :rule, :translator, "
                "json_build_object('combined', '{}', 'combined_ir', 'all'))"
            ),
            {
                "job": job_id,
                "rule": first.ruleset_id,
                "translator": first.translator_key,
            },
        )

    alembic(tmp_path, "downgrade", HUNT_PREVIOUS)
    alembic(tmp_path, "upgrade", HUNT_OUTCOMES)
    again = admission.admit(db, source)
    assert again.ruleset_id and again.error is None
    alembic(tmp_path, "downgrade", HUNT_PREVIOUS)
    assert again.ruleset_id == first.ruleset_id
    with db.engine.connect() as c:
        assert c.execute(
            text("select id, engine_version from yaraxruleset order by id")
        ).all() == [
            (legacy_id, version),
            (first.ruleset_id, f"{version}:build:{build}"),
        ]
        assert (
            c.execute(text("select ruleset_id from yaraxjob")).scalar_one()
            == first.ruleset_id
        )
    alembic(tmp_path, "upgrade", HUNT_OUTCOMES)
    with db.engine.connect() as c:
        assert c.execute(
            text(
                "select id, engine_version, engine_build_hash from yaraxruleset order by id"
            )
        ).all() == [
            (legacy_id, version, None),
            (first.ruleset_id, version, build),
        ]


def test_hunt_ledger_checks_raw_catalog_identity(tmp_path, hunt_schema):
    engine, job_id, _ = hunt_schema
    alembic(tmp_path, "upgrade", HUNT_OUTCOMES)
    with engine.begin() as c:
        unstamped, raw, stored = c.execute(
            text(
                "insert into catalogfile (agent_group, path, raw_stamp, source) "
                "values ('g', :p, null, null), ('g', :p, 'registered', null), "
                "('g', :q, null, :p) returning id"
            ),
            {"p": b"raw", "q": b"stored"},
        ).scalars()

        insert = text(
            "insert into huntoutcome (plan_hash, engine_build_hash, catalog_file_id, "
            "job_id, delivery_id, attempt, member_id, kind, reason, rules, context, "
            "raw, raw_stamp, raw_checked_ns, reusable) values "
            "('plan', :build, :id, :job, :delivery, :attempt, 'r', :kind, '', '{}', "
            "'{}', :raw, :stamp, :rechecked, :final) on conflict do nothing"
        )

        def append(
            kind,
            *,
            attempt=1,
            delivery=1,
            build="patched",
            at=None,
            final=False,
            catalog_id=raw,
            is_raw=True,
            stamp="registered",
        ):
            return c.execute(
                insert,
                {
                    "build": build,
                    "id": catalog_id,
                    "job": job_id,
                    "delivery": delivery,
                    "attempt": attempt,
                    "kind": kind,
                    "raw": is_raw,
                    "stamp": stamp,
                    "rechecked": at,
                    "final": final,
                },
            ).rowcount

        assert append("error") == 1
        assert append("error") == 0
        assert append("timeout", attempt=2) == 1
        with pytest.raises(IntegrityError), c.begin_nested():
            append("no_match", attempt=3, final=True)
        with pytest.raises(IntegrityError), c.begin_nested():
            append("timeout", attempt=3, at=1, final=True)
        for invalid in (
            {"catalog_id": unstamped},
            {"stamp": "different"},
            {"stamp": None},
            {"is_raw": False},
            {"catalog_id": stored},
        ):
            with pytest.raises(IntegrityError), c.begin_nested():
                append("no_match", attempt=3, at=1, final=True, **invalid)
        assert append("no_match", attempt=3, at=1, final=True) == 1
        with pytest.raises(IntegrityError), c.begin_nested():
            c.execute(
                text("update huntoutcome set raw = false where reusable")
            )
        assert append("no_match", delivery=2, at=1, final=True) == 0
        assert (
            append("no_match", delivery=2, build="other", at=1, final=True)
            == 1
        )
        assert (
            append(
                "match",
                catalog_id=stored,
                is_raw=False,
                stamp=None,
                final=True,
            )
            == 1
        )


HUNT_COVERAGE_PREVIOUS = "b7d2e4c9a1f3"


def test_hunt_coverage_moves_a_livehunt_onto_the_stream(tmp_path):
    """A livehunt's job follows the catalog stream from the group's high
    water mark, and its open batch keeps its ids; down and up again, the
    group's own mark comes back and moves once more."""
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", HUNT_COVERAGE_PREVIOUS)
    with engine.begin() as c:
        job_id = c.execute(
            text(
                "insert into job (id, status, rule_name, rule_author, "
                "raw_yara, submitted, files_limit, reference, "
                "files_processed, files_matched, files_in_progress, "
                "total_files, files_errored, datasets_left, "
                "total_datasets, agents_left, attempt_no, livehunt) "
                "values ('live', 'processing', 'r', 'a', '', 1, 0, '', "
                "0, 0, 0, 0, 0, 1, 1, 1, 1, true) "
                "returning internal_id"
            )
        ).scalar_one()
        c.execute(
            text("insert into agentgroup (name, ursadb_url) values ('g', 'u')")
        )
        c.execute(
            text(
                "insert into jobagent (job_id, agent_id, ursadb_url) "
                "select internal_id, (select id from agentgroup), 'u' from job"
            )
        )
        c.execute(
            text(
                "insert into jobdataset (job_agent_id, dataset_id, covered) "
                "select id, 'livehunt', 0 from jobagent"
            )
        )
        c.execute(
            text(
                "insert into livehuntversion (version, rules, job_id, created)"
                " values (1, '[]', :job, 1)"
            ),
            {"job": job_id},
        )
        c.execute(
            text(
                "insert into livehunt (agent_group, ruleset_version, "
                "start_id, high_water, job_id, dataset_id) "
                "select 'g', 1, 5, 12, :job, id from jobdataset"
            ),
            {"job": job_id},
        )
        c.execute(
            text(
                "insert into jobdelivery (dataset_id, job_id, agent_id, "
                "part, count, timeout, state, queued_at, filtered, "
                "attempts, files, livehunt_meta) "
                "select d.id, :job, b.agent_id, 11, 2, 30, 'queued', 1, 0, "
                "0, json_build_array('a.bin', 'b.bin'), "
                "json_build_array(11, 12) "
                "from jobdataset d join jobagent b on b.id = d.job_agent_id"
            ),
            {"job": job_id},
        )
    stream = text(
        "select b.follow, b.start_id, d.stream_next, s.candidate_ids "
        "from jobagent b join jobdataset d on d.job_agent_id = b.id "
        "join jobdelivery s on s.dataset_id = d.id"
    )
    mark = text(
        "select l.start_id, l.high_water, s.livehunt_meta "
        "from livehunt l join jobdelivery s on s.dataset_id = l.dataset_id"
    )
    alembic(tmp_path, "upgrade", "head")
    with engine.begin() as c:
        assert c.execute(stream).one() == (True, 5, 12, [11, 12])
        assert c.execute(text("select blind from jobagent")).scalar() is None
        # One place each in the closing order, and its maximum indexed.
        assert (
            c.execute(
                text(
                    "select indexdef from pg_indexes "
                    "where indexname = 'ix_huntrange_closed_seq'"
                )
            )
            .scalar_one()
            .startswith("CREATE UNIQUE INDEX")
        )
        c.execute(text("update jobdataset set stream_next = 14"))
    alembic(tmp_path, "downgrade", HUNT_COVERAGE_PREVIOUS)
    with engine.begin() as c:
        assert c.execute(mark).one() == (5, 14, [11, 12])
        assert c.execute(text("select follow from jobagent")).scalar() is None
        assert not c.execute(
            text(
                "select 1 from information_schema.columns "
                "where table_name = 'jobagent' and column_name = 'blind'"
            )
        ).first()
        c.execute(text("update livehunt set high_water = 16"))
    alembic(tmp_path, "upgrade", "head")
    with engine.connect() as c:
        assert c.execute(stream).one() == (True, 5, 16, [11, 12])


def test_webhook_outbox_up_and_down(tmp_path):
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", "head")
    assert {"diff_mark", "diff_gone", "webhook"} <= set(column_types(engine))
    assert inspect(engine).has_table("librarysource")
    alembic(tmp_path, "downgrade", "c4e9a2d7f318")
    assert "webhook" not in column_types(engine)
    assert not inspect(engine).has_table("webhookoutbox")
    assert not inspect(engine).has_table("librarysource")
    alembic(tmp_path, "upgrade", "head")
    assert inspect(engine).has_table("webhookoutbox")
    assert inspect(engine).has_table("librarysource")


def test_file_tags_up_and_down(tmp_path, monkeypatch):
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", "b5d2e8f1a3c7")
    valid = text(
        "select indisvalid from pg_index"
        " where indexrelid = to_regclass('ix_match_job_id')"
    )
    # A writer the index build waits for, longer than it may: the build
    # fails, leaving the table and an invalid index. A rerun goes on.
    with engine.connect() as writer, writer.begin():
        writer.execute(text("lock table match in row exclusive mode"))
        monkeypatch.setenv("PGOPTIONS", "-c lock_timeout=500")
        with pytest.raises(subprocess.CalledProcessError):
            alembic(tmp_path, "upgrade", "head")
    monkeypatch.delenv("PGOPTIONS")
    with engine.connect() as c:
        assert c.execute(valid).scalar() is False
    alembic(tmp_path, "upgrade", "head")
    with engine.connect() as c:
        assert c.execute(valid).scalar() is True
    with engine.begin() as c:
        c.execute(
            text(
                "insert into catalogfile (id, agent_group, path) "
                "values (1, 'default', '\\x61')"
            )
        )
        c.execute(text("insert into filetag values (1, 'seen', 'eve')"))
        with pytest.raises(IntegrityError):
            with c.begin_nested():
                c.execute(
                    text("insert into filetag values (2, 'seen', 'eve')")
                )
    alembic(tmp_path, "downgrade", "b5d2e8f1a3c7")
    assert "filetag" not in inspect(engine).get_table_names()
    alembic(tmp_path, "upgrade", "head")


def test_revocation_up_and_down(tmp_path):
    """The upgrade revokes the ledgers of misses certificates recorded
    before it, after every closed range, with no range of theirs too. The release before ignores
    revocations: going back to it drops the ranges of revoked ledgers,
    with their match rows, and no other."""
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", "a8c3e5f7b912")
    with engine.begin() as c:
        rows = (
            (1, "bad", "miss"),
            (2, "good", "complete"),
            (3, "lone", "miss"),
        )
        for id, plan, status in rows:
            c.execute(
                text(
                    "insert into job (id, status, rule_name, rule_author, "
                    "raw_yara, submitted, files_limit, reference, "
                    "files_processed, files_matched, files_in_progress, "
                    "total_files, files_errored, datasets_left, "
                    "total_datasets, agents_left, attempt_no, certificate) "
                    "values (:plan, 'done', 'r', 'a', '', 1, 0, '', "
                    "0, 0, 0, 0, 0, 0, 0, 0, 1, "
                    "json_build_object('canary', json_build_object("
                    "'g', json_build_object('status', :status))))"
                ),
                dict(plan=plan, status=status),
            )
            c.execute(
                text(
                    "insert into yaraxjob (job_id, plan_hash, "
                    "engine_build_hash) select internal_id, :plan, 'b' "
                    "from job where id = :plan"
                ),
                dict(plan=plan),
            )
            if plan == "lone":  # A full run: no range.
                continue
            c.execute(
                text(
                    "insert into huntrange (id, plan_hash, engine_build_hash,"
                    " agent_group, last_id, catalog_rows, pinned_ns, job_id,"
                    " index_salt, closed, closed_seq) values"
                    " (:id, :plan, 'b', 'g', 9, 9, 1, 1, 1, true, :id)"
                ),
                dict(id=id, plan=plan),
            )
            c.execute(
                text(
                    "insert into huntmatch values (:id, 5, '{r}', '{}', '{}')"
                ),
                dict(id=id),
            )
    alembic(tmp_path, "upgrade", "head")
    with engine.connect() as c:
        assert c.execute(
            text(
                "select seq, plan_hash, engine_build_hash, translator_key,"
                " index_salt, agent_group from huntrevocation order by seq"
            )
        ).all() == [
            (3, "bad", "b", None, 1, "g"),
            (4, "lone", "b", None, 1, "g"),
        ]
    assert "ix_huntrevocation_ledger" in {
        i["name"] for i in inspect(engine).get_indexes("huntrevocation")
    }
    alembic(tmp_path, "downgrade", "a8c3e5f7b912")
    assert not inspect(engine).has_table("huntrevocation")
    with engine.connect() as c:
        assert c.execute(text("select id from huntrange")).all() == [(2,)]
        assert c.execute(text("select range_id from huntmatch")).all() == [
            (2,)
        ]
    alembic(tmp_path, "upgrade", "head")


def test_catalog_counts_up_and_down(tmp_path):
    """The upgrade counts the catalog there is, per group."""
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))
    alembic(tmp_path, "upgrade", "c9d4f2a6b318")
    with engine.begin() as c:
        c.execute(
            text(
                "insert into catalogfile (id, agent_group, path, source)"
                " select n, case when n % 3 = 0 then 'b' else 'a' end, '',"
                " case when n % 2 = 0 then ''::bytea end"
                " from generate_series(1, 9000) n"
            )
        )
    alembic(tmp_path, "upgrade", "head")
    with engine.connect() as c:
        assert c.execute(
            text("select * from catalogcount order by agent_group, last_id")
        ).all() == [
            ("a", 4094, 2730, 1365),
            ("a", 8191, 5461, 2730),
            ("a", 8999, 6000, 3000),
            ("b", 4095, 1365, 682),
            ("b", 8190, 2730, 1365),
            ("b", 9000, 3000, 1500),
        ]
    alembic(tmp_path, "downgrade", "c9d4f2a6b318")
    assert not inspect(engine).has_table("catalogcount")
    alembic(tmp_path, "upgrade", "head")


def test_learned_values_up_and_down(tmp_path):
    engine = create_engine(db_url())
    with engine.begin() as c:
        c.execute(text("drop schema public cascade"))
        c.execute(text("create schema public"))

    def there():
        found = inspect(engine)
        learns = {c["name"]: c for c in found.get_columns("job")}.get("learns")
        return found.has_table("learnedvalue"), learns and learns["nullable"]

    alembic(tmp_path, "upgrade", "a7d3e91c5b24")
    assert there() == (True, True)
    alembic(tmp_path, "downgrade", "e8b2c5d90f13")
    assert there() == (False, None)
    alembic(tmp_path, "upgrade", "head")
