"""Exercise the submission, the Postgres work queue and the completion
paths without Docker."""

import json
import os
from hashlib import sha256
import threading
import time
from asyncio import run
from itertools import groupby
from types import SimpleNamespace

import pytest
from psycopg2.extensions import cursor as PgCursor
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import MultipleResultsFound, OperationalError
from sqlmodel import SQLModel, col, delete, select, update

from .. import (
    admission,
    app,
    db as dbmodule,
    jobqueue,
    lanes,
    metadata,
    metrics,
    reuse,
    scanworker,
    tasks,
    translator,
)
from ..db import Database
from ..jobqueue import StepTimeout
from ..lib import indexbackend, yarax
from ..metadata import CandidateChanged
from ..models.agentgroup import AgentGroup
from ..models.generation import CatalogFile
from ..models.job import Job, JobStatus
from ..models.jobdataset import JobDelivery
from ..models.match import NewMatch, match_row
from ..schema import QueryRequestSchema
from .conftest import (
    move_clock,
    one_by_one,
    reset_database,
    scan_here,
)
from .test_auth import parse_metrics, request

# Every sample holds "candidate". A rule that needs it narrows: its select
# lists its candidates and stages them, while one of every file only
# counts them and reads its batches from the catalog as they are taken.
NARROW = 'rule r { strings: $a = "candidate" condition: $a }'
REAL_SCAN = scanworker.scan
REAL_RUN = scanworker.run
WORKER = "worker"


@pytest.fixture
def hunt(database_url, monkeypatch, tmp_path):
    db = Database()
    db.engine = create_engine(database_url, pool_size=20)
    reset_database(db.engine)
    SQLModel.metadata.create_all(db.engine)
    monkeypatch.setattr(app, "db", db)
    db.register_active_agent(WORKER, {}, [])
    db.set_config_key("Mquery", "query_allow_slow", "true")

    # Sample paths by name. They go into the worker group's ursadb catalog,
    # in this order, when a search is submitted; with no generation built
    # a search scans every catalog file (the tail of the index).
    datasets = {"a": [], "b": []}
    registered = set()
    select_calls = []
    scanned = []
    lock = threading.Lock()
    state = SimpleNamespace(
        db=db,
        datasets=datasets,
        scanned=scanned,
        select_calls=select_calls,
        bad_scan=None,
        clock_ahead=0,
        on_select=None,
        active_plugins=[],
    )

    def sync():
        for paths in state.datasets.values():
            new = [p for p in paths if p not in registered]
            if new:
                db.register_catalog_files(WORKER, new)
                registered.update(new)

    real_select = indexbackend.select_dataset

    def select_dataset(agent, claim, renew, pop_size):
        select_calls.append(claim.dataset_id)
        if state.on_select:
            state.on_select(claim)
        return real_select(agent, claim, renew, pop_size)

    monkeypatch.setattr(indexbackend, "select_dataset", select_dataset)

    def scan(process, scanner, fd, info, name, *rest):
        path = os.readlink(f"/proc/self/fd/{fd}")  # The open file scanned.
        with lock:
            scanned.append(path)
        if path == state.bad_scan:
            raise OSError("scan failed")
        match = yarax.Outcome(
            yarax.MATCH, rules=("r",), context={}, size=info.st_size
        )
        return match, sha256(os.pread(fd, info.st_size, 0)).hexdigest()

    # Samples are written right before the search is submitted, which the
    # slack for rounded timestamps would take for "changed".
    monkeypatch.setattr(metadata, "FINE_SLACK_NS", 0)
    # The batches the tests count, however fast the scans are.
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 50)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_FILES", 50)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_NS", 0)
    move_clock(db.engine, lambda now: f"{now} + {state.clock_ahead}")
    monkeypatch.setattr(tasks, "Database", lambda *args: db)
    monkeypatch.setattr(scanworker, "scan", scan)
    monkeypatch.setattr(yarax.FileScanner, "scan_files", one_by_one)

    monkeypatch.setattr(
        scanworker,
        "run",
        lambda job, files, records, _: scan_here(db, job, files, records)[0],
    )

    def plugins(manager, *args):
        manager.active_plugins = state.active_plugins
        manager.plugin_classes = []

    monkeypatch.setattr(tasks.PluginManager, "__init__", plugins)

    def submit(raw_yara="rule r { condition: true }", **kwargs):
        sync()
        data = QueryRequestSchema(
            method="query",
            raw_yara=raw_yara,
            force_slow_queries=True,
            **kwargs,
        )
        return app.query(data, app.User(None)).query_hash

    def lease(group=WORKER):
        return db.lease(group)

    def run(claim, group=WORKER):
        """What a worker does with a step it leased."""
        try:
            tasks.run_claim(db, group, claim)
        except (RuntimeError, OSError):
            pass  # The worker logs it and takes the next step.

    def run_one(group=WORKER):
        claim = lease(group)
        if claim is None:
            return False
        run(claim, group)
        return True

    def drain(group=WORKER):
        while run_one(group):
            pass

    def files(dataset, count):
        for index in range(count):
            path = tmp_path / f"{dataset}-{index}"
            path.write_bytes(b"candidate")
            state.datasets.setdefault(dataset, []).append(str(path))

    def steps(job_id, state_name=None):
        """The job's steps, in the order they were queued."""
        with db.session() as session:
            job = db.get_job(job_id)
            query = db._deliveries(job).order_by(JobDelivery.id)
            if state_name is not None:
                query = query.where(JobDelivery.state == state_name)
            return session.exec(query).all()

    def lease_expiry():
        """A database time by which a lease taken just now has run out."""
        return db.now() + dbmodule.lease_seconds() + 1

    state.submit, state.run_one, state.drain, state.files = (
        submit,
        run_one,
        drain,
        files,
    )
    state.steps, state.lease, state.run = steps, lease, run
    state.sync = sync
    state.lease_expiry = lease_expiry
    yield state
    db.engine.dispose()


def test_single_reads_on_the_search_path(hunt):
    hunt.files("a", 3)
    job_id = hunt.submit(NARROW)
    hunt.run_one()  # Select.
    claim = hunt.lease()
    assert claim.count == 3
    modes = []

    class Cursor(PgCursor):
        def execute(self, statement, *args, **kwargs):
            if not statement.startswith("PREPARE "):
                modes.append(self.connection.autocommit)
            return super().execute(statement, *args, **kwargs)

    @event.listens_for(hunt.db.engine, "do_connect")
    def observe(dialect, record, args, params):
        params["cursor_factory"] = Cursor

    hunt.db.engine.dispose()
    assert hunt.db.get_mquery_config_key("query_allow_slow") == "true"
    assert admission.admit(hunt.db, NARROW).ruleset_id
    assert hunt.db.get_job_detail(job_id).files_in_progress == 3
    page = hunt.db.get_job_matches(job_id, limit=20)
    assert page.matches == [] and page.job.status == JobStatus.processing
    assert modes == [True] * 4

    # A writer reusing the connection still has a transaction.
    with hunt.db.session() as session:
        session.execute(text("DELETE FROM configentry"))
    assert not modes[-1]
    assert hunt.db.get_mquery_config_key("query_allow_slow") == "true"

    # Ambiguous settings still fail closed.
    with hunt.db.session() as session:
        session.execute(
            text(
                "INSERT INTO configentry (plugin, key, value)"
                " VALUES ('Mquery', 'query_allow_slow', 'false')"
            )
        )
        session.commit()
    with pytest.raises(MultipleResultsFound):
        hunt.db.get_mquery_config_key("query_allow_slow")


def test_file_scan_error_costs_that_file_only(hunt):
    hunt.files("a", 3)
    hunt.bad_scan = hunt.datasets["a"][1]
    job_id = hunt.submit()
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete" and job.retry_at is None
    assert "1 files have no verdict" in job.error
    assert (job.files_processed, job.files_errored) == (3, 1)
    matches = hunt.db.get_job_matches(job_id).matches
    assert sorted(m["file"] for m in matches) == [
        hunt.datasets["a"][0],
        hunt.datasets["a"][2],
    ]
    (batch,) = [step for step in hunt.steps(job_id) if step.part >= 0]
    assert [e[:2] for e in batch.exceptions] == [
        [hunt.datasets["a"][1], "error:open_failed:None"]
    ]


def test_all_pinned_datasets_complete(hunt):
    hunt.files("a", 51)
    hunt.files("b", 2)
    job_id = hunt.submit()
    hunt.files("new-after-submission", 1)
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert (job.status, job.total_datasets, job.datasets_left) == (
        JobStatus.done,
        1,
        0,
    )
    expected = sorted(hunt.datasets["a"] + hunt.datasets["b"])
    assert sorted(hunt.scanned) == expected
    assert (
        sorted(
            match["file"] for match in hunt.db.get_job_matches(job_id).matches
        )
        == expected
    )


def test_parallel_batches_can_acknowledge_out_of_order(hunt, monkeypatch):
    hunt.files("a", 51)
    job_id = hunt.submit()
    hunt.run_one()
    # Both batches are queued at once.
    assert [step.part for step in hunt.steps(job_id, "queued")] == [0, 1]
    execute_yara = tasks.Agent.execute_yara

    def scan_batch(agent, job, files, *rest):
        if len(files) == 50:
            hunt.run_one()  # Acknowledge [50, 51) before [0, 50).
            pending = hunt.db.get_job(job_id)
            assert pending.status == JobStatus.processing
            assert pending.files_processed == 1
        return execute_yara(agent, job, files, *rest)

    monkeypatch.setattr(tasks.Agent, "execute_yara", scan_batch)
    hunt.drain()
    assert hunt.db.get_job(job_id).status == JobStatus.done
    assert sorted(hunt.scanned) == sorted(hunt.datasets["a"])


def test_policy_exclusion_gets_separate_credit(hunt):
    hunt.files("a", 2)
    excluded, scanned = hunt.datasets["a"]
    hunt.active_plugins.append(
        SimpleNamespace(
            get_name=lambda: "blacklist",
            is_filter=True,
            keeps_bytes=True,
            is_extractor=False,
            filter=lambda original, path: (
                None if original == excluded else path
            ),
            cleanup=lambda: None,
        )
    )
    job_id = hunt.submit()
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert job.status == JobStatus.done
    assert (job.files_processed, job.files_filtered, job.total_files) == (
        1,
        1,
        2,
    )
    assert hunt.scanned == [scanned]
    # Outcomes are kept per batch, with the files that were not scanned.
    (batch,) = [step for step in hunt.steps(job_id) if step.part >= 0]
    assert (batch.count, batch.filtered, batch.matched) == (2, 1, 1)
    assert [e[:2] for e in batch.exceptions] == [[excluded, "filtered"]]


def test_live_plugin_is_required_before_pop(hunt):
    hunt.files("a", 1)
    hunt.db.register_active_agent("worker", {}, ["resolver"])
    job_id = hunt.submit(required_plugins=["resolver"])
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "resolver" in job.error
    assert not hunt.select_calls


def test_cancel_during_scan_fences_results(hunt, monkeypatch):
    hunt.files("a", 1)
    job_id = hunt.submit()
    execute_yara = tasks.Agent.execute_yara

    def scan_batch(agent, *args):
        outcomes = execute_yara(agent, *args)
        hunt.db.cancel_job(job_id)
        return outcomes

    monkeypatch.setattr(tasks.Agent, "execute_yara", scan_batch)
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status == JobStatus.cancelled
    assert (job.files_processed, job.files_in_progress) == (0, 0)
    assert hunt.db.get_job_matches(job_id).matches == []
    # Cancelling is a state of the steps: no worker takes one any more.
    assert {step.state for step in hunt.steps(job_id)} == {
        "done",
        "cancelled",
    }
    assert hunt.lease() is None


def test_cancelled_search_has_nothing_to_lease(hunt, monkeypatch):
    monkeypatch.setattr(dbmodule, "BATCH_WINDOW", 1)
    hunt.files("a", 120)
    job_id = hunt.submit(NARROW)
    hunt.run_one()
    assert len(hunt.steps(job_id, "waiting")) == 2
    claim = hunt.lease()
    hunt.db.cancel_job(job_id)
    assert hunt.lease() is None
    assert not hunt.db.heartbeat(claim.token)
    hunt.run(claim)
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.cancelled, 0)
    assert {step.state for step in hunt.steps(job_id)} == {
        "done",
        "cancelled",
    }


def test_step_is_stopped_at_its_timeout(hunt, monkeypatch):
    """The timeout a step was queued with stops it, as a queue worker's
    death penalty used to."""
    hunt.files("a", 1)
    monkeypatch.setenv("QUEUE_JOB_TIMEOUT", "1")
    tasks.app_config.queue.clear_cache()

    def stuck(*args):
        time.sleep(30)

    try:
        job_id = hunt.submit()
        hunt.run_one()
        monkeypatch.setattr(scanworker, "scan", stuck)
        started = time.monotonic()
        with pytest.raises(StepTimeout):
            tasks.run_claim(hunt.db, WORKER, hunt.lease())
    finally:
        monkeypatch.delenv("QUEUE_JOB_TIMEOUT")
        tasks.app_config.queue.clear_cache()
    assert time.monotonic() - started < 10
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "timeout" in job.error
    assert (job.files_processed, job.files_errored) == (0, 1)


class LostWorker(BaseException):
    """Simulate a worker that dies (kill -9) and so never gets to run its
    exception handlers."""


def claim_expiry(hunt):
    """A database time by which a step leased just now is past its
    deadline, heartbeat or not."""
    return (
        hunt.db.now()
        + tasks.app_config.queue.job_timeout
        + dbmodule.CLAIM_MARGIN
        + 1
    )


@pytest.mark.parametrize(
    "phase", ["before scan", "mid scan", "before ack", "after ack"]
)
def test_lost_worker_gives_its_batch_back(hunt, monkeypatch, phase):
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()
    lost = hunt.lease()

    def lose_worker(*args, **kwargs):
        raise LostWorker

    acknowledge = hunt.db.acknowledge_batch

    def after_ack(*args, **kwargs):
        acknowledge(*args, **kwargs)
        raise LostWorker

    with monkeypatch.context() as overrides:
        if phase == "before scan":
            overrides.setattr(tasks.Agent, "execute_yara", lose_worker)
        elif phase == "mid scan":
            overrides.setattr(scanworker, "scan", lose_worker)
        else:
            overrides.setattr(
                hunt.db,
                "acknowledge_batch",
                after_ack if phase == "after ack" else lose_worker,
            )
        with pytest.raises(LostWorker):
            tasks.run_claim(hunt.db, WORKER, lost)

    # The lease still stands: the worker could just be slow.
    hunt.db.watch_searches(hunt.db.now() + 1)
    (batch,) = [step for step in hunt.steps(job_id) if step.part == 0]
    assert batch.state == ("done" if phase == "after ack" else "claimed")
    # Its heartbeat stopped, so the lease runs out and the reaper gives
    # the batch back to the queue. The search goes on in this attempt.
    hunt.db.watch_searches(hunt.lease_expiry())
    job = hunt.db.get_job(job_id)
    (batch,) = [step for step in hunt.steps(job_id) if step.part == 0]
    if phase == "after ack":
        assert (batch.state, job.files_processed) == ("done", 1)
    else:
        assert job.status == JobStatus.processing
        assert (batch.state, batch.attempts) == ("queued", 1)
        assert job.files_processed == 0
        assert hunt.db.get_job_matches(job_id).matches == []
        # The lost worker comes back: its lease is gone, it records nothing.
        hunt.run(lost)
        assert hunt.db.get_job(job_id).files_processed == 0
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no) == (JobStatus.done, 1)
    assert len(hunt.db.get_job_matches(job_id).matches) == 1


def test_batch_that_keeps_losing_its_worker_ends_the_attempt(hunt):
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()
    for _ in range(dbmodule.MAX_STEP_LEASES):
        assert hunt.lease() is not None  # ... and the worker dies.
        hunt.db.watch_searches(hunt.lease_expiry())
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "lost its worker 3 times" in job.error
    assert job.retry_at is not None
    assert [step.state for step in hunt.steps(job_id)] == ["done", "failed"]
    hunt.db.watch_searches(job.retry_at)
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no) == (JobStatus.done, 2)


@pytest.mark.parametrize("backend", ["ursadb_v6", None])
def test_search_pinned_on_v6_ends_for_good(hunt, backend):
    """A search from before ursadb v6 was removed can't select anything:
    its attempt fails, and the retry ends it with a note to submit it
    again."""
    hunt.files("a", 2)
    job_id = hunt.submit()
    with hunt.db.session() as session:
        session.execute(
            text("UPDATE job SET index_backend = :backend WHERE id = :job"),
            dict(backend=backend, job=job_id),
        )
        session.execute(
            text(
                "UPDATE jobagent SET tail_watermark = NULL, "
                "generation_id = NULL WHERE job_id = "
                "(SELECT internal_id FROM job WHERE id = :job)"
            ),
            dict(job=job_id),
        )
        session.commit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status == JobStatus.incomplete and job.retry_at is not None
    hunt.db.watch_searches(job.retry_at)
    job = hunt.db.get_job(job_id)
    assert job.status == JobStatus.incomplete
    assert (job.retry_at, job.attempt_no) == (None, 1)
    assert job.finished is not None and "submit it again" in job.error
    hunt.drain()
    hunt.db.watch_searches(hunt.db.now() + 10**6)
    assert hunt.db.get_job(job_id).status == JobStatus.incomplete
    assert hunt.db.get_job(job_id).attempt_no == 1


def test_a_new_attempt_starts_its_totals_from_zero(hunt):
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()
    for _ in range(dbmodule.MAX_STEP_LEASES):
        assert hunt.lease() is not None  # ... and the worker dies.
        hunt.db.watch_searches(hunt.lease_expiry())
    retry_at = hunt.db.get_job(job_id).retry_at
    assert retry_at is not None
    # What the first attempt spent, and a budget one file fits in.
    totals = ("bytes_scanned", "scan_timeouts", "scan_cpu_ns", "scan_ns")
    with hunt.db.session() as session:
        session.execute(
            text(
                "UPDATE job SET byte_budget = :size, "
                + ", ".join(f"{total} = 1000" for total in totals)
                + " WHERE id = :job"
            ),
            dict(size=len(b"candidate"), job=job_id),
        )
        session.commit()
    hunt.db.watch_searches(retry_at)
    job = hunt.db.get_job(job_id)
    assert job.attempt_no == 2
    assert [getattr(job, total) for total in (*totals, "lookup_ns")] == [0] * 5
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.lane) == (JobStatus.done, "batch")
    assert job.bytes_scanned == len(b"candidate")


def test_lost_select_is_read_again_from_the_start(hunt, monkeypatch):
    """A select that dies half way through its iterator has staged some
    batches. They are not work, and the next lease of the select drops
    them and starts over on a new iterator."""
    monkeypatch.setattr(tasks, "POP_SIZE", 50)
    hunt.files("a", 101)
    job_id = hunt.submit(NARROW)
    stage = hunt.db.stage_batches
    calls = []

    def dies_after_one(*args, **kwargs):
        calls.append(1)
        stage(*args, **kwargs)
        if len(calls) == 1:
            raise LostWorker

    lost = hunt.lease()
    with monkeypatch.context() as overrides:
        overrides.setattr(hunt.db, "stage_batches", dies_after_one)
        with pytest.raises(LostWorker):
            tasks.run_claim(hunt.db, WORKER, lost)
    assert [step.state for step in hunt.steps(job_id)] == ["claimed", "staged"]
    assert hunt.lease() is None  # Staged batches are no work yet.

    hunt.db.watch_searches(hunt.lease_expiry())
    # The lost worker carries on with its iterator: too late, it stages
    # nothing more.
    rest = [(id, 9) for id in range(51, 101)]
    assert not hunt.db.stage_batches(job_id, lost.token, 1, 50, rest)
    assert [step.state for step in hunt.steps(job_id)] == ["queued", "staged"]
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no, job.total_files) == (
        JobStatus.done,
        1,
        101,
    )
    assert hunt.select_calls == ["ursadb:tail", "ursadb:tail"]
    assert hunt.scanned == hunt.datasets["a"]
    batches = [step for step in hunt.steps(job_id) if step.part >= 0]
    assert [(step.start_offset, step.end_offset) for step in batches] == [
        (0, 50),
        (50, 100),
        (100, 101),
    ]


def test_a_long_select_has_larger_batches(hunt, monkeypatch):
    monkeypatch.setattr(tasks, "POP_SIZE", 100)
    monkeypatch.setattr(dbmodule, "STREAM_LONG_FILES", 100)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_FILES", 70)
    hunt.files("a", 230)
    job_id = hunt.submit(NARROW)
    hunt.drain()
    assert hunt.db.get_job(job_id).status == JobStatus.done
    assert hunt.scanned == hunt.datasets["a"]
    batches = [step for step in hunt.steps(job_id) if step.part >= 0]
    assert [(b.part, b.start_offset, b.end_offset) for b in batches] == [
        (0, 0, 70),
        (1, 70, 100),
        (2, 100, 170),
        (3, 170, 200),
        (4, 200, 230),
    ]


def sized_files(hunt, tmp_path, sizes):
    """Samples of these byte sizes, each holding "candidate". A size of
    None is a catalog row that has no size."""
    unknown = []
    for index, size in enumerate(sizes):
        path = tmp_path / f"sized-{index}"
        path.write_bytes(b"candidate".ljust(size or 1000, b"."))
        hunt.datasets["a"].append(str(path))
        if size is None:
            unknown.append(str(path))
    return unknown


def submit_sized(hunt, tmp_path, sizes, lane=None):
    unknown = sized_files(hunt, tmp_path, sizes)
    job_id = hunt.submit(NARROW)
    with hunt.db.session() as session:
        if unknown:
            session.execute(
                update(CatalogFile)
                .where(col(CatalogFile.path).in_(unknown))
                .values(size=None)
            )
        if lane is not None:
            session.execute(
                text("UPDATE job SET lane = :lane WHERE id = :id"),
                dict(lane=lane, id=job_id),
            )
        session.commit()
    return job_id


def spread_batches(hunt, job_id):
    batches = [step for step in hunt.steps(job_id) if step.part >= 0]
    return [(b.part, b.start_offset, b.end_offset) for b in batches]


def catalog_ids(hunt, paths):
    with hunt.db.session() as session:
        ids = dict(
            session.exec(
                select(CatalogFile.path, CatalogFile.id).where(
                    col(CatalogFile.path).in_(paths)
                )
            ).all()
        )
    return [ids[path] for path in paths]


@pytest.mark.parametrize("gap", [False, True])
def test_a_lease_reads_only_consecutive_ids_as_a_range(hunt, monkeypatch, gap):
    hunt.files("a", 12)
    hunt.sync()
    paths = list(hunt.datasets["a"])
    ids = catalog_ids(hunt, paths)
    if gap:
        with hunt.db.session() as session:
            session.execute(
                text("UPDATE catalogfile SET retired_ns = 1 WHERE id = :id"),
                dict(id=ids.pop(4)),
            )
            session.commit()
        paths.pop(4)
    job_id = hunt.submit()
    hunt.run_one()
    if not gap:
        monkeypatch.setattr(
            dbmodule, "BATCH", lambda *a, **kw: pytest.fail("probed every id")
        )
    claim = hunt.lease()
    assert claim.ids == ids and claim.files == paths
    hunt.run(claim)
    job = hunt.db.get_job(job_id)
    assert job.files_matched == len(paths) and job.certificate["coverage_ok"]
    assert hunt.scanned == paths


def test_a_raw_stream_uses_its_packed_stamps(hunt, monkeypatch):
    hunt.files("a", 12)
    hunt.sync()
    paths = hunt.datasets["a"]
    expected = hunt.db.sources_and_stamps(paths, WORKER)
    assert len(expected[1]) == len(paths)
    job_id = hunt.submit()
    hunt.run_one()
    monkeypatch.setattr(
        dbmodule,
        "sources_and_stamps",
        lambda *args: pytest.fail("rebuilt catalog rows for small raw files"),
    )
    claim = hunt.lease()
    assert claim.files == paths and claim.known == expected
    hunt.run(claim)
    assert hunt.db.get_job(job_id).certificate["coverage_ok"]


def test_small_select_spreads_over_the_live_workers(
    hunt, tmp_path, monkeypatch
):
    """A select of fewer batches than the group has workers is cut into
    one batch for each, of about the same bytes, so they scan it
    together."""
    monkeypatch.setattr(dbmodule, "SPREAD_MIN_BYTES", 1000)
    hunt.db.report_workers("daemon", WORKER, 4)
    job_id = submit_sized(hunt, tmp_path, [4000] + [500] * 8 + [1000] * 4)
    hunt.run_one()  # The select.
    names = hunt.datasets["a"]
    batches = [step for step in hunt.steps(job_id) if step.part >= 0]
    assert [(b.part, b.start_offset, b.end_offset) for b in batches] == [
        (0, 0, 1),
        (1, 1, 7),
        (2, 7, 11),
        (3, 11, 13),
    ]
    for batch in batches:
        assert batch.state == "queued"
        assert batch.candidate_ids == catalog_ids(
            hunt, names[batch.start_offset : batch.end_offset]
        )
    assert len({batch.token for batch in batches}) == 4
    # A worker that loses its batch leaves it to another.
    lost = hunt.lease()
    hunt.db.watch_searches(hunt.lease_expiry())
    hunt.drain()
    assert hunt.db.heartbeat(lost.token) is False
    job = hunt.db.get_job(job_id)
    assert (job.status, job.total_files, job.files_processed) == (
        JobStatus.done,
        13,
        13,
    )
    assert job.certificate["coverage_ok"]
    assert sorted(hunt.scanned) == sorted(names)
    assert len(hunt.db.get_job_matches(job_id).matches) == 13


@pytest.mark.parametrize(
    "workers, sizes, expected",
    [
        (None, [1000] * 4, [(0, 0, 4)]),  # no daemon has reported
        (1, [1000] * 4, [(0, 0, 4)]),  # one worker
        (4, [100] * 4, [(0, 0, 4)]),  # too few bytes to share
        (4, [5000], [(0, 0, 1)]),
        (4, [3000] * 2, [(0, 0, 1), (1, 1, 2)]),  # fewer files than workers
        (2, [1000] * 60, [(0, 0, 50), (1, 50, 60)]),  # as many as workers
        # A short tail goes with the batch before it: no batch is small.
        (2, [15000, 500], [(0, 0, 2)]),
        # Rows with no size weigh nothing.
        (4, [2000, 2000, None, None], [(0, 0, 1), (1, 1, 4)]),
        # A big file alone, the rest at most BATCH_SIZE a batch.
        (4, [20000] + [100] * 60, [(0, 0, 1), (1, 1, 51), (2, 51, 61)]),
        # When BATCH_SIZE would make more batches than workers, or small
        # ones, the select keeps its plain batches.
        (4, [2500] + [10] * 60, [(0, 0, 50), (1, 50, 61)]),
        (4, [20] * 125, [(0, 0, 50), (1, 50, 100), (2, 100, 125)]),
        (
            4,
            [20000, 20000] + [100] * 101,
            [(0, 0, 50), (1, 50, 100), (2, 100, 103)],
        ),
    ],
)
def test_select_spreads_only_where_workers_and_bytes_allow(
    hunt, tmp_path, monkeypatch, workers, sizes, expected
):
    monkeypatch.setattr(dbmodule, "SPREAD_MIN_BYTES", 1000)
    if workers is not None:
        hunt.db.report_workers("daemon", WORKER, workers)
    job_id = submit_sized(hunt, tmp_path, sizes)
    hunt.drain()
    assert spread_batches(hunt, job_id) == expected
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.done, len(sizes))


@pytest.mark.parametrize(
    "lane, expected",
    [
        ("interactive", [(0, 0, 1), (1, 1, 2), (2, 2, 3), (3, 3, 4)]),
        ("batch", [(0, 0, 2), (1, 2, 4)]),
    ],
)
def test_batch_lane_spreads_over_the_workers_it_may_use(
    hunt, tmp_path, monkeypatch, lane, expected
):
    """With lanes, half of the workers take interactive steps only."""
    monkeypatch.setattr(dbmodule, "SPREAD_MIN_BYTES", 1000)
    hunt.db.report_workers("daemon", WORKER, 4)
    job_id = submit_sized(hunt, tmp_path, [1000] * 4, lane=lane)
    monkeypatch.setattr(lanes, "enabled", lambda: True)
    hunt.run_one()  # The select.
    assert spread_batches(hunt, job_id) == expected


def test_queued_steps_wait_for_a_worker(hunt):
    hunt.files("a", 2)
    job_id = hunt.submit()
    hunt.run_one()  # Select "a". Its batch waits behind other searches.

    before = [(step.token, step.state) for step in hunt.steps(job_id)]
    hunt.db.watch_searches(claim_expiry(hunt) * 2 - int(time.time()))
    assert hunt.db.get_job(job_id).status == JobStatus.processing
    assert [(step.token, step.state) for step in hunt.steps(job_id)] == before
    hunt.drain()
    assert hunt.db.get_job(job_id).status == JobStatus.done


def test_search_nobody_takes_is_given_up(hunt, monkeypatch):
    hunt.files("a", 2)
    monkeypatch.setenv("QUEUE_WAIT", "1000")
    tasks.app_config.queue.clear_cache()
    try:
        job_id = hunt.submit()
        submitted = hunt.db.get_job(job_id).last_progress
        hunt.db.watch_searches(submitted + 999)
        assert hunt.db.get_job(job_id).status == JobStatus.processing
        hunt.db.watch_searches(submitted + 1001)
        job = hunt.db.get_job(job_id)
        assert job.status.value == "incomplete"
        assert "No worker" in job.error
    finally:
        monkeypatch.delenv("QUEUE_WAIT")
        tasks.app_config.queue.clear_cache()


# A lease is the licence to run a step. A worker that lost it (it was
# too slow, or it was taken for dead) cannot record anything.


def test_stale_lease_cannot_record_a_batch(hunt, monkeypatch):
    hunt.files("a", 51)
    job_id = hunt.submit()
    hunt.run_one()  # select a
    stale = hunt.lease()
    hunt.db.watch_searches(hunt.lease_expiry())
    hunt.clock_ahead = dbmodule.lease_seconds() + 1
    fresh = hunt.lease()
    assert (fresh.part, fresh.files) == (stale.part, stale.files)
    assert fresh.token != stale.token
    # The stale holder runs and tries to record, before and after the
    # new holder does: neither counts. Its matches are not even added, to
    # be in the way of others that add the same ones.
    with monkeypatch.context() as patch:
        patch.setattr(Database, "_add_matches", None)
        hunt.run(stale)
    assert hunt.db.get_job(job_id).files_processed == 0
    hunt.run(fresh)
    hunt.run(stale)
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.processing, 50)
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no, job.files_processed) == (
        JobStatus.done,
        1,
        51,
    )
    assert len(hunt.db.get_job_matches(job_id).matches) == 51


def test_select_is_leased_once(hunt):
    hunt.files("a", 1)
    job_id = hunt.submit()
    in_flight = []

    def another_worker(command):
        if not in_flight:
            in_flight.append(hunt.lease())  # Nothing for it.

    hunt.on_select = another_worker
    hunt.run_one()
    assert in_flight == [None]
    assert hunt.select_calls == ["ursadb:tail"]
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no, job.total_files) == (
        JobStatus.done,
        1,
        1,
    )


def test_stray_worker_cannot_fail_a_healthy_attempt(hunt):
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()
    # The select's own token, after it is done: a real one, but no
    # longer a lease, whatever it says went wrong.
    (select_step,) = hunt.steps(job_id, "done")
    assert select_step.token
    hunt.db.fail_attempt(job_id, select_step.token, "made up")
    hunt.db.fail_attempt(job_id, "mquery-nobody", "made up")
    assert hunt.db.get_job(job_id).status == JobStatus.processing
    hunt.drain()
    assert hunt.db.get_job(job_id).status == JobStatus.done


def test_heartbeat_keeps_a_lease_up_to_its_deadline(hunt):
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()
    claim = hunt.lease()
    lease = dbmodule.lease_seconds()
    (batch,) = hunt.steps(job_id, "claimed")
    deadline = batch.deadline
    # A live worker beats well within its lease, and is left alone.
    while hunt.clock_ahead + lease < deadline - hunt.db.now():
        hunt.clock_ahead += lease // 2
        assert hunt.db.heartbeat(claim.token)
        hunt.db.watch_searches(hunt.db.now())
        assert hunt.steps(job_id, "claimed")
    # Never past the deadline, though.
    (batch,) = hunt.steps(job_id, "claimed")
    assert batch.lease_until <= batch.deadline
    hunt.clock_ahead += lease
    assert not hunt.db.heartbeat(claim.token)
    hunt.db.watch_searches(hunt.db.now())
    assert [step.state for step in hunt.steps(job_id) if step.part == 0] == [
        "queued"
    ]


@pytest.mark.parametrize("winner", ["worker", "reaper"])
def test_acknowledgement_races_lease_expiry(hunt, monkeypatch, winner):
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()
    acknowledge = hunt.db.acknowledge_batch
    results = []

    def racing(*args, **kwargs):
        if winner == "reaper":
            hunt.db.watch_searches(hunt.lease_expiry())
        results.append(acknowledge(*args, **kwargs))
        if winner == "worker":
            hunt.db.watch_searches(hunt.lease_expiry())

    with monkeypatch.context() as overrides:
        overrides.setattr(hunt.db, "acknowledge_batch", racing)
        hunt.run_one()
    job = hunt.db.get_job(job_id)
    if winner == "worker":
        assert results == [True]
        assert job.files_processed == 1
    else:
        assert results == [False]
        assert job.files_processed == 0
        assert hunt.db.get_job_matches(job_id).matches == []
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no, job.files_processed) == (
        JobStatus.done,
        1,
        1,
    )


def test_select_queues_every_batch(hunt):
    hunt.files("a", 201)
    hunt.files("b", 1)
    job_id = hunt.submit()
    hunt.run_one()
    assert len(hunt.select_calls) == 1
    queued = hunt.steps(job_id, "queued")
    assert [step.part for step in queued] == [0, 1, 2, 3, 4]
    assert sum(step.count for step in queued) == 202
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.done, 202)
    assert hunt.scanned == hunt.datasets["a"] + hunt.datasets["b"]


@pytest.mark.parametrize("narrow", [True, False])
def test_at_most_a_window_of_batches_is_queued(hunt, monkeypatch, narrow):
    """A search of every file does not even write the batches behind
    the window: they are read from the catalog a few at a time, as the
    ones before are done."""
    monkeypatch.setattr(dbmodule, "BATCH_WINDOW", 2)
    monkeypatch.setattr(dbmodule, "STREAM_REFILL", 2)
    hunt.files("a", 201)
    job_id = hunt.submit(**({"raw_yara": NARROW} if narrow else {}))
    hunt.run_one()
    queued = hunt.steps(job_id, "queued")
    assert sorted(step.part for step in queued) == [0, 1]
    assert len(hunt.steps(job_id, "waiting")) == (3 if narrow else 0)
    hunt.run_one()
    # The first done, the next two queued behind the window.
    queued = hunt.steps(job_id, "queued")
    assert sorted(step.part for step in queued) == (
        [1, 2] if narrow else [1, 2, 3]
    )
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.done, 201)
    assert hunt.scanned == hunt.datasets["a"]


@pytest.mark.parametrize("unknown", [False, True])
def test_stream_queues_catalog_slices_across_a_gap(hunt, monkeypatch, unknown):
    monkeypatch.setattr(hunt.db, "_live_workers", lambda *_: 1)
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 2)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_FILES", 4)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_BYTES", 3 * len(b"candidate"))
    hunt.files("a", 18)
    paths = list(hunt.datasets["a"])
    # The first three active files reach the byte limit exactly. Leave
    # the empty one for the next batch even though it would fit.
    with open(paths[4], "wb"):
        pass
    hunt.sync()
    assert hunt.db.retire_catalog_files([paths.pop(1)]) == 1
    ids = catalog_ids(hunt, paths)
    if unknown:  # Even the last size in the window caps every batch.
        with hunt.db.engine.begin() as conn:
            conn.execute(
                text("UPDATE catalogfile SET size = NULL WHERE id = :id"),
                dict(id=ids[15]),
            )
    job_id = hunt.submit()
    hunt.run_one()
    steps = hunt.steps(job_id, "queued")
    assert [s.count for s in steps] == ([2] * 4 if unknown else [3, 4, 3, 3])
    # A batch of any size keeps the lane of its search.
    assert {s.lane for s in steps} == {
        lanes.PRIORITY[hunt.db.get_job(job_id).lane]
    }
    for step in steps:
        batch = ids[step.start_offset : step.end_offset]
        assert step.candidate_ids == batch
        assert step.manifest_sha256 == tasks.manifest_digest(map(str, batch))
    hunt.drain()
    assert hunt.scanned == paths
    assert hunt.db.get_job(job_id).certificate["coverage_ok"]


def test_long_stream_refills_after_a_lost_lease(hunt, monkeypatch):
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 2)
    monkeypatch.setattr(dbmodule, "STREAM_REFILL", 2)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_FILES", 4)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_BYTES", 3 * len(b"candidate"))
    monkeypatch.setattr(hunt.db, "_live_workers", lambda *_: 1)
    hunt.files("a", 13)
    job_id = hunt.submit()
    hunt.run_one()
    lost = hunt.lease()
    assert lost.files == hunt.datasets["a"][:3]
    hunt.run_one()  # The second batch finishes first.
    hunt.db.watch_searches(hunt.lease_expiry())
    hunt.run(lost)  # The expired token cannot advance the stream.
    assert hunt.db.get_job(job_id).files_processed == 3
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed, job.files_matched) == (
        JobStatus.done,
        13,
        13,
    )
    assert spread_batches(hunt, job_id) == [
        (0, 0, 3),
        (1, 3, 6),
        (2, 6, 9),
        (3, 9, 12),
        (4, 12, 13),
    ]


def test_batches_of_a_stream_get_smaller_towards_the_end():
    """The workers so reach it together."""
    sizes = dbmodule.stream_batch_files
    assert sizes(10**6, 4, 3, 0) == [400] * 3  # not measured yet
    assert sizes(10**6, 4, 3, 10) == [400] * 3  # a cold disk
    assert sizes(10**6, 4, 2, 2000.5) == [2000] * 2
    assert sizes(10**6, 4, 1, 10**9) == [dbmodule.STREAM_MOST_FILES]
    assert sizes(8000, 4, 8, 2000) == [
        *(2000, 1500, 1125, 843, 633),
        *(500, 500, 500),
    ]
    assert sizes(1000, 4, 6, 0) == [250, 187, 140, 105, 100, 100]
    assert sizes(10, 4, 1, 10**9) == [dbmodule.STREAM_MOST_FILES // 4]


@pytest.mark.parametrize("large", [False, True])
def test_batches_of_a_stream_grow_with_the_measured_speed(
    hunt, monkeypatch, tmp_path, large
):
    """In files and in bytes, also in a small collection."""
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 2)
    monkeypatch.setattr(dbmodule, "STREAM_REFILL", 2)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_FILES", 4)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_NS", 3600 * 10**9)
    monkeypatch.setattr(hunt.db, "_live_workers", lambda *_: 1)
    if large:
        monkeypatch.setattr(dbmodule, "STREAM_BATCH_BYTES", 1)
    sized_files(hunt, tmp_path, [9000 if large else 9] * 100)
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_matched) == (JobStatus.done, 100)
    assert hunt.scanned == hunt.datasets["a"]
    counts = [step.count for step in hunt.steps(job_id) if step.part >= 0]
    assert counts == ([2, 2, 96] if large else [4, 4, 92])


@pytest.mark.parametrize("sized, files", [(True, 4), (False, 2)])
def test_long_stream_queues_enough_for_every_worker(
    hunt, monkeypatch, sized, files
):
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 2)
    monkeypatch.setattr(dbmodule, "STREAM_REFILL", 2)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_FILES", 4)
    monkeypatch.setattr(hunt.db, "_live_workers", lambda *_: 3)
    hunt.files("a", 50)
    job_id = hunt.submit()
    if not sized:  # They may be large.
        with hunt.db.session() as session:
            session.execute(text("UPDATE catalogfile SET size = NULL"))
            session.commit()
    hunt.run_one()
    parts = [s for s in hunt.steps(job_id) if s.part >= 0]
    assert [s.count for s in parts] == [files] * 3
    # The first to finish need not be part zero. While that one is still
    # running, the next worker should already be able to take a larger batch.
    first = hunt.lease()
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_NS", 3600 * 10**9)
    hunt.run_one()
    waiting = hunt.steps(job_id, "queued")
    assert [s.part for s in waiting] == ([2, 3] if sized else [2, 3, 4])
    assert waiting[1].count == (38 if sized else 2)
    hunt.run(first)
    hunt.drain()
    assert sorted(hunt.scanned) == sorted(hunt.datasets["a"])
    assert hunt.db.get_job(job_id).status == JobStatus.done


@pytest.mark.parametrize("known", [False, True])
def test_workers_keep_scanning_while_the_next_refill_is_in_flight(
    hunt, monkeypatch, known
):
    monkeypatch.setattr(hunt.db, "_live_workers", lambda *_: 4)
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 2)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_FILES", 4)
    monkeypatch.setattr(dbmodule, "STREAM_MOST_FILES", 6)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_NS", 3600 * 10**9)
    if known:
        monkeypatch.setattr(dbmodule.reuse, "raw_reach", lambda *_: 10**9)
    hunt.files("a", 100)
    job_id = hunt.submit()
    hunt.run_one()  # Select.
    initial = [6] * 8 if known else [4] * 4
    assert [s.count for s in hunt.steps(job_id, "queued")] == initial
    for _ in range(4):
        hunt.run_one()  # Part zero finishes first.
    slow = hunt.lease()
    assert slow.part == 4
    for _ in range(3):
        hunt.run_one()
    assert [s.count for s in hunt.steps(job_id, "queued")] == [6] * 4
    hunt.run(slow)
    hunt.drain()
    assert sorted(hunt.scanned) == sorted(hunt.datasets["a"])
    assert hunt.db.get_job(job_id).status == JobStatus.done


def test_kept_hashes_are_read_for_the_large_files(hunt, monkeypatch, tmp_path):
    """Of a batch of any size."""
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_FILES", 60)
    monkeypatch.setattr(hunt.db, "_live_workers", lambda *_: 1)
    monkeypatch.setattr(yarax, "SMALL_FILE", 10)
    sized_files(hunt, tmp_path, [9] * 59 + [11])
    small, large = hunt.datasets["a"][-2:]
    hunt.db.save_digests({large: ("stamp", "kept"), small: ("s", "k")})
    given, run = [], scanworker.run

    def spy(job, files, *rest):
        given.append((len(files), job.digests))
        return run(job, files, *rest)

    monkeypatch.setattr(scanworker, "run", spy)
    hunt.submit()
    hunt.drain()
    assert given == [(60, {large: ("stamp", "kept")})]


def test_later_search_gets_workers_before_an_earlier_one_drains(
    hunt, monkeypatch
):
    monkeypatch.setattr(dbmodule, "BATCH_WINDOW", 2)
    hunt.files("a", 500)
    first = hunt.submit()
    hunt.run_one()  # The first search's select of a: 10 batches.
    second = hunt.submit()
    hunt.clock_ahead = 2  # Batches queued from now on come after it.
    order = []
    while True:
        claim = hunt.lease()
        if claim is None:
            break
        order.append(claim.job.id)
        hunt.run(claim)
    assert hunt.db.get_job(first).status == JobStatus.done
    assert hunt.db.get_job(second).status == JobStatus.done
    last_of_first = len(order) - 1 - order[::-1].index(first)
    assert order.index(second) < 4 < last_of_first


def test_a_search_goes_before_the_waiting_batches_of_a_full_scan(hunt):
    """Those queued ahead for the workers, up to a second before it."""
    hunt.files("a", 500)
    now = int(time.time())
    move_clock(hunt.db.engine, lambda _: now)
    full = hunt.submit()
    hunt.run_one()
    assert len([s for s in hunt.steps(full) if s.state == "queued"]) > 1
    search = hunt.submit()
    with hunt.db.engine.begin() as conn:  # Sent in the same second.
        same = text("UPDATE jobdelivery SET queued_at = :now WHERE part < 0")
        conn.execute(same, {"now": now})
    order = []
    while claim := hunt.lease():
        order.append(claim.job.id)
        hunt.run(claim)
    assert order[:3] == [search, full, full]


# Several workers at once, for real: Postgres hands each step to one of
# them (SKIP LOCKED), however they race.


def test_waiter_never_returns_its_connection_to_the_pool(hunt, monkeypatch):
    """The LISTEN connection runs in autocommit. Back in the pool, it
    would make the next search step's row locks last one statement."""
    waiter = jobqueue.Waiter(hunt.db.engine)
    waiter.wait(0.01)
    listening = waiter.connection.dbapi_connection

    def broken(*args, **kwargs):
        raise ValueError("filedescriptor out of range in select()")

    with monkeypatch.context() as overrides:
        overrides.setattr(jobqueue.selectors, "DefaultSelector", broken)
        overrides.setattr(jobqueue, "sleep", lambda seconds: None)
        waiter.wait(0.01)
    assert waiter.connection is None
    assert listening.closed

    waiter.wait(0.01)
    listening = waiter.connection.dbapi_connection
    waiter.close()
    assert listening.closed
    for _ in range(25):
        with hunt.db.engine.connect() as connection:
            dbapi = connection.connection.dbapi_connection
            assert dbapi is not listening and not dbapi.autocommit


@pytest.mark.parametrize("workers", [16, 36])
def test_concurrent_leases_never_share_a_step(hunt, monkeypatch, workers):
    # A window of the first 16 batches, or all 36. Sixteen callers
    # should claim every queued batch exactly once in either case.
    monkeypatch.setattr(hunt.db, "_live_workers", lambda *_: workers)
    hunt.files("a", 1800)
    job_id = hunt.submit()
    hunt.run_one()
    claims = []
    barrier = threading.Barrier(16)

    def take():
        barrier.wait()
        while True:
            claim = hunt.lease()
            if claim is None:
                return
            claims.append(claim)

    threads = [threading.Thread(target=take) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(claims) == workers
    assert len({claim.token for claim in claims}) == workers
    assert len({(claim.dataset_pk, claim.part) for claim in claims}) == workers
    assert len(hunt.steps(job_id, "claimed")) == workers


@pytest.mark.parametrize("joined", [False, True])
def test_concurrent_workers_scan_every_file_once(hunt, monkeypatch, joined):
    if joined:  # Its batches are, as they are leased.
        monkeypatch.setattr(dbmodule, "BATCH_SIZE", 10)
        monkeypatch.setattr(dbmodule, "STREAM_BATCH_NS", 10**8)
    hunt.files("a", 1000)
    hunt.files("b", 990)
    job_id = hunt.submit(NARROW) if joined else hunt.submit()
    threads = [threading.Thread(target=hunt.drain) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    hunt.drain()  # A select may have queued work after a thread left.
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no, job.files_processed) == (
        JobStatus.done,
        1,
        1990,
    )
    assert sorted(hunt.scanned) == sorted(
        hunt.datasets["a"] + hunt.datasets["b"]
    )
    batches = [step for step in hunt.steps(job_id) if step.part >= 0]
    assert all((step.state, step.attempts) == ("done", 1) for step in batches)
    assert not joined or len(batches) < 150
    assert len(hunt.db.get_job_matches(job_id).matches) == 1990
    assert job.certificate["coverage_ok"]


@pytest.fixture
def fast(hunt, monkeypatch):
    """A select of 30 batches of 10 files, 8 of them queued at a time, of
    which the first is done: any number can be scanned in time."""
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 10)
    monkeypatch.setattr(dbmodule, "BATCH_WINDOW", 8)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_NS", 10**12)
    monkeypatch.setattr(hunt.db, "_live_workers", lambda *_, **k: 2)
    hunt.files("a", 300)
    hunt.job_id = hunt.submit(NARROW)
    hunt.run_one()
    hunt.run_one()
    return hunt


def batch_files(hunt, state=None):
    return {
        step.part: step.count
        for step in hunt.steps(hunt.job_id, state)
        if step.part >= 0
    }


def test_a_fast_select_joins_its_batches(fast):
    """The next batch takes in the queued ones after it, and once it is
    done, as many move up from behind the window."""
    assert batch_files(fast, "queued") == {part: 10 for part in range(1, 9)}
    fast.run_one()
    assert batch_files(fast, "queued") == {2: 70, 9: 10}
    claim = fast.lease()
    assert (claim.part, len(claim.files), claim.count) == (2, 70, 70)
    fast.run(claim)
    assert batch_files(fast, "queued") == {n: 10 for n in range(9, 17)}
    fast.drain()
    job = fast.db.get_job(fast.job_id)
    assert (job.status, job.files_processed, job.files_matched) == (
        JobStatus.done,
        300,
        300,
    )
    assert fast.scanned == fast.datasets["a"]
    assert len(batch_files(fast)) < 12 and job.certificate["coverage_ok"]


@pytest.mark.parametrize(
    "change",
    [
        "UPDATE jobdelivery SET attempts = 1 WHERE part = 4",
        # Shared out by a slow batch, or listed by an old release.
        "UPDATE jobdelivery SET start_offset = NULL, end_offset = NULL "
        "WHERE part IN (4, 5)",
        "UPDATE jobdelivery SET files = names, manifest_sha256 = digest "
        "FROM (SELECT json_agg(name ORDER BY id) AS names, encode(sha256("
        "string_agg(path, '\\x0a' ORDER BY id)), 'hex') AS digest FROM ("
        "SELECT id, path, convert_from(path, 'UTF8') AS name "
        "FROM catalogfile WHERE id BETWEEN 41 AND 50) AS f) AS f "
        "WHERE part = 4",
        # Of any size, or too large.
        "UPDATE catalogfile SET size = NULL WHERE id = 45",
        f"UPDATE catalogfile SET size = {1 << 30} WHERE id = 45",
    ],
)
def test_batches_are_joined_only_up_to_an_odd_one(fast, change):
    with fast.db.engine.begin() as connection:
        connection.execute(text(change))
    fast.run_one()
    assert batch_files(fast, "queued") == {
        2: 20,
        **{part: 10 for part in range(4, 10)},
    }
    fast.drain()
    job = fast.db.get_job(fast.job_id)
    assert (job.status, job.files_processed) == (JobStatus.done, 300)
    assert sorted(fast.scanned) == sorted(fast.datasets["a"])
    assert batch_files(fast)[4] == 10


@pytest.mark.parametrize("why", ["slow", "limited"])
def test_a_slow_or_limited_select_keeps_its_batches(fast, monkeypatch, why):
    """The limit is one of files scanned: a large batch would go past it."""
    if why == "limited":
        monkeypatch.setenv("MQUERY_YARA_LIMIT", "10000")
        tasks.app_config.mquery.clear_cache()
    else:
        with fast.db.engine.begin() as connection:
            connection.execute(text("UPDATE job SET scan_ns = 10 ^ 12"))
    try:
        fast.run_one()
    finally:
        monkeypatch.delenv("MQUERY_YARA_LIMIT", raising=False)
        tasks.app_config.mquery.clear_cache()
    assert batch_files(fast, "queued") == {part: 10 for part in range(2, 10)}


def held(hunt, monkeypatch, claim):
    """Run a batch in a thread that stops once its matches are added, right
    before it locks the search. Returns what lets it go on, to its end."""
    added, go = threading.Event(), threading.Event()
    real = Database._claimed

    def claimed(self, session, job_id, token, *args, **kwargs):
        if token == claim.token:
            added.set()
            assert go.wait(20)
        return real(self, session, job_id, token, *args, **kwargs)

    monkeypatch.setattr(Database, "_claimed", claimed)
    worker = threading.Thread(target=hunt.run, args=(claim,))
    worker.start()

    def finish():
        go.set()
        worker.join(20)
        assert not worker.is_alive()

    if not added.wait(10):
        finish()
        pytest.fail("The matches waited")
    return finish


def test_a_reader_who_pages_misses_no_match(hunt, monkeypatch):
    """Workers add matches at the same time, so some can show before
    others with lower ids. A reader gets those first."""
    hunt.files("a", 150)
    job_id = hunt.submit()
    hunt.run_one()
    with hunt.db.engine.begin() as connection:  # As in a pass.
        connection.execute(text("UPDATE job SET diff_gone = '{}'"))
    first, second, third = hunt.lease(), hunt.lease(), hunt.lease()
    seen = []

    def read_on():
        count, after = len(seen), seen[-1]["id"] if seen else 0
        diff = hunt.db.get_job_diff(job_id, after=after)["new"]
        while after is not None:
            page = hunt.db.get_job_matches(job_id, limit=20, after=after)
            seen.extend(page.matches)
            after = page.next_cursor
        rest = hunt.db.get_job_matches(job_id, offset=count).matches
        assert rest == seen[count:]
        hashes = [m["meta"]["sha256"]["display_text"] for m in seen]
        expected = ("\n".join(hashes) + "\n").encode()
        assert app.download_hashes(job_id).body == expected
        assert [new["id"] for new in diff] == [match["id"] for match in rest]
        return [match["file"] for match in rest]

    hunt.run(first)
    assert read_on() == first.files
    finish = held(hunt, monkeypatch, second)
    hunt.run(third)
    job = hunt.db.get_job(job_id)
    assert job.files_matched == 100
    assert read_on() == []
    job.status = JobStatus.incomplete  # Read just before it ran again.
    with hunt.db.session() as session:
        assert hunt.db._settled(session, job) == seen[-1]["id"]
    finish()
    assert read_on() == second.files + third.files
    assert hunt.db.get_job(job_id).status == JobStatus.done


def test_the_matches_of_a_batch_stay_together(hunt):
    """In the list, whatever workers add at the same time."""
    hunt.files("a", 1)
    job_id = hunt.submit()
    token = hunt.lease().token
    start = threading.Barrier(4)
    batches = [[f"{name}/{i}" for i in range(1500)] for name in "abcd"]

    def add(files):
        rows = [NewMatch(match_row(file, {}, ["r"], {})) for file in files]
        with hunt.db.session() as session:
            start.wait(10)
            hunt.db._add_first(session, job_id, token, rows)
            session.commit()

    threads = [threading.Thread(target=add, args=(b,)) for b in batches]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    files = [m["file"] for m in hunt.db.get_job_matches(job_id).matches]
    listed = [list(some) for _, some in groupby(files, key=lambda f: f[0])]
    assert sorted(listed) == batches


def test_matches_are_added_while_the_search_is_locked(hunt, monkeypatch):
    """That takes longer than the rest of an acknowledgement, which waits
    for the ones before."""
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()
    claim = hunt.lease()
    with hunt.db.session() as session:
        assert hunt.db._job_for_update(session, job_id)
        finish = held(hunt, monkeypatch, claim)
    finish()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_matched) == (JobStatus.done, 1)


@pytest.mark.parametrize("end", ["removed before", "removed", "cancelled"])
def test_no_match_outlives_its_search(hunt, monkeypatch, end):
    hunt.files("a", 60)
    job_id = hunt.submit()
    hunt.run_one()
    claim = hunt.lease()
    if end == "removed before":
        execute_yara = tasks.Agent.execute_yara

        def scan(agent, *args):
            outcomes = execute_yara(agent, *args)
            hunt.db.remove_query(job_id)
            return outcomes

        monkeypatch.setattr(tasks.Agent, "execute_yara", scan)
        hunt.run(claim)
    else:
        finish = held(hunt, monkeypatch, claim)
        call = getattr(
            hunt.db, "cancel_job" if end == "cancelled" else "remove_query"
        )
        thread = threading.Thread(target=call, args=(job_id,))
        thread.start()  # A removal waits until the batch is recorded.
        thread.join(0.3)
        finish()
        thread.join(10)
        assert not thread.is_alive()
    with hunt.db.engine.connect() as connection:
        count = text("SELECT count(*) FROM match")
        assert connection.execute(count).scalar() == 0


def test_result_waiting_for_the_job_lock_sees_its_lease_taken_back(hunt):
    """A result that waits for the job's lock while the reaper takes its
    lease back must see that once it has the lock, and count for
    nothing. Otherwise the batch is counted twice: once for it, and once
    for the worker the batch goes to next."""
    hunt.files("a", 60)
    job_id = hunt.submit()
    hunt.run_one()
    claim = hunt.lease()
    results = []
    with hunt.db.engine.connect() as reaper:
        transaction = reaper.begin()
        reaper.execute(
            text("SELECT 1 FROM job WHERE id = :id FOR UPDATE"), {"id": job_id}
        )

        def acknowledge():
            results.append(
                hunt.db.acknowledge_batch(job_id, claim.token, [], 0)
            )

        worker = threading.Thread(target=acknowledge)
        worker.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            waiting = reaper.execute(
                text(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE wait_event_type = 'Lock'"
                )
            ).scalar()
            if waiting:
                break
            time.sleep(0.05)
        reaper.execute(
            text("UPDATE jobdelivery SET state = 'queued' WHERE token = :t"),
            {"t": claim.token},
        )
        transaction.commit()
        worker.join()
    assert results == [False]
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.done, 60)
    batches = [step for step in hunt.steps(job_id) if step.part >= 0]
    assert [step.state for step in batches] == ["done", "done"]


# What a scan may be given credit for.


SLOW_RULE = (
    "rule slow { condition: filesize > 4 or filesize == 4 and for all i in "
    "(0..100000) : (for all j in (0..100000) : (i + j >= 0)) }"
)


def submit_slow(hunt, tmp_path, slow_files):
    """A search of SLOW_RULE over `slow_files` files it takes long on,
    then a file it matches at once."""
    for index in range(slow_files):
        slow = tmp_path / f"slow{index}"
        slow.write_bytes(b"slow")
        hunt.datasets["a"].append(str(slow))
    after = tmp_path / "after"
    after.write_bytes(b"after!")
    hunt.datasets["a"].append(str(after))
    hunt.sync()
    data = QueryRequestSchema(
        method="query", raw_yara=SLOW_RULE, force_slow_queries=True
    )
    return app.query(data, app.User(None)).query_hash, str(after)


def test_slow_files_together_do_not_time_the_batch_out(
    hunt, scan_process, monkeypatch, tmp_path
):
    """Each file has its own time: three that each take about all of
    it, in a batch whose step allows less than all three together, end
    with a timeout each, and the file after them is scanned."""
    monkeypatch.setattr(tasks, "SHARE_AFTER", 60)
    monkeypatch.setenv("QUEUE_JOB_TIMEOUT", "6")
    tasks.app_config.queue.clear_cache()
    monkeypatch.setenv("YARAX_SCAN_TIMEOUT", "2")
    monkeypatch.setenv("YARAX_HARD_TIMEOUT", "3")
    tasks.app_config.yarax.clear_cache()
    try:
        job_id, after = submit_slow(hunt, tmp_path, 3)
        hunt.drain()
    finally:
        monkeypatch.delenv("QUEUE_JOB_TIMEOUT")
        tasks.app_config.queue.clear_cache()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete" and job.retry_at is None
    assert (job.attempt_no, job.files_processed, job.files_errored) == (
        1,
        4,
        3,
    )
    (match,) = hunt.db.get_job_matches(job_id).matches
    assert match["file"] == after
    (batch,) = [step for step in hunt.steps(job_id) if step.part >= 0]
    assert all(e[1].startswith("timeout:") for e in batch.exceptions)


@pytest.mark.parametrize("narrow", [True, False])
@pytest.mark.parametrize("workers", [1, 3])
def test_a_slow_batch_shares_the_files_it_has_not_reached(
    hunt, monkeypatch, narrow, workers
):
    """Every file is scanned once, also when each batch gives files back
    while the stream it came from is read on."""
    monkeypatch.setattr(tasks, "SHARE_AFTER", 0)
    for name, value in dict(
        BATCH_SIZE=5, BATCH_WINDOW=2, STREAM_BATCH_FILES=5, STREAM_REFILL=2
    ).items():
        monkeypatch.setattr(dbmodule, name, value)
    monkeypatch.setattr(hunt.db, "_live_workers", lambda *_, **k: workers)
    hunt.files("a", 33)
    job_id = hunt.submit(**({"raw_yara": NARROW} if narrow else {}))
    hunt.run_one()
    hunt.run_one()
    (first,) = [s for s in hunt.steps(job_id, "done") if s.part >= 0]
    assert (first.count, len(first.candidate_ids)) == (1, 1)
    batches = [s for s in hunt.steps(job_id) if s.part >= 0]
    shared = [s.count for s in batches if s.end_offset is None]
    assert shared == ([1, 4] if workers == 1 else [1, 2, 2])
    most = 0
    while hunt.run_one():
        batches = [s for s in hunt.steps(job_id, "queued") if s.part >= 0]
        most = max(most, sum(s.end_offset is not None for s in batches))
    # Shared batches bring up no more than whole ones would.
    assert most <= 3
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed, job.files_matched) == (
        JobStatus.done,
        33,
        33,
    )
    assert sorted(hunt.scanned) == sorted(hunt.datasets["a"])


def test_a_slow_search_makes_way_for_the_others(
    hunt, scan_process, monkeypatch, tmp_path
):
    """A worker on a file that takes long gives the batch back if other
    searches wait, unless its batch is the oldest such one."""
    monkeypatch.setattr(tasks, "SHARE_AFTER", 0.5)
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 2)
    slow_id, _ = submit_slow(hunt, tmp_path, 3)
    hunt.run_one()  # Its select.
    oldest, batch = hunt.lease(), hunt.lease()
    crowded = hunt.db.crowded
    assert not crowded(slow_id, oldest.token, 2)
    assert not crowded(slow_id, batch.token, 2)
    assert {s.lane for s in hunt.steps(slow_id) if s.part >= 0} == {2}
    other = hunt.submit("rule r { condition: filesize == 6 }")
    hunt.run_one()
    with hunt.db.session() as session:
        session.execute(text("update jobdelivery set queued_at = queued_at-9"))
        session.commit()
    assert not crowded(slow_id, oldest.token, 2)
    assert crowded(slow_id, batch.token, 2)
    with hunt.db.session() as session:  # Not for another slow search.
        mark = text("update jobdelivery set lane = :l where state = 'done'")
        session.execute(mark, dict(l=2))
        session.commit()
        assert not crowded(slow_id, batch.token, 2)
        session.execute(mark, dict(l=1))
        session.commit()
    started = time.monotonic()
    hunt.run(batch)
    assert time.monotonic() - started < 10
    (again,) = [s for s in hunt.steps(slow_id, "queued") if s.part >= 0]
    assert (again.count, again.attempts, again.lane) == (2, 0, 2)
    assert again.candidate_ids == batch.ids
    assert hunt.lease().job.id == other


def test_a_slow_search_stays_behind_the_others(hunt, monkeypatch):
    """Past its lane's budget it goes to the next lane, but its steps
    stay in the last one. One that has waited long goes up, not all."""
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 5)
    monkeypatch.setattr(tasks, "SHARE_AFTER", 0)
    hunt.files("a", 20)
    job_id = hunt.submit(NARROW)
    hunt.run_one()
    with hunt.db.session() as session:
        session.execute(
            text("update job set lane = 'interactive', byte_budget = 1")
        )
        session.commit()
    hunt.run_one()
    assert hunt.db.get_job(job_id).lane == "batch"

    def queued():
        return [s.lane for s in hunt.steps(job_id, "queued")]

    assert set(queued()) == {2}
    for _ in range(2):
        hunt.db.watch_searches(hunt.db.now() + 100)
        assert sorted(queued())[:2] == [1, 2]


def test_a_cancelled_search_gives_its_worker_back(
    hunt, scan_process, monkeypatch, tmp_path
):
    monkeypatch.setattr(tasks, "BEAT", 0.5)
    job_id, _ = submit_slow(hunt, tmp_path, 5)
    hunt.run_one()
    claim = hunt.lease()
    timer = threading.Timer(1, hunt.db.cancel_job, [job_id])
    timer.start()
    started = time.monotonic()
    hunt.run(claim)
    assert time.monotonic() - started < 10  # One file alone takes 30.
    assert scanworker._process.process is None
    assert hunt.db.get_job(job_id).status == JobStatus.cancelled
    # And its process is fit for the next search.
    job_id = hunt.submit("rule r { condition: filesize == 6 }")
    hunt.drain()
    assert hunt.db.get_job(job_id).files_matched == 1


def test_watchdog_must_wait_for_the_engine_timeout(monkeypatch):
    monkeypatch.setenv("YARAX_HARD_TIMEOUT", "60")
    tasks.app_config.yarax.clear_cache()
    try:
        with pytest.raises(SystemExit):
            scanworker.check_config()
    finally:
        monkeypatch.delenv("YARAX_HARD_TIMEOUT")
        tasks.app_config.yarax.clear_cache()
    scanworker.check_config()


def test_file_the_scan_process_overruns_costs_that_file(
    hunt, scan_process, monkeypatch, tmp_path
):
    """The process is killed on a file it takes too long on, which is a
    timeout, and a new one scans the files after it. The one before it, in
    the same row, keeps its verdict."""
    monkeypatch.setenv("YARAX_HARD_TIMEOUT", "2")
    tasks.app_config.yarax.clear_cache()
    before = tmp_path / "before"
    before.write_bytes(b"no")
    hunt.datasets["a"].append(str(before))
    job_id, after = submit_slow(hunt, tmp_path, 1)
    slow = tmp_path / "slow0"
    started = time.monotonic()
    hunt.drain()
    assert time.monotonic() - started < 15

    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete" and job.retry_at is None
    assert (job.files_processed, job.files_errored) == (3, 1)
    (match,) = hunt.db.get_job_matches(job_id).matches
    assert match["file"] == str(after)
    (batch,) = [step for step in hunt.steps(job_id) if step.part >= 0]
    assert [e[:2] for e in batch.exceptions] == [
        [str(slow), "timeout:watchdog:scan"]
    ]


@pytest.fixture
def scan_process(monkeypatch):
    """The real scan process, a fresh one."""
    monkeypatch.setattr(scanworker, "scan", REAL_SCAN)
    monkeypatch.setattr(scanworker, "run", REAL_RUN)
    scanworker._process.stop()
    yield
    scanworker._process.stop()
    tasks.app_config.yarax.clear_cache()


def test_yarax_scans_and_counts_every_match(hunt, scan_process, tmp_path):
    """The real engine, in its own process. Classic YARA stops counting
    at a million matches of one string, YARA-X counts them all."""
    dense = tmp_path / "dense"
    dense.write_bytes(b"needle" * 1_100_000)
    sparse = tmp_path / "sparse"
    sparse.write_bytes(b"one needle")
    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    hunt.datasets["a"] += [str(dense), str(sparse), str(empty)]
    hunt.sync()
    rule = 'rule dense { strings: $a = "needle" condition: #a == 1100000 }'
    data = QueryRequestSchema(method="query", raw_yara=rule)
    job_id = app.query(data, app.User(None)).query_hash
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.done, 3)
    (match,) = hunt.db.get_job_matches(job_id).matches
    assert (match["file"], match["matches"]) == (str(dense), ["dense"])
    assert match["context"]["dense"]["$a"]["matching"] == "bmVlZGxl"


@pytest.mark.parametrize(
    "outcome",
    [
        yarax.Outcome(yarax.INCOMPLETE, "size_budget"),
        yarax.Outcome(yarax.TIMEOUT, "engine"),
        yarax.Outcome(yarax.ERROR, "engine_panic"),
    ],
)
def test_file_without_a_verdict_is_not_credited(hunt, monkeypatch, outcome):
    """Every file is still scanned, and the search ends incomplete."""
    hunt.files("a", 2)
    first = hunt.datasets["a"][0]
    real = scanworker.scan  # The fixture's

    def scan(state, scanner, fd, info, name, *rest):
        if name == first:
            return outcome, b""
        return real(state, scanner, fd, info, name, *rest)

    monkeypatch.setattr(scanworker, "scan", scan)
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete" and job.retry_at is None
    assert (job.files_processed, job.files_errored) == (2, 1)
    assert len(hunt.db.get_job_matches(job_id).matches) == 1
    (batch,) = [step for step in hunt.steps(job_id) if step.part >= 0]
    assert [e[:2] for e in batch.exceptions] == [
        [first, f"{outcome.kind}:{outcome.reason}"]
    ]


def test_rule_yarax_rejects_at_scan_time_ends_the_search(hunt, monkeypatch):
    hunt.files("a", 2)

    def rejected(*args):
        raise yarax.RuleRejected("bad rule", [])

    monkeypatch.setattr(scanworker, "load_scanner", rejected)
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete" and job.retry_at is None
    assert "YARA-X rejected the rule: bad rule" in job.error
    assert hunt.scanned == []


def test_file_replaced_after_submission_is_not_credited(hunt):
    hunt.files("a", 2)
    job_id = hunt.submit()
    replaced = hunt.datasets["a"][1]
    time.sleep(0.05)
    with open(replaced, "wb") as file:
        file.write(b"something else")
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "changed after the search was submitted" in job.error
    assert (job.files_processed, job.retry_at) == (0, None)
    assert hunt.db.get_job_matches(job_id).matches == []


def test_file_written_during_its_scan_is_not_credited(hunt, monkeypatch):
    hunt.files("a", 1)
    (path,) = hunt.datasets["a"]

    def scan(*args):
        with open(path, "ab") as file:
            file.write(b"more")
        return yarax.Outcome(yarax.NO_MATCH, size=9), b""

    monkeypatch.setattr(scanworker, "scan", scan)
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "changed" in job.error


def test_file_replaced_during_its_scan_is_not_credited(hunt, monkeypatch):
    """The file is opened once, so the scan keeps reading the bytes it
    checked when the path is pointed at other ones. And the swap shows on
    that open file afterwards (its link count went), so no credit."""
    hunt.files("a", 1)
    (path,) = hunt.datasets["a"]
    seen = []

    def scan(state, scanner, fd, *rest):
        with open(path + ".new", "wb") as file:
            file.write(b"other bytes")
        os.replace(path + ".new", path)
        with open(f"/proc/self/fd/{fd}", "rb") as file:
            seen.append(file.read())
        return yarax.Outcome(yarax.MATCH, rules=("r",), size=9), b""

    monkeypatch.setattr(scanworker, "scan", scan)
    job_id = hunt.submit()
    hunt.drain()
    assert seen == [b"candidate"]
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "changed while it was scanned" in job.error
    assert hunt.db.get_job_matches(job_id).matches == []


def test_file_rewritten_in_the_second_of_submission_is_not_credited(hunt):
    hunt.files("a", 1)
    (path,) = hunt.datasets["a"]
    job_id = hunt.submit()
    time.sleep(0.05)
    with open(path, "wb") as file:
        file.write(b"replacement")
    # The same whole second, for all the old check could tell.
    os.utime(path, (hunt.db.get_job(job_id).submitted,) * 2)
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "changed after the search was submitted" in job.error
    assert job.files_processed == 0


def test_change_stamped_just_before_the_pin_counts_as_after():
    """Timestamps are rounded down, so a write made after the pin can
    carry a time before it: by a clock tick, or by up to two seconds
    where only whole seconds are kept."""
    pin = 1_000 * 10**9 + 100_000_000  # 0.1 s into a second
    second, ms = 10**9, 10**6
    assert metadata.changed_since(pin + 1, pin)
    # Stamps with a fraction: the file system keeps fine time.
    assert metadata.changed_since(pin - 5 * ms, pin)
    assert not metadata.changed_since(pin - 50 * ms, pin)
    # Whole seconds: written at 0.9 s, stamped 0.0 s. Or FAT's 2 s.
    assert metadata.changed_since(1_000 * second, pin)
    assert metadata.changed_since(999 * second, pin)
    assert not metadata.changed_since(997 * second, pin)


def test_fetched_candidate_that_changed_is_not_credited(hunt):
    hunt.files("a", 1)

    def fetch(original, path):
        raise CandidateChanged("bucket/key was replaced")

    hunt.active_plugins.append(
        SimpleNamespace(
            get_name=lambda: "s3",
            is_filter=True,
            keeps_bytes=True,
            is_extractor=False,
            filter=fetch,
            cleanup=lambda: None,
        )
    )
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert (job.files_processed, job.files_errored) == (0, 1)
    # Filters are told when the search was pinned.
    assert hunt.active_plugins[0].pinned_ns == job.pinned_ns


def test_credited_range_is_bound_to_the_names_it_covered(hunt):
    hunt.files("a", 51)
    job_id = hunt.submit()
    hunt.drain()
    batches = [step for step in hunt.steps(job_id) if step.part >= 0]
    assert [(step.start_offset, step.end_offset) for step in batches] == [
        (0, 50),
        (50, 51),
    ]
    assert [step.manifest_sha256 for step in batches] == [
        tasks.manifest_digest(map(str, catalog_ids(hunt, names)))
        for names in (hunt.datasets["a"][:50], hunt.datasets["a"][50:])
    ]


def test_filtered_count_is_checked_when_a_batch_is_recorded(hunt):
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()
    claim = hunt.lease()
    for filtered in (2, -1):
        with pytest.raises(RuntimeError, match="filtered"):
            hunt.db.acknowledge_batch(job_id, claim.token, [], filtered)
    job = hunt.db.get_job(job_id)
    assert (job.files_processed, job.files_filtered) == (0, 0)


def test_batch_whose_names_changed_is_not_scanned(hunt):
    """A worker scans the files its batch row lists, and only if they
    are the ones the select queued."""
    hunt.files("a", 2)
    job_id = hunt.submit()
    hunt.run_one()
    claim = hunt.lease()
    hunt.run(claim._replace(ids=list(reversed(claim.ids))))
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "names differ" in job.error
    assert hunt.scanned == []


# A commit whose answer is lost has still happened.


def lose_answer(real):
    def commit_then_disconnect(*args, **kwargs):
        real(*args, **kwargs)
        raise OperationalError("COMMIT", {}, Exception("connection lost"))

    return commit_then_disconnect


@pytest.mark.parametrize(
    "step", ["record_select", "open_stream", "acknowledge_batch"]
)
def test_lost_commit_answer_does_not_spend_a_retry(hunt, monkeypatch, step):
    hunt.files("a", 51)
    job_id = hunt.submit(NARROW) if step == "record_select" else hunt.submit()
    with monkeypatch.context() as overrides:
        overrides.setattr(hunt.db, step, lose_answer(getattr(hunt.db, step)))
        if step == "acknowledge_batch":
            hunt.run_one()  # select a
        # The worker logs the error and takes its next step.
        with pytest.raises(OperationalError):
            hunt.run_one()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no) == (JobStatus.processing, 1)
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no) == (JobStatus.done, 1)
    assert hunt.scanned == hunt.datasets["a"]
    assert len(hunt.db.get_job_matches(job_id).matches) == 51


def test_database_error_without_a_record_runs_the_batch_again(
    hunt, monkeypatch
):
    """A result the database never took leaves the batch with its worker
    until the lease runs out. Then another worker runs it: one batch
    again, not the whole search."""
    hunt.files("a", 1)
    job_id = hunt.submit()

    def no_commit(*args, **kwargs):
        raise OperationalError("COMMIT", {}, Exception("connection lost"))

    hunt.run_one()
    with monkeypatch.context() as overrides:
        overrides.setattr(hunt.db, "acknowledge_batch", no_commit)
        with pytest.raises(OperationalError):
            tasks.run_claim(hunt.db, WORKER, hunt.lease())
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.processing, 0)
    # Still leased, until it runs out.
    assert len(hunt.steps(job_id, dbmodule.CLAIMED)) == 1

    hunt.db.watch_searches(hunt.lease_expiry())
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no) == (JobStatus.done, 1)
    assert hunt.scanned == hunt.datasets["a"] * 2


# The query was settled at submission.

TRANSLATED = "{aa} & filesize < 5"


def plan(monkeypatch):
    """Submissions get TRANSLATED for their query."""
    monkeypatch.setattr(
        translator,
        "plan",
        lambda admission: translator.Plan(TRANSLATED, [], {}),
    )


def test_submission_stores_the_translated_query(hunt, monkeypatch):
    plan(monkeypatch)
    hunt.files("a", 1)
    job_id = hunt.submit()
    assert hunt.db.get_job(job_id).ursadb_query == TRANSLATED


def test_persistent_select_failure_exhausts_retries(hunt, monkeypatch):
    hunt.files("a", 1)

    def broken(*args, **kwargs):
        raise indexbackend.BackendError("segment unreadable")

    monkeypatch.setattr(indexbackend, "candidate_count", broken)
    job_id = hunt.submit()
    for attempt in (1, 2, 3):
        hunt.drain()
        job = hunt.db.get_job(job_id)
        assert (job.status.value, job.attempt_no) == ("incomplete", attempt)
        if attempt != 3:
            assert job.finished is None
            hunt.db.watch_searches(job.retry_at)
    assert job.finished is not None
    assert job.retry_at is None
    assert hunt.scanned == []


def test_matches_stop_at_the_limit(hunt, monkeypatch):
    hunt.files("a", 51)
    monkeypatch.setenv("MQUERY_MATCH_LIMIT", "45")
    tasks.app_config.mquery.clear_cache()
    try:
        job_id = hunt.submit()
        hunt.drain()
    finally:
        monkeypatch.delenv("MQUERY_MATCH_LIMIT")
        tasks.app_config.mquery.clear_cache()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "limit of 45 matches" in job.error
    assert job.retry_at is None
    # What was found is kept, up to the limit, even from the batch (of
    # 50 files) that crossed it.
    assert job.files_matched == len(hunt.db.get_job_matches(job_id).matches)
    assert job.files_matched == 45


def test_a_search_past_its_scan_limit_keeps_its_matches(hunt, monkeypatch):
    hunt.files("a", 51)
    monkeypatch.setenv("MQUERY_YARA_LIMIT", "45")
    tasks.app_config.mquery.clear_cache()
    try:
        job_id = hunt.submit()
        hunt.drain()
    finally:
        monkeypatch.delenv("MQUERY_YARA_LIMIT")
        tasks.app_config.mquery.clear_cache()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "YARA scan limit of 45 exceeded" in job.error
    assert job.retry_at is None
    # The batch (of 50 files) that went past the limit was scanned: what
    # it found is kept.
    assert job.files_matched == len(hunt.db.get_job_matches(job_id).matches)
    assert job.files_matched == 50


def test_no_groups_cannot_submit_search(hunt):
    hunt.files("a", 1)
    with hunt.db.session() as session:
        session.execute(delete(AgentGroup))
        session.commit()
    with pytest.raises(app.HTTPException) as exc:
        hunt.submit()
    assert exc.value.status_code == 503
    assert "No worker groups" in exc.value.detail
    assert not hunt.db.get_valid_jobs(None)


def test_a_search_needs_its_plugins_in_every_group(hunt):
    hunt.files("a", 1)
    hunt.db.register_active_agent("second", {}, ["needed"])
    with pytest.raises(app.HTTPException) as exc:
        hunt.submit(required_plugins=["needed"])
    assert exc.value.status_code == 409
    assert WORKER in exc.value.detail
    assert not hunt.db.get_valid_jobs(None)
    hunt.db.register_active_agent(WORKER, {}, ["needed"])
    assert hunt.submit(required_plugins=["needed"])


def test_dataset_ids_are_scoped_to_worker_groups(hunt):
    hunt.files("a", 1)
    hunt.db.register_active_agent("second-worker-group", {}, [])
    hunt.db.register_catalog_files(
        "second-worker-group", [hunt.datasets["a"][0]]
    )
    job_id = hunt.submit()
    hunt.drain()
    # The first group's workers leave the second group's steps alone.
    assert hunt.db.get_job(job_id).status == JobStatus.processing
    hunt.drain("second-worker-group")

    job = hunt.db.get_job(job_id)
    assert job.status == JobStatus.done
    assert (job.total_datasets, job.datasets_left, job.agents_left) == (
        2,
        0,
        0,
    )
    assert hunt.scanned == hunt.datasets["a"] * 2


# A lease has a deadline, and it is the database's clock that says when.


@pytest.mark.parametrize("step", ["select", "batch"])
def test_result_after_the_lease_ran_out_does_not_count(
    hunt, monkeypatch, step
):
    """Whether or not the reaper happened to look in the meantime. The
    step goes back to the queue, and a worker that keeps its lease up
    runs it again."""
    hunt.files("a", 1)
    job_id = hunt.submit()
    if step == "batch":
        hunt.run_one()
    late = tasks.app_config.queue.job_timeout + dbmodule.CLAIM_MARGIN + 2
    real = indexbackend.candidate_count
    execute_yara = tasks.Agent.execute_yara

    def slow(*args, **kwargs):
        rows = real(*args, **kwargs)
        hunt.clock_ahead = late  # The answer took that long.
        return rows

    def slow_scan(agent, *args):
        outcome = execute_yara(agent, *args)
        hunt.clock_ahead = late
        return outcome

    with monkeypatch.context() as overrides:
        overrides.setattr(indexbackend, "candidate_count", slow)
        overrides.setattr(tasks.Agent, "execute_yara", slow_scan)
        hunt.run_one()
    job = hunt.db.get_job(job_id)
    assert job.status == JobStatus.processing
    assert (job.files_processed, job.total_files) == (
        0,
        1 if step == "batch" else 0,
    )
    assert hunt.db.get_job_matches(job_id).matches == []
    (late_step,) = [
        s
        for s in hunt.steps(job_id)
        if s.part == (0 if step == "batch" else -1)
    ]
    assert (late_step.state, late_step.attempts) == ("queued", 1)
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no, job.files_processed) == (
        JobStatus.done,
        1,
        1,
    )


@pytest.mark.parametrize("beating", [True, False])
def test_result_inside_the_deadline_counts_while_the_heartbeat_runs(
    hunt, monkeypatch, beating
):
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()
    execute_yara = tasks.Agent.execute_yara
    timeout = tasks.app_config.queue.job_timeout

    def long_scan(agent, *args):
        (held,) = hunt.steps(job_id, "claimed")
        # The scan takes almost all of its timeout. A live worker's
        # heartbeat goes off every third of a lease meanwhile.
        while hunt.clock_ahead < timeout:
            hunt.clock_ahead += dbmodule.lease_seconds() // 3
            if beating:
                assert hunt.db.heartbeat(held.token)
        return execute_yara(agent, *args)

    with monkeypatch.context() as overrides:
        overrides.setattr(tasks.Agent, "execute_yara", long_scan)
        hunt.run_one()
    job = hunt.db.get_job(job_id)
    assert job.files_processed == (1 if beating else 0)


@pytest.mark.parametrize("setting", ["0", "-1"])
def test_step_timeout_must_be_finite(monkeypatch, setting):
    """0 and -1 meant "no limit" to the old queue. A lease cannot be
    open-ended, so they are refused."""
    monkeypatch.setenv("QUEUE_JOB_TIMEOUT", setting)
    tasks.app_config.queue.clear_cache()
    try:
        with pytest.raises(ValueError):
            assert tasks.app_config.queue.job_timeout
    finally:
        monkeypatch.delenv("QUEUE_JOB_TIMEOUT")
        tasks.app_config.queue.clear_cache()


def test_file_dated_in_the_future_is_scanned(hunt):
    """Unpacked from an archive that says so, long before the search. Its
    mtime says nothing about when it was written: ctime does."""
    hunt.files("a", 2)
    future = time.time() + 10 * 365 * 86400
    os.utime(hunt.datasets["a"][0], (future, future))
    time.sleep(0.05)
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.error) == (JobStatus.done, None)
    assert (job.files_processed, job.files_errored) == (2, 0)


def test_mtime_set_after_submission_still_counts_as_a_change(hunt):
    hunt.files("a", 1)
    (path,) = hunt.datasets["a"]
    job_id = hunt.submit()
    time.sleep(0.05)
    future = time.time() + 10 * 365 * 86400
    os.utime(path, (future, future))
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "changed after the search was submitted" in job.error


def test_retry_is_timed_by_the_database_clock(hunt, monkeypatch):
    hunt.files("a", 1)

    def broken(*args, **kwargs):
        raise indexbackend.BackendError("segment unreadable")

    monkeypatch.setattr(indexbackend, "candidate_count", broken)
    hunt.clock_ahead = 5000
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert job.retry_at >= int(time.time()) + 5000


def test_lease_lasts_as_long_as_the_timeout_the_step_was_queued_with(
    hunt, monkeypatch
):
    """The web host and a worker can be set up with different
    queue.job_timeout. The step goes by the one it was queued with: the
    worker stops it after that, and its deadline is set by it."""
    hunt.files("a", 1)
    monkeypatch.setenv("QUEUE_JOB_TIMEOUT", "2000")
    tasks.app_config.queue.clear_cache()
    try:
        job_id = hunt.submit()
        monkeypatch.setenv("QUEUE_JOB_TIMEOUT", "100")  # the worker's
        tasks.app_config.queue.clear_cache()
        before = hunt.db.now()
        claim = hunt.lease()
        assert claim is not None and claim.timeout == 2000
        (select_step,) = hunt.steps(job_id)
    finally:
        monkeypatch.delenv("QUEUE_JOB_TIMEOUT")
        tasks.app_config.queue.clear_cache()
    assert select_step.timeout == 2000
    expected = 2000 + dbmodule.CLAIM_MARGIN
    assert before + expected <= select_step.deadline <= before + expected + 2


def test_a_scan_step_is_leased_with_the_time_of_two_files(hunt):
    """Which is what the worker asks for as it starts on them."""
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()  # The select.
    before = hunt.db.now()
    claim = hunt.lease()
    (batch,) = [step for step in hunt.steps(job_id) if step.part >= 0]
    budget = tasks.app_config.yarax.hard_timeout + claim.timeout
    expected = 2 * budget + dbmodule.CLAIM_MARGIN
    assert before + expected <= batch.deadline <= before + expected + 2


def test_requeued_step_keeps_its_timeout(hunt, monkeypatch):
    hunt.files("a", 1)
    monkeypatch.setenv("QUEUE_JOB_TIMEOUT", "2000")
    tasks.app_config.queue.clear_cache()
    try:
        job_id = hunt.submit()
        hunt.lease()
        monkeypatch.setenv("QUEUE_JOB_TIMEOUT", "100")  # the daemon's
        tasks.app_config.queue.clear_cache()
        hunt.db.watch_searches(hunt.lease_expiry())
        assert hunt.lease().timeout == 2000
    finally:
        monkeypatch.delenv("QUEUE_JOB_TIMEOUT")
        tasks.app_config.queue.clear_cache()
    (select_step,) = hunt.steps(job_id)
    assert (select_step.timeout, select_step.attempts) == (2000, 2)


def test_download_targets_require_a_hash_for_every_file(hunt):
    hunt.files("a", 2)
    job_id = hunt.submit()
    hunt.drain()
    match = hunt.db.get_job_matches(job_id).matches[-1]
    with hunt.db.engine.begin() as conn:
        conn.execute(
            text("UPDATE match SET meta = '{}' WHERE id = :id"),
            dict(id=match["id"]),
        )
    with pytest.raises(KeyError, match="sha256"):
        hunt.db.get_job_download_targets(job_id)


def test_non_utf8_file_name_round_trip(hunt, tmp_path, monkeypatch):
    import asyncio
    import zipfile
    from io import BytesIO

    raw_dir = str(tmp_path).encode("utf-8", "surrogateescape")
    raw_path = raw_dir + b"/bad\xff\x80name"
    payload = b"marker_lossless_roundtrip"
    with open(raw_path, "wb") as fh:
        fh.write(payload)

    hunt.datasets["a"] = [raw_path.decode("utf-8", "surrogateescape")]
    monkeypatch.setattr(scanworker, "scan", REAL_SCAN)
    job_id = hunt.submit()
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert job.status == JobStatus.done
    assert job.files_matched == 1

    page = app.matches(job_id, offset=0, limit=10, after=None)
    assert len(page.matches) == 1
    match = page.matches[0]
    assert "\ufffd" in match["file"]
    assert "file_b64" not in match

    plugins = SimpleNamespace(filter=lambda p: p, cleanup=lambda: None)
    monkeypatch.setattr(app, "PluginManager", lambda *args: plugins)
    resp = app.download(job_id, match_id=match["id"], plugins=plugins)
    got_path = (
        resp.path.encode("utf-8", "surrogateescape")
        if isinstance(resp.path, str)
        else resp.path
    )
    assert got_path == raw_path
    with open(resp.path, "rb") as fh:
        assert fh.read() == payload

    ambiguous = app.download(job_id, file_path=match["file"], plugins=plugins)
    assert ambiguous.status_code == 400
    assert app.download(job_id, plugins=plugins).status_code == 400

    stream = app.download_files(job_id, plugins=plugins)

    async def read_stream():
        return b"".join([chunk async for chunk in stream.body_iterator])

    zip_bytes = asyncio.run(read_stream())
    with zipfile.ZipFile(BytesIO(zip_bytes)) as zf:
        sha = match["meta"]["sha256"]["display_text"]
        assert zf.read(sha) == payload


def test_hunt_accounting_matches_outcomes(hunt, monkeypatch):
    hunt.files("a", 3)
    hunt.datasets["a"].append("/nonexistent")
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job_detail(job_id)
    rows = [row for row in hunt.steps(job_id, "done") if row.part >= 0]
    assert job.status == JobStatus.incomplete  # The missing file errs.
    accounting = job.accounting
    assert accounting.candidates == sum(row.count for row in rows) == 4
    assert accounting.files_scanned == 4
    assert accounting.bytes_scanned == 3 * len(b"candidate")
    assert job.files_matched == 3 and job.files_errored == 1
    assert accounting.timeouts == 0
    for phase in ("translate", "admission", "index_lookup", "scan"):
        assert getattr(accounting, f"{phase}_seconds") > 0
    status, _, body = run(request(f"/api/job/{job_id}"))
    assert status == 200
    assert json.loads(body)["accounting"]["candidates"] == 4

    hunt.db.report_workers("daemon", WORKER, 2)
    hunt.db.report_workers("other", WORKER, 1)
    hunt.db.report_workers("expired", WORKER, 7)
    with hunt.db.session() as session:
        session.execute(
            text("UPDATE workerpresence SET expires = 0 WHERE id = 'expired'")
        )
        session.commit()
    monkeypatch.setattr(metrics, "_cache", (0.0, ""))
    status, _, body = run(request("/metrics"))
    assert status == 200
    samples = parse_metrics(body)
    group = f'{{group="{WORKER}"}}'
    assert samples["mquery_live_workers" + group] == 3
    assert samples["mquery_retained_files_scanned" + group] == 4
    assert samples["mquery_retained_bytes_scanned" + group] == 27
    # The job ended incomplete: not among the finished hunts.
    within = "mquery_retained_hunts_within_seconds"
    assert samples[within + '{phase="total",le="+Inf"}'] == 0
    assert samples['mquery_queue_depth{lane="batch"}'] == 0
    # Rendered once for a few seconds.
    monkeypatch.setattr(metrics, "exposition", lambda _: "")
    assert run(request("/metrics"))[2] == body
    assert metrics.label('a"\\\n') == 'a\\"\\\\\\n'


def test_hunt_records_timeouts_once_under_the_current_lease(hunt, monkeypatch):
    hunt.files("a", 2)
    job_id = hunt.submit()
    assert hunt.run_one()
    first = hunt.lease()
    assert first is not None
    hunt.db.watch_searches(hunt.lease_expiry())

    def timed_out(*args, **kwargs):
        result, data = REAL_SCAN(*args, **kwargs)
        return yarax.Outcome(
            yarax.TIMEOUT, "test_timeout", size=result.size
        ), data

    monkeypatch.setattr(scanworker, "scan", timed_out)
    # The lease that ran out records nothing.
    assert not hunt.db.acknowledge_batch(
        job_id, first.token, [], 0, scan_cpu_ns=10**12
    )
    hunt.drain()
    accounting = hunt.db.get_job_detail(job_id).accounting
    assert accounting.files_scanned == accounting.timeouts == 2
    assert accounting.scan_cpu_seconds < 1000
    step = next(step for step in hunt.steps(job_id) if step.part == 0)
    assert step.attempts == 2


def test_hunt_batch_reads_skip_unused_large_columns(hunt, monkeypatch):
    """Lock and vouch reads skip large columns they do not use."""
    hunt.files("a", 2)
    job_id = hunt.submit()
    select_claim = hunt.lease()
    assert select_claim is not None
    hunt.run(select_claim)
    scan_claim = hunt.lease()
    assert scan_claim is not None
    statements = []

    def capture(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(hunt.db.engine, "before_cursor_execute", capture)
    try:
        statements.clear()
        with hunt.db.session() as session:
            locked = hunt.db._job_for_update(session, job_id)
            assert locked is not None
            unloaded_locked = inspect(locked).unloaded
            assert {
                "raw_yara",
                "ursadb_query",
                "certificate",
                "estimate",
            } <= unloaded_locked
            assert not any("raw_yara" in s for s in statements)
            assert not any("ursadb_query" in s for s in statements)
            # Deferred columns remain readable inside the session.
            assert "rule r" in locked.raw_yara

        statements.clear()
        with hunt.db.session() as session:
            vouched = reuse.vouches(session, scan_claim.job)
        assert vouched is True
        assert not any("translation" in s for s in statements)
        assert not any("diagnostics" in s for s in statements)
        assert sum("EXECUTE" in s for s in statements) == 1

        # The scan process may run a build that was installed meanwhile.
        with monkeypatch.context() as patch, hunt.db.session() as session:
            patch.setattr(yarax, "_LOADED", (0,))
            assert reuse.vouches(session, scan_claim.job) is False

        # Mismatched engine build still returns False.
        with hunt.db.session() as session:
            from ..models.yarax import YaraxJob

            admitted = session.get(YaraxJob, scan_claim.job.internal_id)
            assert admitted is not None
            admitted.engine_build_hash = "wrong-build"
            session.add(admitted)
            session.commit()
        with hunt.db.session() as session:
            assert reuse.vouches(session, scan_claim.job) is False
    finally:
        event.remove(hunt.db.engine, "before_cursor_execute", capture)


def test_jobs_are_listed_in_pages(hunt):
    hunt.files("a", 1)
    ids = [hunt.submit() for _ in range(5)]
    hunt.db.cancel_job(ids[1])
    hunt.db.cancel_job(ids[3])

    def page(limit, offset=0, **only):
        listed = app.job_statuses(
            limit, offset, *map(only.get, values), user=app.User(None)
        )
        return [job.id for job in listed.jobs], listed.total, listed.values

    values = {
        "rule_name": ["r"],
        "rule_author": ["anonymous"],
        "status": ["cancelled", "processing"],
    }
    assert page(2) == (ids[:2:-1], 5, values)
    assert page(2, 4) == (ids[:1], 5, values)
    assert page(2, 6) == ([], 5, values)
    assert page(9, status="cancelled") == ([ids[3], ids[1]], 2, values)
    assert page(9, rule_name="other") == ([], 0, values)
    whole = app.job_statuses(None, 0, None, None, None, app.User(None))
    assert ({job.id for job in whole.jobs}, whole.total) == (set(ids), None)


def test_job_page_counts_and_lists_choices_in_one_read(hunt):
    hunt.files("a", 1)
    own = hunt.submit()
    hunt.db.cancel_job(own)
    hunt.submit("rule draft { condition: true }")
    other = hunt.submit("rule hidden { condition: true }")
    with hunt.db.session() as session:
        job = session.exec(select(Job).where(Job.id == other)).one()
        job.rule_author = "other"
        session.commit()

    only = dict(rule_name="r", rule_author=None, status="cancelled")
    statements = []

    def capture(conn, cursor, statement, *args):
        statements.append(statement)

    event.listen(hunt.db.engine, "before_cursor_execute", capture)
    try:
        jobs, total, values = hunt.db.get_jobs_page("anonymous", 1, 0, only)
    finally:
        event.remove(hunt.db.engine, "before_cursor_execute", capture)
    assert ([j.id for j in jobs], total) == ([own], 1)
    assert values == {
        "rule_name": ["draft", "r"],
        "rule_author": ["anonymous"],
        "status": ["cancelled", "processing"],
    }
    assert len(statements) == 2  # Page, then one summary of all visible jobs.
    assert hunt.db.get_jobs_page("absent", 1, 0, only) == (
        [],
        0,
        {name: [] for name in only},
    )
