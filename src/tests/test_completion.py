"""Exercise the submission, the Postgres work queue and the completion
paths without Docker."""

import os
import threading
import time
from asyncio import run
from collections import defaultdict
from types import SimpleNamespace

import pytest
import yara
from fastapi.routing import serialize_response
from sqlalchemy import JSON, create_engine, text
from sqlalchemy.exc import OperationalError
from sqlmodel import ARRAY, SQLModel, select

from .. import app, db as dbmodule, jobqueue, metadata, tasks, translator
from ..db import Database
from ..jobqueue import StepTimeout
from ..lib.ursadb import PopResult, UrsaDb
from ..metadata import CandidateChanged
from ..models.job import JobStatus
from ..models.jobdataset import JobDelivery
from ..models.yarax import YaraxJob
from ..schema import QueryRequestSchema

DB_URL = os.environ.get("MQUERY_TEST_DATABASE_URL")
REAL_COMPILE = yara.compile
WORKER = "worker"


def reset_postgres(engine):
    with engine.begin() as connection:
        connection.execute(text("drop schema public cascade"))
        connection.execute(text("create schema public"))
        connection.execute(
            text(
                "CREATE TYPE jobstatus AS ENUM ('done', 'new', "
                "'cancelled', 'processing', 'incomplete')"
            )
        )


# Everything runs on SQLite, and again on a real Postgres (row locks,
# SKIP LOCKED, arrays, check constraints) when MQUERY_TEST_DATABASE_URL
# names a throwaway database.
@pytest.fixture(
    params=[
        "sqlite",
        pytest.param(
            "postgres",
            marks=pytest.mark.skipif(not DB_URL, reason="needs Postgres"),
        ),
    ]
)
def hunt(request, monkeypatch, tmp_path):
    db = Database()
    if request.param == "sqlite":
        # The production models use PostgreSQL arrays. JSON preserves the
        # list values in the SQLite test database.
        for table in SQLModel.metadata.tables.values():
            for column in table.columns:
                if isinstance(column.type, ARRAY):
                    monkeypatch.setattr(column, "type", JSON())
        db.engine = create_engine(f"sqlite:///{tmp_path / 'jobs.db'}")
    else:
        db.engine = create_engine(str(DB_URL), pool_size=20)
        reset_postgres(db.engine)
    SQLModel.metadata.create_all(db.engine)
    monkeypatch.setattr(app, "db", db)
    db.register_active_agent(WORKER, "fake://ursa", {}, [])
    db.set_config_key("Mquery", "query_allow_slow", "true")

    datasets = {"a": [], "b": []}
    taints = defaultdict(list)
    pops = defaultdict(int)
    positions = defaultdict(int)
    select_calls = []
    scanned = []
    lock = threading.Lock()
    state = SimpleNamespace(
        db=db,
        backend=request.param,
        datasets=datasets,
        taints=taints,
        scanned=scanned,
        pops=pops,
        positions=positions,
        select_calls=select_calls,
        fault=None,
        bad_scan=None,
        quarantined=[],
        clock_ahead=0,
        queries=[],
        on_select=None,
        active_plugins=[],
    )

    def execute(ursa, command, *args, **kwargs):
        if command == "topology;":
            return {
                "result": {
                    "datasets": {
                        key: {"taints": taints[key]} for key in datasets
                    },
                    "quarantined_datasets": state.quarantined,
                }
            }
        if command.startswith("select "):
            dataset = command.split('"')[1]
            select_calls.append(dataset)
            state.queries.append(command.split("into iterator ")[1][:-1])
            if state.on_select:
                reply = state.on_select(command)
                if reply is not None:
                    return reply
            if dataset not in datasets:
                return {
                    "error": {"message": "Invalid dataset specified in query"}
                }
            iterator = f"{dataset}-{len(select_calls)}"
            return {
                "result": {
                    "mode": "iterator",
                    "iterator": iterator,
                    "file_count": len(datasets[dataset]),
                }
            }
        iterator = command.split('"')[1]
        dataset = iterator.split("-")[0]
        count = int(command.removesuffix(";").split()[-1])
        pops[iterator] += 1
        start = positions[iterator]
        end = start + count
        positions[iterator] = end
        result = {
            "files": datasets[dataset][start:end],
            "iterator_position": end,
            "total_files": len(datasets[dataset]),
        }
        if state.fault:
            return state.fault(pops[iterator], result)
        return {"result": result}

    def scan(path, **kwargs):
        if path.startswith("/proc/"):
            path = os.readlink(path)  # The open file that is scanned.
        with lock:
            scanned.append(path)
        if path == state.bad_scan:
            raise OSError("scan failed")
        return [SimpleNamespace(rule="r", strings=[])]

    # Samples are written right before the search is submitted, which the
    # slack for rounded timestamps would take for "changed".
    monkeypatch.setattr(metadata, "FINE_SLACK_NS", 0)
    real_clock = Database._clock
    monkeypatch.setattr(
        Database,
        "_clock",
        lambda self, session: real_clock(self, session) + state.clock_ahead,
    )
    monkeypatch.setattr(UrsaDb, "_UrsaDb__execute", execute)
    monkeypatch.setattr(tasks, "Database", lambda *args: db)
    monkeypatch.setenv("MQUERY_BACKEND", "fake://ursa")
    monkeypatch.setattr(
        tasks.yara, "compile", lambda **kw: SimpleNamespace(match=scan)
    )

    def plugins(manager, *args):
        manager.active_plugins = state.active_plugins
        manager.plugin_classes = []

    monkeypatch.setattr(tasks.PluginManager, "__init__", plugins)

    def submit(**kwargs):
        data = QueryRequestSchema(
            method="query",
            raw_yara="rule r { condition: true }",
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
            datasets.setdefault(dataset, []).append(str(path))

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
    state.lease_expiry = lease_expiry
    yield state
    db.engine.dispose()


def test_second_pop_error_leaves_job_incomplete(hunt, monkeypatch):
    monkeypatch.setattr(tasks, "POP_SIZE", 50)
    hunt.files("a", 51)
    hunt.fault = lambda n, result: (
        {"error": {"message": "iterator disappeared"}}
        if n == 2
        else {"result": result}
    )
    job_id = hunt.submit()
    hunt.drain()

    # The select reads its whole iterator before any batch is queued, so
    # the first 50 were never work.
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert job.files_processed == 0
    assert not hunt.steps(job_id, "queued") and not hunt.steps(
        job_id, "staged"
    )
    route = next(
        route
        for route in app.app.routes
        if route.path == "/api/matches/{job_id}"
    )
    response = run(
        serialize_response(
            field=route.secure_cloned_response_field,
            response_content=app.matches(job_id, 0, 0, None),
        )
    )
    assert response["job"]["status"] == "incomplete"
    assert response["job"]["retry_at"] == job.retry_at
    assert "attempt_no" not in response["job"]
    assert len(response["matches"]) == 0

    hunt.fault = None
    hunt.db.watch_searches(job.retry_at)
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no, job.files_processed) == (
        JobStatus.done,
        2,
        51,
    )
    assert len(hunt.db.get_job_matches(job_id).matches) == 51
    assert hunt.scanned == hunt.datasets["a"]


@pytest.mark.parametrize("defect", ["short", "blank", "position", "total"])
def test_bad_pop_leaves_job_incomplete(hunt, defect):
    hunt.files("a", 2)

    def fault(n, result):
        if defect == "short":
            result["files"].pop()
        elif defect == "blank":
            result["files"][0] = ""
        elif defect == "position":
            result["iterator_position"] -= 1
        else:
            result["total_files"] += 1
        return {"result": result}

    hunt.fault = fault
    job_id = hunt.submit()
    hunt.drain()

    assert hunt.db.get_job(job_id).status.value == "incomplete"
    assert hunt.scanned == []


def test_file_scan_error_rolls_back_batch(hunt):
    hunt.files("a", 2)
    hunt.bad_scan = hunt.datasets["a"][1]
    job_id = hunt.submit()
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert job.files_processed == 0
    assert hunt.db.get_job_matches(job_id).matches == []


def test_zero_candidates_complete(hunt):
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.total_datasets, job.datasets_left) == (
        JobStatus.done,
        2,
        0,
    )
    assert hunt.scanned == []


def test_all_pinned_datasets_complete(hunt):
    hunt.files("a", 51)
    hunt.files("b", 2)
    job_id = hunt.submit()
    hunt.files("new-after-submission", 1)
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert (job.status, job.total_datasets, job.datasets_left) == (
        JobStatus.done,
        2,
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
    # Both batches are queued at once, next to the select of b.
    assert [step.part for step in hunt.steps(job_id, "queued")] == [0, 1, -1]
    execute_yara = tasks.Agent.execute_yara

    def scan_batch(agent, job, files, verdicts):
        if len(files) == 50:
            hunt.run_one()  # Acknowledge [50, 51) before [0, 50).
            pending = hunt.db.get_job(job_id)
            assert pending.status == JobStatus.processing
            assert pending.files_processed == 1
        return execute_yara(agent, job, files, verdicts)

    monkeypatch.setattr(tasks.Agent, "execute_yara", scan_batch)
    hunt.drain()
    assert hunt.db.get_job(job_id).status == JobStatus.done
    assert sorted(hunt.scanned) == sorted(hunt.datasets["a"])


def test_overlapping_pop_ranges_leave_job_incomplete(hunt, monkeypatch):
    monkeypatch.setattr(tasks, "POP_SIZE", 50)
    hunt.files("a", 51)

    def fault(n, result):
        if n == 2:
            result["iterator_position"] -= 1
        return {"result": result}

    hunt.fault = fault
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "Overlapping" in job.error
    assert (job.files_processed, job.files_in_progress) == (0, 0)


def test_policy_exclusion_gets_separate_credit(hunt):
    hunt.files("a", 2)
    excluded, scanned = hunt.datasets["a"]
    hunt.active_plugins.append(
        SimpleNamespace(
            get_name=lambda: "blacklist",
            is_filter=True,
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
    assert batch.exceptions == [[excluded, "filtered"]]


def test_live_plugin_is_required_before_pop(hunt):
    hunt.files("a", 1)
    hunt.db.register_active_agent("worker", "fake://ursa", {}, ["resolver"])
    job_id = hunt.submit(required_plugins=["resolver"])
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "resolver" in job.error
    assert not hunt.pops


def test_cancel_during_scan_fences_results(hunt, monkeypatch):
    hunt.files("a", 1)
    job_id = hunt.submit()
    execute_yara = tasks.Agent.execute_yara

    def scan_batch(agent, job, files, verdicts):
        outcomes = execute_yara(agent, job, files, verdicts)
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
    job_id = hunt.submit()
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


def test_worker_timeout_cannot_acknowledge(hunt, monkeypatch):
    hunt.files("a", 1)

    def timed_out(path, **kwargs):
        raise StepTimeout("workhorse timed out")

    monkeypatch.setattr(
        tasks.yara, "compile", lambda **kw: SimpleNamespace(match=timed_out)
    )
    job_id = hunt.submit()
    hunt.run_one()
    with pytest.raises(StepTimeout):
        tasks.run_claim(hunt.db, WORKER, hunt.lease())
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert (job.files_processed, job.files_errored) == (0, 1)


def test_step_is_stopped_at_its_timeout(hunt, monkeypatch):
    """The timeout a step was queued with stops it, as a queue worker's
    death penalty used to."""
    hunt.files("a", 1)
    monkeypatch.setenv("QUEUE_JOB_TIMEOUT", "1")
    tasks.app_config.queue.clear_cache()

    def stuck(path, **kwargs):
        time.sleep(30)

    try:
        job_id = hunt.submit()
        hunt.run_one()
        monkeypatch.setattr(
            tasks.yara, "compile", lambda **kw: SimpleNamespace(match=stuck)
        )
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
            overrides.setattr(
                tasks.yara,
                "compile",
                lambda **kw: SimpleNamespace(match=lose_worker),
            )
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
    assert job.status == JobStatus.processing
    (batch,) = [step for step in hunt.steps(job_id) if step.part == 0]
    if phase == "after ack":
        assert (batch.state, job.files_processed) == ("done", 1)
    else:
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
    assert [step.state for step in hunt.steps(job_id)] == [
        "done",
        "failed",
        "cancelled",
    ]
    hunt.db.watch_searches(job.retry_at)
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no) == (JobStatus.done, 2)


def test_lost_select_is_read_again_from_the_start(hunt, monkeypatch):
    """A select that dies half way through its iterator has staged some
    batches. They are not work, and the next lease of the select drops
    them and starts over on a new iterator."""
    monkeypatch.setattr(tasks, "POP_SIZE", 50)
    hunt.files("a", 101)
    job_id = hunt.submit()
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
    rest = hunt.datasets["a"][50:100]
    assert not hunt.db.stage_batches(job_id, lost.token, 101, 50, rest)
    assert [step.state for step in hunt.steps(job_id)] == ["queued", "staged"]
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no, job.total_files) == (
        JobStatus.done,
        1,
        101,
    )
    assert hunt.select_calls == ["a", "a", "b"]
    assert hunt.scanned == hunt.datasets["a"]
    batches = [step for step in hunt.steps(job_id) if step.part >= 0]
    assert [(step.start_offset, step.end_offset) for step in batches] == [
        (0, 50),
        (50, 100),
        (100, 101),
    ]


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


def test_stale_lease_cannot_record_a_batch(hunt):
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
    # new holder does: neither counts.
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
    assert hunt.select_calls == ["a"]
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
    token = hunt.steps(job_id)[-1].token
    # Not the holder of any lease, whatever it says went wrong.
    hunt.db.fail_attempt(job_id, token, "made up")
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


def test_select_queues_every_batch_and_reads_its_iterator_to_the_end(hunt):
    hunt.files("a", 201)
    hunt.files("b", 1)
    job_id = hunt.submit()
    hunt.run_one()
    # One pop: the iterator is done with when the select is.
    assert dict(hunt.pops) == {"a-1": 1}
    assert hunt.positions["a-1"] == 201
    queued = hunt.steps(job_id, "queued")
    assert [step.part for step in queued] == [0, 1, 2, 3, 4, -1]
    assert sum(step.count for step in queued) == 201
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.done, 202)
    assert hunt.scanned == hunt.datasets["a"] + hunt.datasets["b"]


def test_at_most_a_window_of_batches_is_queued(hunt, monkeypatch):
    monkeypatch.setattr(dbmodule, "BATCH_WINDOW", 2)
    hunt.files("a", 201)
    job_id = hunt.submit()
    hunt.run_one()
    queued = hunt.steps(job_id, "queued")
    assert sorted(step.part for step in queued) == [-1, 0, 1]
    assert len(hunt.steps(job_id, "waiting")) == 3
    hunt.run_one()
    # One done, the next one queued in its place.
    queued = hunt.steps(job_id, "queued")
    assert sorted(step.part for step in queued) == [-1, 1, 2]
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.done, 201)
    assert hunt.scanned == hunt.datasets["a"]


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


def test_long_select_renews_its_timeout_with_every_chunk(hunt, monkeypatch):
    """A select whose candidate list takes longer to read than the step
    timeout goes on as long as every chunk comes in time."""
    monkeypatch.setattr(tasks, "POP_SIZE", 50)
    monkeypatch.setenv("QUEUE_JOB_TIMEOUT", "1")
    tasks.app_config.queue.clear_cache()
    hunt.files("a", 500)
    real_pop = UrsaDb.pop

    def slow_pop(ursa, *args, **kwargs):
        time.sleep(0.25)
        return real_pop(ursa, *args, **kwargs)

    deadlines = []
    real_stage = hunt.db.stage_batches

    def stage(job_id, token, *args):
        ok = real_stage(job_id, token, *args)
        (step,) = hunt.steps(job_id, "claimed")
        deadlines.append(step.deadline)
        return ok

    try:
        job_id = hunt.submit()
        monkeypatch.setattr(UrsaDb, "pop", slow_pop)
        monkeypatch.setattr(hunt.db, "stage_batches", stage)
        started = time.monotonic()
        tasks.run_claim(hunt.db, WORKER, hunt.lease())
        assert time.monotonic() - started > 2  # Twice the timeout.
    finally:
        monkeypatch.delenv("QUEUE_JOB_TIMEOUT")
        tasks.app_config.queue.clear_cache()
    assert len(deadlines) == 10
    assert deadlines[-1] > deadlines[0]  # Moved on with the chunks.
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no, job.files_processed) == (
        JobStatus.done,
        1,
        500,
    )


# Several workers at once, for real: Postgres hands each step to one of
# them (SKIP LOCKED), however they race.


def postgres_only(hunt):
    if hunt.backend != "postgres":
        pytest.skip("concurrency needs Postgres")


def test_waiter_never_returns_its_connection_to_the_pool(hunt, monkeypatch):
    """The LISTEN connection runs in autocommit. Back in the pool, it
    would make the next search step's row locks last one statement."""
    postgres_only(hunt)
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


def test_concurrent_leases_never_share_a_step(hunt):
    postgres_only(hunt)
    hunt.files("a", 2000)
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
    assert len(claims) == 41  # 40 batches and the select of b
    assert len({claim.token for claim in claims}) == 41
    assert len({(claim.dataset_pk, claim.part) for claim in claims}) == 41
    assert len(hunt.steps(job_id, "claimed")) == 41


def test_concurrent_workers_scan_every_file_once(hunt):
    postgres_only(hunt)
    hunt.files("a", 1000)
    hunt.files("b", 990)
    job_id = hunt.submit()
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
    assert len(hunt.db.get_job_matches(job_id).matches) == 1990


def test_result_waiting_for_the_job_lock_sees_its_lease_taken_back(hunt):
    """A result that waits for the job's lock while the reaper takes its
    lease back must see that once it has the lock, and count for
    nothing. Otherwise the batch is counted twice: once for it, and once
    for the worker the batch goes to next."""
    postgres_only(hunt)
    hunt.files("a", 60)
    job_id = hunt.submit()
    hunt.run_one()
    claim = hunt.lease()
    digest = tasks.manifest_digest(claim.files)
    results = []
    with hunt.db.engine.connect() as reaper:
        transaction = reaper.begin()
        reaper.execute(
            text("SELECT 1 FROM job WHERE id = :id FOR UPDATE"), {"id": job_id}
        )

        def acknowledge():
            results.append(
                hunt.db.acknowledge_batch(
                    job_id, claim.token, 0, 50, digest, [], 0
                )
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


def test_lease_without_postgres_is_a_compare_and_swap(hunt, monkeypatch):
    """Without SKIP LOCKED two workers can read the same queued step. The
    one whose update comes second finds it taken, and moves on."""
    hunt.files("a", 60)
    job_id = hunt.submit()
    hunt.run_one()
    pick = Database._pick
    first = []
    other = Database()
    other.engine = hunt.db.engine

    def raced(db, session, group):
        step = pick(db, session, group)
        if db is other and not first:
            # Another worker takes the very same step meanwhile.
            first.append(hunt.lease())
            assert first[0].part == step.part
        return step

    if hunt.backend == "postgres":
        # There the row lock makes the other worker skip it instead.
        monkeypatch.setattr(other, "_postgres", lambda: False)
    monkeypatch.setattr(Database, "_pick", raced)
    second = other.lease(WORKER)
    monkeypatch.setattr(Database, "_pick", pick)
    assert second is not None and second.part != first[0].part
    assert len(hunt.steps(job_id, "claimed")) == 2


# What a scan may be given credit for.


def test_match_limit_warning_is_not_a_verdict(hunt, monkeypatch, tmp_path):
    """libyara stops counting at a million matches of one string, warns,
    and says "no match" for a rule that needs the exact count."""
    dense = tmp_path / "dense"
    dense.write_bytes(b"needle" * 1_100_000)
    hunt.datasets["a"].append(str(dense))
    monkeypatch.setattr(tasks.yara, "compile", REAL_COMPILE)
    rule = 'rule dense { strings: $a = "needle" condition: #a == 1100000 }'
    data = QueryRequestSchema(method="query", raw_yara=rule)
    job_id = app.query(data, app.User(None)).query_hash
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "match limit" in job.error
    assert (job.files_processed, job.files_errored) == (0, 1)
    assert job.retry_at is None  # The next attempt would end the same.


def test_scan_without_a_match_limit_warning_is_a_verdict(tmp_path):
    sample = tmp_path / "sample"
    sample.write_bytes(b"needle" * 10)
    rule = REAL_COMPILE(
        source='rule few { strings: $a = "needle" condition: #a == 10 }'
    )
    hits = tasks.scan_file(rule, str(sample), "sample")
    assert [hit.rule for hit in hits] == ["few"]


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

    def scan(scanned, **kwargs):
        with open(path, "ab") as file:
            file.write(b"more")
        return []

    monkeypatch.setattr(
        tasks.yara, "compile", lambda **kw: SimpleNamespace(match=scan)
    )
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

    def scan(handle, **kwargs):
        with open(path + ".new", "wb") as file:
            file.write(b"other bytes")
        os.replace(path + ".new", path)
        with open(handle, "rb") as file:
            seen.append(file.read())
        return [SimpleNamespace(rule="r", strings=[])]

    monkeypatch.setattr(
        tasks.yara, "compile", lambda **kw: SimpleNamespace(match=scan)
    )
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
        tasks.manifest_digest(hunt.datasets["a"][:50]),
        tasks.manifest_digest(hunt.datasets["a"][50:]),
    ]


def test_name_no_index_can_hold_is_not_scanned(hunt):
    hunt.files("a", 2)

    def fault(n, result):
        result["files"][1] = result["files"][0] + "\n" + result["files"][1]
        return {"result": result}

    hunt.fault = fault
    job_id = hunt.submit()
    hunt.drain()
    assert hunt.db.get_job(job_id).status.value == "incomplete"
    assert hunt.scanned == []


def test_filtered_count_is_checked_when_a_batch_is_recorded(hunt):
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()
    claim = hunt.lease()
    digest = tasks.manifest_digest(claim.files)
    for filtered in (2, -1):
        with pytest.raises(RuntimeError, match="filtered"):
            hunt.db.acknowledge_batch(
                job_id, claim.token, 0, 1, digest, [], filtered
            )
    # Nor can it claim other names, or another range, than were queued.
    with pytest.raises(RuntimeError, match="names differ"):
        hunt.db.acknowledge_batch(job_id, claim.token, 0, 1, "x", [], 0)
    with pytest.raises(RuntimeError, match="range"):
        hunt.db.acknowledge_batch(job_id, claim.token, 0, 2, digest, [], 0)
    job = hunt.db.get_job(job_id)
    assert (job.files_processed, job.files_filtered) == (0, 0)


# A commit whose answer is lost has still happened.


def test_retry_that_cannot_list_datasets_gives_up_after_the_queue_wait(
    hunt,
):
    hunt.files("a", 1)
    hunt.fault = lambda n, result: {"error": {"message": "ursadb is away"}}
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    real = UrsaDb.topology

    def away(ursa):
        raise RuntimeError("connection refused")

    wait = tasks.app_config.queue.wait
    UrsaDb.topology = away
    try:
        hunt.db.watch_searches(job.retry_at + wait - 1)
        assert hunt.db.get_job(job_id).retry_at == job.retry_at
        hunt.db.watch_searches(job.retry_at + wait)
    finally:
        UrsaDb.topology = real
    job = hunt.db.get_job(job_id)
    assert (job.status.value, job.attempt_no, job.retry_at) == (
        "incomplete",
        1,
        None,
    )
    assert "could not be listed for a retry" in job.error
    assert job.finished is not None


def lose_answer(real):
    def commit_then_disconnect(*args, **kwargs):
        real(*args, **kwargs)
        raise OperationalError("COMMIT", {}, Exception("connection lost"))

    return commit_then_disconnect


@pytest.mark.parametrize("step", ["record_select", "acknowledge_batch"])
def test_lost_commit_answer_does_not_spend_a_retry(hunt, monkeypatch, step):
    hunt.files("a", 51)
    job_id = hunt.submit()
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
    monkeypatch.setattr(tasks, "sleep", lambda seconds: None)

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


# Datasets ursadb has set aside were not searched.


def test_quarantined_topology_cannot_be_pinned(hunt):
    hunt.quarantined = ["set.0badbad0.db.ursa"]
    hunt.datasets.clear()  # topology lists only the healthy ones: none.
    with pytest.raises(app.HTTPException) as exc:
        hunt.submit()
    assert exc.value.status_code == 503
    assert "set.0badbad0.db.ursa" in exc.value.detail
    assert not hunt.db.get_valid_jobs(None)


def test_quarantine_reported_by_a_select_is_never_done(hunt):
    job_id = hunt.submit()  # Two empty datasets: would finish at once.

    def flagged(command):
        return {
            "result": {
                "mode": "iterator",
                "iterator": "it",
                "file_count": 0,
                "quarantined_datasets": ["set.0badbad0.db.ursa"],
            }
        }

    hunt.on_select = flagged
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "set.0badbad0.db.ursa" in job.error
    assert (job.finished is not None, job.retry_at) == (True, None)


# The query was settled at submission.

TRANSLATED = "{aa} & filesize < 5"


def with_translator_query(hunt, job_id, monkeypatch):
    """Make the job one that was admitted with a translator query."""
    with hunt.db.session() as session:
        job = hunt.db.get_job(job_id)
        old = job.ursadb_query
        session.add(
            YaraxJob(
                job_id=job.internal_id,
                translator_mode="on",
                translator_query=TRANSLATED,
                yaraparse_query=old,
            )
        )
        session.execute(
            text("UPDATE job SET ursadb_query = :query WHERE id = :id"),
            {"query": TRANSLATED, "id": job_id},
        )
        session.commit()
    return old


def test_refused_translator_query_falls_back_once(hunt, monkeypatch):
    hunt.files("a", 1)
    job_id = hunt.submit()
    old = with_translator_query(hunt, job_id, monkeypatch)
    hunt.on_select = lambda command: (
        {"error": {"message": "syntax error"}}
        if "filesize" in command
        else None
    )
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no) == (JobStatus.done, 1)
    assert hunt.queries == [TRANSLATED, old, TRANSLATED, old]
    assert hunt.select_calls == ["a", "a", "b", "b"]  # Same pinned dataset.


def test_quarantine_is_not_retried_with_the_other_query(hunt, monkeypatch):
    job_id = hunt.submit()
    with_translator_query(hunt, job_id, monkeypatch)
    hunt.on_select = lambda command: {
        "result": {
            "mode": "iterator",
            "iterator": "it",
            "file_count": 0,
            "quarantined_datasets": ["set.1"],
        }
    }
    hunt.drain()
    assert hunt.queries == [TRANSLATED]
    assert hunt.db.get_job(job_id).status.value == "incomplete"


def test_submission_stores_the_query_every_attempt_sends(hunt, monkeypatch):
    plan = dict(translator_mode="on", translator_query=TRANSLATED)
    monkeypatch.setattr(translator, "plan", lambda admission, rules: plan)
    job_id = hunt.submit()
    assert hunt.db.get_job(job_id).ursadb_query == TRANSLATED
    with hunt.db.session() as session:
        (row,) = session.exec(select(YaraxJob)).all()
    assert row.translator_query == TRANSLATED
    hunt.run_one()
    assert hunt.queries == [TRANSLATED]


def test_persistent_pop_failure_exhausts_retries(hunt):
    hunt.files("a", 1)
    hunt.fault = lambda n, result: {"error": {"message": "missing iterator"}}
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


def test_missing_pinned_dataset_does_not_disappear_on_retry(hunt):
    """A dataset dropped after submission, with nothing in its place, is
    not quietly left out of the retry: the search ends incomplete and
    says which one is gone."""
    hunt.files("a", 1)
    hunt.files("b", 1)
    job_id = hunt.submit()
    hunt.datasets.pop("a")
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "missing or compacted" in job.error
    hunt.db.watch_searches(job.retry_at)
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "are gone (dropped or compacted), submit it again: a" in job.error
    assert (job.attempt_no, job.total_datasets) == (1, 2)
    assert (job.retry_at, job.finished is not None) == (None, True)
    assert hunt.select_calls.count("a") == 1


def test_retry_keeps_the_datasets_of_the_submission(hunt):
    """Tags that change and datasets indexed after submission do not
    change what a retry searches."""
    hunt.files("a", 1)
    hunt.files("b", 1)
    hunt.taints["a"] = hunt.taints["b"] = ["required"]
    hunt.fault = lambda n, result: {"error": {"message": "ursadb is away"}}
    job_id = hunt.submit(taints=["required"])
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"

    hunt.fault = None
    hunt.taints["a"] = []
    hunt.files("c", 1)
    hunt.taints["c"] = ["required"]
    hunt.db.watch_searches(job.retry_at)
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no, job.total_datasets) == (
        JobStatus.done,
        2,
        2,
    )
    assert "c" not in hunt.select_calls
    assert sorted(hunt.scanned) == sorted(
        hunt.datasets["a"] + hunt.datasets["b"]
    )


def test_compaction_between_attempts_ends_the_search(hunt):
    """Compaction merged the pinned datasets before the retry. The retry
    does not guess which new dataset holds their files: the search ends
    incomplete, and submitting it again searches the merged one."""
    hunt.files("a", 30)
    hunt.files("b", 30)
    job_id = hunt.submit()
    hunt.datasets["ab"] = hunt.datasets.pop("a") + hunt.datasets.pop("b")
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert "missing or compacted" in job.error

    hunt.db.watch_searches(job.retry_at)
    job = hunt.db.get_job(job_id)
    assert (job.status.value, job.attempt_no, job.retry_at) == (
        "incomplete",
        1,
        None,
    )
    assert "submit it again: a, b" in job.error
    assert "ab" not in hunt.select_calls

    again = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(again)
    assert (job.status, job.files_processed) == (JobStatus.done, 60)


def test_file_in_two_datasets_is_one_result(hunt):
    hunt.files("a", 2)
    hunt.datasets["b"] = list(hunt.datasets["a"])
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed, job.files_matched) == (
        JobStatus.done,
        4,
        2,
    )
    matches = hunt.db.get_job_matches(job_id).matches
    assert sorted(match["file"] for match in matches) == hunt.datasets["a"]


def test_matches_stop_at_the_limit(hunt, monkeypatch):
    hunt.files("a", 51)
    monkeypatch.setenv("MQUERY_MATCH_LIMIT", "50")
    tasks.app_config.mquery.clear_cache()
    try:
        job_id = hunt.submit()
        hunt.drain()
    finally:
        monkeypatch.delenv("MQUERY_MATCH_LIMIT")
        tasks.app_config.mquery.clear_cache()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "limit of 50 matches" in job.error
    assert job.retry_at is None
    # What was found is kept, and never more than the limit.
    assert job.files_matched == len(hunt.db.get_job_matches(job_id).matches)
    assert job.files_matched <= 50


def test_retry_that_cannot_list_datasets_waits(hunt):
    hunt.files("a", 1)
    hunt.fault = lambda n, result: {"error": {"message": "ursadb is away"}}
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    real = UrsaDb.topology

    def away(ursa):
        raise RuntimeError("connection refused")

    UrsaDb.topology = away
    try:
        hunt.db.watch_searches(job.retry_at)
    finally:
        UrsaDb.topology = real
    again = hunt.db.get_job(job_id)
    assert (again.status.value, again.attempt_no) == ("incomplete", 1)
    assert again.retry_at == job.retry_at
    hunt.fault = None
    hunt.db.watch_searches(job.retry_at)
    hunt.drain()
    assert hunt.db.get_job(job_id).status == JobStatus.done


def test_no_groups_cannot_submit_search(hunt, monkeypatch):
    monkeypatch.setattr(hunt.db, "get_active_agents", dict)
    with pytest.raises(app.HTTPException) as exc:
        hunt.submit()
    assert exc.value.status_code == 503
    assert not hunt.db.get_valid_jobs(None)


def test_taints_are_pinned_at_submission(hunt):
    hunt.files("a", 1)
    hunt.files("b", 1)
    hunt.taints["a"] = ["required"]
    job_id = hunt.submit(taints=["required"])
    hunt.taints["a"] = []
    hunt.taints["b"] = ["required"]
    hunt.drain()

    assert hunt.db.get_job(job_id).status == JobStatus.done
    assert hunt.select_calls == ["a"]
    assert hunt.scanned == hunt.datasets["a"]


def test_dataset_ids_are_scoped_to_worker_groups(hunt):
    hunt.files("a", 1)
    hunt.db.register_active_agent("second-worker-group", "fake://ursa", {}, [])
    job_id = hunt.submit()
    hunt.drain()
    # The first group's workers leave the second group's steps alone.
    assert hunt.db.get_job(job_id).status == JobStatus.processing
    hunt.drain("second-worker-group")

    job = hunt.db.get_job(job_id)
    assert job.status == JobStatus.done
    assert (job.total_datasets, job.datasets_left, job.agents_left) == (
        4,
        0,
        0,
    )
    assert hunt.scanned == hunt.datasets["a"] * 2


def test_compile_failure_is_terminal(hunt, monkeypatch):
    hunt.files("a", 1)

    def invalid_rule(**kwargs):
        raise tasks.yara.SyntaxError("bad rule")

    monkeypatch.setattr(tasks.yara, "compile", invalid_rule)
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "Could not compile YARA" in job.error
    assert job.finished is not None
    assert job.retry_at is None


def test_locked_iterator_is_retried(hunt, monkeypatch):
    hunt.files("a", 2)
    pop = UrsaDb.pop
    locked = iter([True, True])

    def contended(ursa, iterator, count, **kwargs):
        if next(locked, False):
            return PopResult(True, [], 0, 0)
        return pop(ursa, iterator, count, **kwargs)

    monkeypatch.setattr(UrsaDb, "pop", contended)
    monkeypatch.setattr(tasks, "sleep", lambda seconds: None)
    job_id = hunt.submit()
    hunt.drain()

    assert hunt.db.get_job(job_id).status == JobStatus.done
    assert hunt.scanned == hunt.datasets["a"]


def test_lock_refusals_stop_at_the_budget(hunt, monkeypatch):
    hunt.files("a", 1)
    clock = [0.0]
    waits = []

    def locked(ursa, iterator, count, timeout_ms):
        waits.append(timeout_ms)
        clock[0] += 25  # Each refusal takes a while to arrive.
        return PopResult(True, [], 0, 0)

    monkeypatch.setattr(UrsaDb, "pop", locked)
    monkeypatch.setattr(tasks, "monotonic", lambda: clock[0])
    monkeypatch.setattr(tasks, "sleep", lambda seconds: None)
    job_id = hunt.submit()
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "stayed locked" in job.error
    # No pop is sent past the budget, and none may wait beyond it.
    assert waits == [60_000, 35_000, 10_000]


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
    real = UrsaDb._UrsaDb__execute
    execute_yara = tasks.Agent.execute_yara

    def slow(ursa, command, *args, **kwargs):
        reply = real(ursa, command, *args, **kwargs)
        hunt.clock_ahead = late  # The answer took that long.
        return reply

    def slow_scan(agent, *args):
        outcome = execute_yara(agent, *args)
        hunt.clock_ahead = late
        return outcome

    with monkeypatch.context() as overrides:
        overrides.setattr(UrsaDb, "_UrsaDb__execute", slow)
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


# An iterator nobody reads is dropped by ursadb after a while.


def test_iterator_is_not_left_to_expire_behind_another_dataset(
    hunt, monkeypatch
):
    """A backend that drops an iterator nobody has read from while three
    other commands went by. A select reads its iterator to the end before
    anything else happens, so no iterator is left waiting."""
    hunt.files("a", 201)
    hunt.files("b", 60)
    real = UrsaDb._UrsaDb__execute
    commands = [0]
    made = {}
    read = set()

    def forgetful(ursa, command, *args, **kwargs):
        commands[0] += 1
        if command.startswith("iterator "):
            iterator = command.split('"')[1]
            if iterator not in read and commands[0] - made[iterator] > 3:
                return {"error": {"message": "non-existent iterator"}}
            read.add(iterator)
        reply = real(ursa, command, *args, **kwargs)
        if command.startswith("select "):
            made[reply["result"]["iterator"]] = commands[0]
        return reply

    monkeypatch.setattr(UrsaDb, "_UrsaDb__execute", forgetful)
    monkeypatch.setattr(tasks, "POP_SIZE", 50)
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no) == (JobStatus.done, 1)
    assert job.files_processed == 261


def test_empty_datasets_do_not_stop_the_chain(hunt):
    hunt.datasets.clear()
    for name in ("a", "b", "c", "d"):
        hunt.datasets[name] = []
    hunt.files("d", 1)
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.total_datasets) == (JobStatus.done, 4)
    assert hunt.select_calls == ["a", "b", "c", "d"]
    assert hunt.scanned == hunt.datasets["d"]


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


def test_retry_is_timed_by_the_database_clock(hunt):
    hunt.files("a", 1)
    hunt.fault = lambda n, result: {"error": {"message": "ursadb is away"}}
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


def test_indexer_is_told_about_a_search_until_it_is_over(hunt):
    """It puts off compaction for as long: that would take the pinned
    datasets away."""
    hunt.files("a", 60)
    assert not hunt.db.searches_running("worker")
    job_id = hunt.submit()
    assert hunt.db.searches_running("worker")
    assert not hunt.db.searches_running("another")
    hunt.run_one()
    hunt.run_one()
    assert hunt.db.searches_running("worker")
    hunt.drain()
    assert hunt.db.get_job(job_id).status == JobStatus.done
    assert not hunt.db.searches_running("worker")


def test_search_waiting_for_its_retry_still_holds_off_compaction(hunt):
    hunt.files("a", 1)
    hunt.fault = lambda n, result: {"error": {"message": "ursadb is away"}}
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status.value, job.attempt_no) == ("incomplete", 1)
    assert job.retry_at is not None
    assert hunt.db.searches_running("worker")
    hunt.db.cancel_job(job_id)
    assert not hunt.db.searches_running("worker")
