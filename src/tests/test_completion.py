"""Exercise the submission, the Postgres work queue and the completion
paths without Docker."""

import json
import os
import threading
import time
from asyncio import run
from collections import defaultdict
from types import SimpleNamespace

import pytest
from fastapi.routing import serialize_response
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError
from sqlmodel import SQLModel

from .. import (
    app,
    db as dbmodule,
    jobqueue,
    metadata,
    metrics,
    scanworker,
    tasks,
    translator,
)
from ..db import Database
from ..jobqueue import StepTimeout
from ..lib import yarax
from ..lib.ursadb import PopResult, UrsaDb
from ..metadata import CandidateChanged
from ..models.job import JobStatus
from ..models.jobdataset import JobDelivery
from ..schema import QueryRequestSchema
from .conftest import reset_database
from .test_auth import parse_metrics, request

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
                        key: {"taints": state.taints.get(key, [])}
                        for key in state.datasets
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
            if dataset not in state.datasets:
                return {
                    "error": {"message": "Invalid dataset specified in query"}
                }
            iterator = f"{dataset}-{len(select_calls)}"
            return {
                "result": {
                    "mode": "iterator",
                    "iterator": iterator,
                    "file_count": len(state.datasets[dataset]),
                }
            }
        iterator = command.split('"')[1]
        dataset = iterator.split("-")[0]
        count = int(command.removesuffix(";").split()[-1])
        pops[iterator] += 1
        start = positions[iterator]
        end = start + count
        positions[iterator] = end
        import base64

        batch = state.datasets[dataset][start:end]
        safe_files = []
        raw_names = {}
        for idx, item in enumerate(batch):
            raw = (
                item
                if isinstance(item, bytes)
                else item.encode("utf-8", "surrogateescape")
            )
            try:
                safe_files.append(raw.decode("utf-8"))
            except UnicodeDecodeError:
                safe_files.append(
                    "".join(
                        chr(b) if 0x20 <= b <= 0x7E else f"\\x{b:02x}"
                        for b in raw
                    )
                )
                raw_names[str(idx)] = base64.b64encode(raw).decode("ascii")
        result = {
            "files": safe_files,
            "iterator_position": end,
            "total_files": len(state.datasets[dataset]),
        }
        if raw_names:
            result["raw_names"] = raw_names
        if state.fault:
            return state.fault(pops[iterator], result)
        return {"result": result}

    def scan(process, scanner, handle, name, *rest):
        path = os.readlink(handle)  # The open file that is scanned.
        with lock:
            scanned.append(path)
        if path == state.bad_scan:
            raise OSError("scan failed")
        size = os.stat(handle).st_size
        match = yarax.Outcome(yarax.MATCH, rules=("r",), context={}, size=size)
        return match, b""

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
    monkeypatch.setattr(scanworker, "scan", scan)

    def inline(job, files, records, next_file):
        """The scan process's work, done in this process."""
        state = scanworker.ProcessState(db)
        return scanworker.ScanResults(
            scanworker.settle(
                scanworker.scan_batch(state, job, files, records)
            )
        )

    monkeypatch.setattr(scanworker, "run", inline)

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
    assert batch.exceptions == [
        [hunt.datasets["a"][1], "error:open_failed:None"]
    ]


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


def test_concurrent_leases_never_share_a_step(hunt):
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
    "rule slow { condition: filesize != 4 or for all i in (0..100000) "
    ": (for all j in (0..100000) : (i + j >= 0)) }"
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
    assert all(reason.startswith("timeout:") for _, reason in batch.exceptions)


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
    timeout, and a new one scans the files after it."""
    monkeypatch.setenv("YARAX_HARD_TIMEOUT", "2")
    tasks.app_config.yarax.clear_cache()
    job_id, after = submit_slow(hunt, tmp_path, 1)
    slow = tmp_path / "slow0"
    started = time.monotonic()
    hunt.drain()
    assert time.monotonic() - started < 15

    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete" and job.retry_at is None
    assert (job.files_processed, job.files_errored) == (2, 1)
    (match,) = hunt.db.get_job_matches(job_id).matches
    assert match["file"] == str(after)
    (batch,) = [step for step in hunt.steps(job_id) if step.part >= 0]
    assert batch.exceptions == [[str(slow), "timeout:watchdog:scan"]]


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

    def scan(state, scanner, handle, name, *rest):
        if name == first:
            return outcome, b""
        return real(state, scanner, handle, name, *rest)

    monkeypatch.setattr(scanworker, "scan", scan)
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete" and job.retry_at is None
    assert (job.files_processed, job.files_errored) == (2, 1)
    assert len(hunt.db.get_job_matches(job_id).matches) == 1
    (batch,) = [step for step in hunt.steps(job_id) if step.part >= 0]
    assert batch.exceptions == [[first, f"{outcome.kind}:{outcome.reason}"]]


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

    def scan(state, scanner, handle, *rest):
        with open(path + ".new", "wb") as file:
            file.write(b"other bytes")
        os.replace(path + ".new", path)
        with open(handle, "rb") as file:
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
    for filtered in (2, -1):
        with pytest.raises(RuntimeError, match="filtered"):
            hunt.db.acknowledge_batch(job_id, claim.token, [], filtered)
    job = hunt.db.get_job(job_id)
    assert (job.files_processed, job.files_filtered) == (0, 0)


def test_batch_whose_names_changed_is_not_scanned(hunt):
    """A worker scans the names its batch row holds, and only if they
    are the ones the select staged."""
    hunt.files("a", 2)
    job_id = hunt.submit()
    hunt.run_one()
    claim = hunt.lease()
    hunt.run(claim._replace(files=list(reversed(claim.files))))
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "names differ" in job.error
    assert hunt.scanned == []


# A commit whose answer is lost has still happened.


@pytest.mark.parametrize("comes_back", [True, False])
def test_retry_that_cannot_list_datasets_waits(hunt, monkeypatch, comes_back):
    """For as long as a search may wait for a worker, then it is given
    up."""
    hunt.files("a", 1)
    hunt.fault = lambda n, result: {"error": {"message": "ursadb is away"}}
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)

    def away(ursa):
        raise RuntimeError("connection refused")

    wait = tasks.app_config.queue.wait
    with monkeypatch.context() as overrides:
        overrides.setattr(UrsaDb, "topology", away)
        hunt.db.watch_searches(job.retry_at)
        hunt.db.watch_searches(job.retry_at + wait - 1)
        again = hunt.db.get_job(job_id)
        assert (again.status.value, again.attempt_no) == ("incomplete", 1)
        assert again.retry_at == job.retry_at
        if not comes_back:
            hunt.db.watch_searches(job.retry_at + wait)
    job = hunt.db.get_job(job_id)
    if comes_back:
        hunt.fault = None
        hunt.db.watch_searches(job.retry_at)
        hunt.drain()
        assert hunt.db.get_job(job_id).status == JobStatus.done
        return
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


def plan(monkeypatch):
    """Submissions get TRANSLATED for their query."""
    monkeypatch.setattr(
        translator,
        "plan",
        lambda admission: translator.Plan(TRANSLATED, [], {}),
    )


def test_quarantine_fails_the_search_without_another_query(hunt, monkeypatch):
    plan(monkeypatch)
    job_id = hunt.submit()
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
    plan(monkeypatch)
    job_id = hunt.submit()
    assert hunt.db.get_job(job_id).ursadb_query == TRANSLATED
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


def test_non_utf8_file_name_round_trip(hunt, tmp_path, monkeypatch):
    import asyncio
    import zipfile
    from io import BytesIO

    raw_dir = str(tmp_path).encode("utf-8", "surrogateescape")
    raw_path = raw_dir + b"/bad\xff\x80name"
    payload = b"marker_lossless_roundtrip"
    with open(raw_path, "wb") as fh:
        fh.write(payload)

    hunt.datasets["a"] = [raw_path]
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
