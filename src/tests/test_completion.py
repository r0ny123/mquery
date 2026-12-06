"""Exercise the submission, RQ task and completion paths without Docker."""

import os
import time
from asyncio import run
from collections import defaultdict, deque
from types import SimpleNamespace

import pytest
import yara
from fastapi.routing import serialize_response
from sqlalchemy import JSON, create_engine, text
from sqlalchemy.exc import OperationalError
from sqlmodel import ARRAY, SQLModel, select

from .. import app, db as dbmodule, metadata, tasks, translator
from ..db import Database
from ..lib.ursadb import PopResult, UrsaDb
from ..metadata import CandidateChanged
from ..models.job import JobStatus
from ..models.jobdataset import JobDelivery
from ..models.yarax import YaraxJob
from ..schema import QueryRequestSchema

DB_URL = os.environ.get("MQUERY_TEST_DATABASE_URL")
REDIS_URL = os.environ.get("MQUERY_TEST_REDIS_URL")
REAL_COMPILE = yara.compile
REAL_ENQUEUE = dbmodule.Queue.enqueue
REAL_QUEUED_IN_REDIS = Database._queued_in_redis


# Everything runs on SQLite, and again on a real Postgres (row locks,
# arrays, check constraints) when MQUERY_TEST_DATABASE_URL names a
# throwaway database.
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
    db = Database("localhost", 6379)
    if request.param == "sqlite":
        # The production models use PostgreSQL arrays. JSON preserves the
        # list values in the SQLite test database.
        for table in SQLModel.metadata.tables.values():
            for column in table.columns:
                if isinstance(column.type, ARRAY):
                    monkeypatch.setattr(column, "type", JSON())
        db.engine = create_engine(f"sqlite:///{tmp_path / 'jobs.db'}")
    else:
        db.engine = create_engine(str(DB_URL))
        with db.engine.begin() as connection:
            connection.execute(text("drop schema public cascade"))
            connection.execute(text("create schema public"))
            connection.execute(
                text(
                    "CREATE TYPE jobstatus AS ENUM ('done', 'new', "
                    "'cancelled', 'processing', 'incomplete')"
                )
            )
    SQLModel.metadata.create_all(db.engine)
    monkeypatch.setattr(app, "db", db)
    db.register_active_agent("worker", "fake://ursa", {}, [])
    db.set_config_key("Mquery", "query_allow_slow", "true")

    datasets = {"a": [], "b": []}
    taints = defaultdict(list)
    pops = defaultdict(int)
    positions = defaultdict(int)
    select_calls = []
    scanned = []
    deliveries = deque()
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
        deliveries=deliveries,
        active_plugins=[],
        origin="worker",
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

    def enqueue(queue, task, *args, **kwargs):
        def deliver(*task_args):
            previous = state.origin
            state.origin = queue.name
            try:
                return task(*task_args)
            finally:
                state.origin = previous

        deliver.rq_id = kwargs["job_id"]
        deliveries.append((deliver, args))
        return SimpleNamespace(id=kwargs["job_id"])

    def scan(path, **kwargs):
        if path.startswith("/proc/"):
            path = os.readlink(path)  # The open file that is scanned.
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
    monkeypatch.setattr(dbmodule.Queue, "enqueue", enqueue)
    monkeypatch.setattr(
        Database,
        "_queued_in_redis",
        lambda db, group: {task.rq_id for task, _ in deliveries},
    )
    monkeypatch.setattr(tasks, "Database", lambda *args: db)
    monkeypatch.setenv("MQUERY_BACKEND", "fake://ursa")
    monkeypatch.setattr(
        tasks, "get_current_job", lambda: SimpleNamespace(origin=state.origin)
    )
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

    def run_one():
        task, args = deliveries.popleft()
        try:
            task(*args)
        except (RuntimeError, OSError):
            pass  # RQ records task exceptions while other deliveries run.

    def drain():
        while deliveries:
            run_one()

    def files(dataset, count):
        for index in range(count):
            path = tmp_path / f"{dataset}-{index}"
            path.write_bytes(b"candidate")
            datasets.setdefault(dataset, []).append(str(path))

    def steps(job_id):
        """The job's delivery rows, in the order they were reserved."""
        with db.session() as session:
            job = db.get_job(job_id)
            return session.exec(
                db._deliveries(job).order_by(JobDelivery.id)
            ).all()

    state.submit, state.run_one, state.drain, state.files, state.steps = (
        submit,
        run_one,
        drain,
        files,
        steps,
    )
    yield state
    db.engine.dispose()


def test_second_pop_error_leaves_job_incomplete(hunt):
    hunt.files("a", 51)
    hunt.fault = lambda n, result: (
        {"error": {"message": "iterator disappeared"}}
        if n == 2
        else {"result": result}
    )
    job_id = hunt.submit()
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert job.files_processed == 50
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
    assert len(response["matches"]) == 50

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
    assert hunt.scanned == hunt.datasets["a"][:50] + hunt.datasets["a"]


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
    assert (
        len(hunt.deliveries) == 2
    )  # Both pops can run before either acknowledges.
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


def test_overlapping_pop_ranges_leave_job_incomplete(hunt):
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
    assert (job.files_processed, job.files_in_progress) == (50, 0)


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


def test_worker_timeout_cannot_acknowledge(hunt, monkeypatch):
    from rq.timeouts import JobTimeoutException

    hunt.files("a", 1)

    def timed_out(path, **kwargs):
        raise JobTimeoutException("workhorse timed out")

    monkeypatch.setattr(
        tasks.yara, "compile", lambda **kw: SimpleNamespace(match=timed_out)
    )
    job_id = hunt.submit()
    hunt.run_one()
    task, args = hunt.deliveries.popleft()
    with pytest.raises(JobTimeoutException):
        task(*args)
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert (job.files_processed, job.files_errored) == (0, 1)


class LostWorker(BaseException):
    """Simulate a workhorse exit which bypasses normal exception handling."""


def claim_expiry():
    """A time by which a step claimed just now has run out."""
    return (
        int(time.time())
        + tasks.app_config.rq.job_timeout
        + dbmodule.CLAIM_MARGIN
        + 1
    )


@pytest.mark.parametrize(
    "phase", ["before pop", "mid scan", "before ack", "after ack"]
)
def test_watchdog_handles_lost_worker_at_batch_boundaries(
    hunt, monkeypatch, phase
):
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()
    task, args = hunt.deliveries.popleft()

    def lose_worker(*args, **kwargs):
        raise LostWorker

    acknowledge = hunt.db.acknowledge_batch

    def after_ack(*args, **kwargs):
        acknowledge(*args, **kwargs)
        raise LostWorker

    with monkeypatch.context() as overrides:
        if phase == "before pop":
            overrides.setattr(UrsaDb, "pop", lose_worker)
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
            task(*args)

    # The claim is still good: the worker could just be slow.
    hunt.db.watch_searches(int(time.time()) + dbmodule.HANDOFF_GRACE + 1)
    if phase != "after ack":
        assert hunt.db.get_job(job_id).status == JobStatus.processing
    hunt.db.watch_searches(claim_expiry())
    job = hunt.db.get_job(job_id)
    if phase == "after ack":
        assert (job.status, job.files_processed) == (JobStatus.processing, 1)
        hunt.drain()  # The empty dataset b.
    else:
        assert job.status.value == "incomplete"
        assert job.files_processed == 0
        assert hunt.db.get_job_matches(job_id).matches == []
        hunt.db.watch_searches(job.retry_at)
        hunt.db.watch_searches(
            job.retry_at
        )  # A second watchdog sees the new attempt.
        # Even if the old payload arrives after the retry begins, it can't pop.
        before = dict(hunt.pops)
        task(*args)
        assert dict(hunt.pops) == before
        hunt.drain()
    assert hunt.db.get_job(job_id).status == JobStatus.done
    assert len(hunt.db.get_job_matches(job_id).matches) == 1


def test_watchdog_waits_for_queued_deliveries(hunt):
    hunt.files("a", 2)
    job_id = hunt.submit()
    hunt.run_one()  # Select "a". Its batch waits behind other searches.

    before = [step.token for step in hunt.steps(job_id)]
    hunt.db.watch_searches(claim_expiry() * 2 - int(time.time()))
    assert hunt.db.get_job(job_id).status == JobStatus.processing
    assert [step.token for step in hunt.steps(job_id)] == before
    hunt.drain()
    assert hunt.db.get_job(job_id).status == JobStatus.done


def test_search_nobody_takes_is_given_up(hunt, monkeypatch):
    hunt.files("a", 2)
    monkeypatch.setenv("RQ_QUEUE_WAIT", "1000")
    tasks.app_config.rq.clear_cache()
    try:
        job_id = hunt.submit()
        hunt.db.watch_searches(int(time.time()) + 999)
        assert hunt.db.get_job(job_id).status == JobStatus.processing
        hunt.db.watch_searches(int(time.time()) + 1001)
        job = hunt.db.get_job(job_id)
        assert job.status.value == "incomplete"
        assert "No worker" in job.error
    finally:
        monkeypatch.delenv("RQ_QUEUE_WAIT")
        tasks.app_config.rq.clear_cache()


def test_redis_loss_requeues_the_reserved_steps(hunt):
    hunt.files("a", 2)
    job_id = hunt.submit()
    lost = list(hunt.deliveries)
    hunt.deliveries.clear()  # Redis restarts with an empty queue.
    hunt.files("added", 2)

    now = hunt.db.get_job(job_id).submitted
    hunt.db.watch_searches(now + dbmodule.HANDOFF_GRACE - 1)
    assert not hunt.deliveries  # Could still be on its way to the queue.
    hunt.db.watch_searches(now + dbmodule.HANDOFF_GRACE + 1)
    assert len(hunt.deliveries) == 1

    # The deliveries that were lost turn up after all: they are stale.
    for task, args in lost:
        task(*args)
    assert hunt.select_calls == []
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no) == (JobStatus.done, 1)
    assert hunt.select_calls == ["a", "b"]
    assert hunt.scanned == hunt.datasets["a"]


# A delivery is not a licence to run a step. RQ can hand the same one out
# twice, and the watchdog can replace one that only looked lost.


def test_replayed_batch_delivery_does_not_pop_again(hunt, monkeypatch):
    hunt.files("a", 51)
    job_id = hunt.submit()
    hunt.run_one()  # select a
    first, last = list(hunt.deliveries)
    execute_yara = tasks.Agent.execute_yara

    def scan_batch(agent, job, files, verdicts):
        if len(files) == 50:
            # RQ delivers the 50-file batch again while it is running.
            first[0](*first[1])
        return execute_yara(agent, job, files, verdicts)

    monkeypatch.setattr(tasks.Agent, "execute_yara", scan_batch)
    hunt.run_one()
    first[0](*first[1])  # And once more after it was acknowledged.
    assert sum(hunt.pops.values()) == 1
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.processing, 50)

    hunt.drain()  # The real one-file batch still finds its file.
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no) == (JobStatus.done, 1)
    assert hunt.scanned == hunt.datasets["a"]
    assert len(hunt.db.get_job_matches(job_id).matches) == 51


def test_replayed_select_delivery_does_not_query_again(hunt):
    hunt.files("a", 1)
    job_id = hunt.submit()
    task, args = hunt.deliveries[0]
    in_flight = []

    def replay(command):
        if not in_flight:
            in_flight.append(command)
            task(*args)  # The same select, delivered while this one runs.

    hunt.on_select = replay
    hunt.run_one()
    task(*args)  # And after it was recorded.
    assert hunt.select_calls == ["a"]
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no, job.total_files) == (
        JobStatus.done,
        1,
        1,
    )


def test_stray_delivery_cannot_fail_a_healthy_attempt(hunt):
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()
    token = hunt.steps(job_id)[-1].token
    # Not the holder of any claim, whatever it says went wrong.
    hunt.db.fail_attempt(job_id, token, "made up")
    hunt.db.fail_attempt(job_id, "mquery-nobody", "made up")
    assert hunt.db.get_job(job_id).status == JobStatus.processing
    hunt.drain()
    assert hunt.db.get_job(job_id).status == JobStatus.done


def test_lost_batch_is_requeued_next_to_a_queued_sibling(hunt):
    hunt.files("a", 101)
    job_id = hunt.submit()
    hunt.run_one()
    assert len(hunt.deliveries) == 3
    lost = hunt.deliveries[1]
    del hunt.deliveries[1]  # Its siblings are still queued.

    hunt.db.watch_searches(int(time.time()) + dbmodule.HANDOFF_GRACE + 1)
    assert len(hunt.deliveries) == 3
    assert lost[0].rq_id not in {step.token for step in hunt.steps(job_id)}
    lost[0](*lost[1])  # Fenced by its old id.
    assert not hunt.pops
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no) == (JobStatus.done, 1)
    assert sorted(hunt.scanned) == sorted(hunt.datasets["a"])


def test_step_between_queue_and_worker_is_left_alone(hunt, monkeypatch):
    """RQ moves a job out of the queue before the worker starts it. The
    watchdog must not take a step in that gap for a lost one, and if it
    does so anyway (the worker is slow to claim) nothing breaks."""
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()
    handed_off = hunt.deliveries.popleft()
    monkeypatch.setattr(
        Database, "_queued_in_redis", lambda db, group: {handed_off[0].rq_id}
    )
    hunt.db.watch_searches(claim_expiry())
    assert hunt.db.get_job(job_id).status == JobStatus.processing
    assert not hunt.deliveries
    handed_off[0](*handed_off[1])
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no) == (JobStatus.done, 1)


@pytest.mark.parametrize("winner", ["worker", "watchdog"])
def test_acknowledgement_races_claim_expiry(hunt, monkeypatch, winner):
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()
    acknowledge = hunt.db.acknowledge_batch
    results = []

    def racing(*args, **kwargs):
        if winner == "watchdog":
            hunt.db.watch_searches(claim_expiry())
        results.append(acknowledge(*args, **kwargs))
        if winner == "worker":
            hunt.db.watch_searches(claim_expiry())

    monkeypatch.setattr(hunt.db, "acknowledge_batch", racing)
    hunt.run_one()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    if winner == "worker":
        assert results == [True]
        assert (job.status, job.files_processed) == (JobStatus.done, 1)
    else:
        assert results == [False]
        assert job.status.value == "incomplete"
        assert job.files_processed == 0
        assert hunt.db.get_job_matches(job_id).matches == []


def test_at_most_a_window_of_batches_is_queued(hunt, monkeypatch):
    monkeypatch.setattr(dbmodule, "BATCH_WINDOW", 2)
    hunt.files("a", 201)
    job_id = hunt.submit()
    hunt.run_one()
    assert len(hunt.deliveries) == 2
    hunt.run_one()
    assert len(hunt.deliveries) == 2  # One done, the next one queued.
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.done, 201)
    assert hunt.scanned == hunt.datasets["a"]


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
    token = hunt.steps(job_id)[-1].token
    assert hunt.db.claim_delivery(job_id, token, "worker") is not None
    for filtered in (2, -1):
        with pytest.raises(RuntimeError, match="filtered"):
            hunt.db.acknowledge_batch(job_id, token, 0, 1, "x", [], filtered)
    job = hunt.db.get_job(job_id)
    assert (job.files_processed, job.files_filtered) == (0, 0)


# A commit whose answer is lost has still happened.


def lose_answer(real):
    def commit_then_disconnect(*args, **kwargs):
        real(*args, **kwargs)
        raise OperationalError("COMMIT", {}, Exception("connection lost"))

    return commit_then_disconnect


@pytest.mark.parametrize("step", ["record_select", "acknowledge_batch"])
def test_lost_commit_answer_does_not_spend_a_retry(hunt, monkeypatch, step):
    hunt.files("a", 51)
    job_id = hunt.submit()
    monkeypatch.setattr(tasks, "sleep", lambda seconds: None)
    with monkeypatch.context() as overrides:
        overrides.setattr(hunt.db, step, lose_answer(getattr(hunt.db, step)))
        hunt.run_one()  # select a
        if step == "acknowledge_batch":
            hunt.run_one()  # first batch
    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no) == (JobStatus.processing, 1)
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no) == (JobStatus.done, 1)
    assert hunt.scanned == hunt.datasets["a"]
    assert len(hunt.db.get_job_matches(job_id).matches) == 51


def test_database_error_without_a_record_ends_the_attempt(hunt, monkeypatch):
    hunt.files("a", 1)
    job_id = hunt.submit()
    monkeypatch.setattr(tasks, "sleep", lambda seconds: None)

    def no_commit(*args, **kwargs):
        raise OperationalError("COMMIT", {}, Exception("connection lost"))

    hunt.run_one()
    task, args = hunt.deliveries.popleft()
    with monkeypatch.context() as overrides:
        overrides.setattr(hunt.db, "acknowledge_batch", no_commit)
        with pytest.raises(OperationalError):
            task(*args)
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert job.files_processed == 0


# Datasets ursadb has set aside were not searched.


def test_quarantined_topology_cannot_be_pinned(hunt):
    hunt.quarantined = ["set.0badbad0.db.ursa"]
    hunt.datasets.clear()  # topology lists only the healthy ones: none.
    with pytest.raises(app.HTTPException) as exc:
        hunt.submit()
    assert exc.value.status_code == 503
    assert "set.0badbad0.db.ursa" in exc.value.detail
    assert not hunt.db.get_valid_jobs(None)
    assert not hunt.deliveries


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
    hunt.files("a", 1)
    job_id = hunt.submit()
    del hunt.datasets["a"]
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "missing or compacted" in job.error
    hunt.db.watch_searches(job.retry_at)
    hunt.drain()

    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert job.attempt_no == 2
    assert job.total_datasets == 2
    assert hunt.select_calls.count("a") == 2


def test_no_groups_cannot_submit_search(hunt, monkeypatch):
    monkeypatch.setattr(hunt.db, "get_active_agents", dict)
    with pytest.raises(app.HTTPException) as exc:
        hunt.submit()
    assert exc.value.status_code == 503
    assert not hunt.db.get_valid_jobs(None)
    assert not hunt.deliveries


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


def test_legacy_deliveries_are_rejected(hunt):
    job_id = hunt.submit()
    with pytest.raises(RuntimeError, match="lacks an attempt"):
        tasks.query_ursadb(job_id, "a", "{}")
    with pytest.raises(RuntimeError, match="lacks an attempt"):
        tasks.run_yara_batch(job_id, "iterator", 50)
    assert hunt.db.get_job(job_id).status == JobStatus.processing
    assert not hunt.select_calls and not hunt.pops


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


# The same against a real Redis and RQ's own worker, when
# MQUERY_TEST_REDIS_URL names a throwaway Redis (it gets flushed).


@pytest.fixture
def rq_hunt(hunt, monkeypatch):
    if not REDIS_URL:
        pytest.skip("needs Redis")
    from redis import Redis
    from rq import Queue, SimpleWorker

    redis = Redis.from_url(REDIS_URL)
    redis.flushdb()
    monkeypatch.setattr(dbmodule.Queue, "enqueue", REAL_ENQUEUE)
    monkeypatch.setattr(Database, "_queued_in_redis", REAL_QUEUED_IN_REDIS)
    hunt.db.redis = redis
    hunt.redis = redis
    hunt.queue = Queue("worker", connection=redis)
    hunt.work = lambda: SimpleWorker([hunt.queue], connection=redis).work(
        burst=True
    )
    yield hunt
    redis.flushdb()


def test_rq_worker_finishes_a_search(rq_hunt):
    rq_hunt.files("a", 51)
    rq_hunt.files("b", 2)
    job_id = rq_hunt.submit()
    rq_hunt.work()
    job = rq_hunt.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.done, 53)
    assert sorted(rq_hunt.scanned) == sorted(
        rq_hunt.datasets["a"] + rq_hunt.datasets["b"]
    )


def test_rq_delivery_repeated_in_the_queue_runs_once(rq_hunt):
    rq_hunt.files("a", 51)
    job_id = rq_hunt.submit()
    # Redis comes back with every delivery in the queue twice.
    for token in rq_hunt.queue.get_job_ids():
        rq_hunt.redis.rpush(rq_hunt.queue.key, token)
    seen = []
    enqueue = dbmodule.Queue.enqueue

    def twice(queue, task, *args, **kwargs):
        job = enqueue(queue, task, *args, **kwargs)
        rq_hunt.redis.rpush(queue.key, job.id)
        seen.append(job.id)
        return job

    dbmodule.Queue.enqueue = twice
    try:
        rq_hunt.work()
    finally:
        dbmodule.Queue.enqueue = enqueue
    job = rq_hunt.db.get_job(job_id)
    assert seen
    assert (job.status, job.attempt_no) == (JobStatus.done, 1)
    assert sum(rq_hunt.pops.values()) == 2
    assert rq_hunt.select_calls == ["a", "b"]
    assert rq_hunt.scanned == rq_hunt.datasets["a"]


@pytest.mark.parametrize("place", ["intermediate queue", "started registry"])
def test_rq_delivery_on_its_way_to_a_worker_is_not_lost(rq_hunt, place):
    from rq.registry import StartedJobRegistry

    rq_hunt.files("a", 1)
    job_id = rq_hunt.submit()
    (token,) = rq_hunt.queue.get_job_ids()
    # What RQ does when a worker takes a job: out of the queue first.
    rq_hunt.redis.lmove(
        rq_hunt.queue.key, rq_hunt.queue.intermediate_queue_key
    )
    if place == "started registry":
        rq_hunt.redis.lrem(rq_hunt.queue.intermediate_queue_key, 1, token)
        StartedJobRegistry(queue=rq_hunt.queue).add(
            rq_hunt.queue.fetch_job(token), 600
        )
    assert rq_hunt.queue.get_job_ids() == []

    rq_hunt.db.watch_searches(claim_expiry())
    assert [step.token for step in rq_hunt.steps(job_id)] == [token]
    assert rq_hunt.db.get_job(job_id).status == JobStatus.processing
    assert rq_hunt.queue.get_job_ids() == []


def test_rq_queue_lost_with_redis_is_rebuilt_from_postgres(rq_hunt):
    rq_hunt.files("a", 51)
    job_id = rq_hunt.submit()
    rq_hunt.redis.flushdb()
    rq_hunt.work()
    assert rq_hunt.db.get_job(job_id).status == JobStatus.processing

    rq_hunt.db.watch_searches(int(time.time()) + dbmodule.HANDOFF_GRACE + 1)
    rq_hunt.work()
    job = rq_hunt.db.get_job(job_id)
    assert (job.status, job.attempt_no) == (JobStatus.done, 1)
    assert rq_hunt.scanned == rq_hunt.datasets["a"]


def test_rq_redis_away_leaves_the_search_for_later(rq_hunt, monkeypatch):
    from redis import Redis

    rq_hunt.files("a", 1)
    working = rq_hunt.db.redis
    rq_hunt.db.redis = Redis(port=1, socket_connect_timeout=1)
    job_id = rq_hunt.submit()  # Admitted: Postgres has it. Nothing queued.
    rq_hunt.db.watch_searches(int(time.time()) + dbmodule.HANDOFF_GRACE + 1)
    assert rq_hunt.db.get_job(job_id).status == JobStatus.processing

    rq_hunt.db.redis = working
    rq_hunt.db.watch_searches(int(time.time()) + dbmodule.HANDOFF_GRACE + 1)
    rq_hunt.work()
    assert rq_hunt.db.get_job(job_id).status == JobStatus.done


# A claim has a deadline, and it is the database's clock that says when.


@pytest.mark.parametrize("step", ["select", "batch"])
def test_result_after_the_claim_ran_out_does_not_count(
    hunt, monkeypatch, step
):
    """Whether or not a watchdog happened to look in the meantime."""
    hunt.files("a", 1)
    job_id = hunt.submit()
    if step == "batch":
        hunt.run_one()
    late = tasks.app_config.rq.job_timeout + dbmodule.CLAIM_MARGIN + 2
    real = UrsaDb._UrsaDb__execute

    def slow(ursa, command, *args, **kwargs):
        reply = real(ursa, command, *args, **kwargs)
        hunt.clock_ahead = late  # The answer took that long.
        return reply

    monkeypatch.setattr(UrsaDb, "_UrsaDb__execute", slow)
    hunt.run_one()
    job = hunt.db.get_job(job_id)
    assert job.status.value == "incomplete"
    assert "claim ran out" in job.error
    assert (job.files_processed, job.total_files) == (
        0,
        1 if step == "batch" else 0,
    )
    assert hunt.db.get_job_matches(job_id).matches == []


def test_result_just_inside_the_claim_counts(hunt, monkeypatch):
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.run_one()
    hunt.clock_ahead = tasks.app_config.rq.job_timeout
    hunt.drain()
    assert hunt.db.get_job(job_id).status == JobStatus.done


def test_search_step_always_has_a_finite_timeout(hunt, monkeypatch):
    """RQ takes -1 for "no limit". A claim cannot be open-ended, so the
    step gets the same finite timeout in RQ and in its claim."""
    monkeypatch.setenv("RQ_JOB_TIMEOUT", "-1")
    tasks.app_config.rq.clear_cache()
    sent = []
    enqueue = dbmodule.Queue.enqueue

    def spy(queue, task, *args, **kwargs):
        sent.append(kwargs["job_timeout"])
        return enqueue(queue, task, *args, **kwargs)

    monkeypatch.setattr(dbmodule.Queue, "enqueue", spy)
    try:
        hunt.files("a", 1)
        job_id = hunt.submit()
        hunt.run_one()
        (select, batch) = hunt.steps(job_id)
        token = batch.token
        before = hunt.db.now()
        assert hunt.db.claim_delivery(job_id, token, "worker") is not None
        deadline = hunt.steps(job_id)[-1].deadline
    finally:
        monkeypatch.delenv("RQ_JOB_TIMEOUT")
        tasks.app_config.rq.clear_cache()
    assert set(sent) == {dbmodule.DEFAULT_STEP_TIMEOUT}
    expected = dbmodule.DEFAULT_STEP_TIMEOUT + dbmodule.CLAIM_MARGIN
    assert before + expected <= deadline <= before + expected + 2


# An iterator nobody reads is dropped by ursadb after a while.


def test_next_dataset_is_selected_only_when_this_one_is_covered(hunt):
    hunt.files("a", 101)
    hunt.files("b", 1)
    job_id = hunt.submit()
    hunt.run_one()
    assert hunt.select_calls == ["a"]
    while hunt.db.get_job(job_id).files_processed < 101:
        # Nothing of b is queued, let alone selected, while a has work.
        assert hunt.select_calls == ["a"]
        assert all(step.dataset_id == 1 for step in hunt.steps(job_id))
        hunt.run_one()
    assert hunt.select_calls == ["a"]
    hunt.run_one()
    assert hunt.select_calls == ["a", "b"]
    hunt.drain()
    job = hunt.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.done, 102)


def test_iterator_is_not_left_to_expire_behind_another_dataset(
    hunt, monkeypatch
):
    """A backend that drops an iterator nobody has read from while three
    other commands went by. With every select made up front, the second
    dataset's iterator is gone before its turn."""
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
    job_id = hunt.submit()
    # A select is quick and the batches before it in the queue are not,
    # so let a select that is queued always run first.
    while hunt.deliveries:
        for index, (deliver, _) in enumerate(hunt.deliveries):
            if "--1-" in deliver.rq_id:
                hunt.deliveries.rotate(-index)
                break
        hunt.run_one()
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


def test_claim_lasts_as_long_as_the_timeout_the_step_was_queued_with(
    hunt, monkeypatch
):
    """The web host and a worker can be set up with different
    rq.job_timeout. RQ stops the step after the one it was queued with,
    so that is the one its claim has to go by."""
    sent = []
    enqueue = dbmodule.Queue.enqueue

    def spy(queue, task, *args, **kwargs):
        sent.append(kwargs["job_timeout"])
        return enqueue(queue, task, *args, **kwargs)

    monkeypatch.setattr(dbmodule.Queue, "enqueue", spy)
    hunt.files("a", 1)
    monkeypatch.setenv("RQ_JOB_TIMEOUT", "2000")
    tasks.app_config.rq.clear_cache()
    try:
        job_id = hunt.submit()
        monkeypatch.setenv("RQ_JOB_TIMEOUT", "100")  # the worker's
        tasks.app_config.rq.clear_cache()
        (select_step,) = hunt.steps(job_id)
        before = hunt.db.now()
        claim = hunt.db.claim_delivery(job_id, select_step.token, "worker")
        assert claim is not None
        (select_step,) = hunt.steps(job_id)
    finally:
        monkeypatch.delenv("RQ_JOB_TIMEOUT")
        tasks.app_config.rq.clear_cache()
    assert sent == [2000]
    assert select_step.timeout == 2000
    expected = 2000 + dbmodule.CLAIM_MARGIN
    assert before + expected <= select_step.deadline <= before + expected + 2


def test_requeued_step_keeps_its_timeout(hunt, monkeypatch):
    sent = []
    enqueue = dbmodule.Queue.enqueue

    def spy(queue, task, *args, **kwargs):
        sent.append(kwargs["job_timeout"])
        return enqueue(queue, task, *args, **kwargs)

    monkeypatch.setattr(dbmodule.Queue, "enqueue", spy)
    hunt.files("a", 1)
    monkeypatch.setenv("RQ_JOB_TIMEOUT", "2000")
    tasks.app_config.rq.clear_cache()
    try:
        hunt.submit()
        hunt.deliveries.clear()
        monkeypatch.setenv("RQ_JOB_TIMEOUT", "100")  # the daemon's
        tasks.app_config.rq.clear_cache()
        hunt.db.watch_searches(hunt.db.now() + dbmodule.HANDOFF_GRACE)
    finally:
        monkeypatch.delenv("RQ_JOB_TIMEOUT")
        tasks.app_config.rq.clear_cache()
    assert sent == [2000, 2000]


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
