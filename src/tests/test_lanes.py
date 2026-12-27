"""Lanes, the cost guard and the shared sweep, on the same ursadb catalog and
real queue as test_completion."""

import os
import signal
import threading
from hashlib import sha256
from itertools import islice
from pathlib import Path
from types import SimpleNamespace

import pytest
import yara_x
from sqlmodel import Session, col, select, update

from .. import app, costestimate, lanes, sweep, tasks
from .. import db as dbmodule
from ..jobqueue import StepTimeout
from ..config import app_config
from ..lib import indexbackend, samples, yarax
from ..models.job import Job, JobStatus
from ..models.jobdataset import JobDelivery
from ..schema import QueryRequestSchema, RuleCheckSchema
from .test_completion import WORKER, hunt  # noqa: F401 (fixture)

MATCHING = 'rule r { strings: $a = "candidate" condition: $a }'


@pytest.fixture
def lane_hunt(hunt, monkeypatch):  # noqa: F811
    """The hunt fixture with lanes on. The cost guard sees every indexed
    file as 1 kB, and a query that names a literal of `hunt.thousandths`
    as reading that many thousandths of them. A literal of
    `hunt.candidates` selects only that many files."""
    monkeypatch.setenv("LANES_ENABLED", "true")
    # A sweep starts as soon as a search waits for one.
    monkeypatch.setenv("LANES_SWEEP_INTERVAL", "0")
    app_config.lanes.clear_cache()
    hunt.thousandths = {}
    hunt.candidates = {}

    def named(table, ir):
        found = None
        for literal, count in table.items():
            if literal.encode().hex() in ir:
                found = count
        return found

    def eligible_bytes(session, group, pin, pinned_ns, *args):
        if hunt.thousandths is None:
            return None
        return (pin.tail_watermark or 0) * 1000

    def candidate_bytes(session, group, generation, tail, ir, *args):
        share = (named(hunt.thousandths, ir) or 0) / 1000
        return int(share * tail * 1000)

    monkeypatch.setattr(lanes, "eligible_bytes", eligible_bytes)
    monkeypatch.setattr(indexbackend, "candidate_bytes", candidate_bytes)
    real_rows = indexbackend.candidate_rows

    def candidate_rows(session, group, generation, tail, ir, *args, **kw):
        rows = real_rows(session, group, generation, tail, ir, *args, **kw)
        count = named(hunt.candidates, ir)
        return rows if count is None else islice(rows, count)

    monkeypatch.setattr(indexbackend, "candidate_rows", candidate_rows)

    def submit(raw_yara="rule r { condition: true }", **kwargs):
        hunt.sync()
        data = QueryRequestSchema(
            method="query",
            raw_yara=raw_yara,
            force_slow_queries=True,
            **kwargs,
        )
        return app.query(data, app.User(None)).query_hash

    hunt.submit = submit

    def submit_rule(literal, **kwargs):
        rule = (
            f'rule r {{ strings: $a = "{literal}" $b = "candidate" '
            "condition: $a or $b }"
        )
        return hunt.submit(raw_yara=rule, **kwargs)

    hunt.submit_rule = submit_rule
    yield hunt
    app_config.lanes.clear_cache()


def big_files(state, dataset, count, size):
    for index in range(count):
        path = state.tmp / f"{dataset}-{index}"
        path.write_bytes(b"candidate".ljust(size, b"\0"))
        state.datasets.setdefault(dataset, []).append(str(path))


@pytest.fixture
def tmp(lane_hunt, tmp_path):
    lane_hunt.tmp = tmp_path
    return lane_hunt


def test_with_lanes_off_every_search_is_batch(hunt):  # noqa: F811
    hunt.files("a", 1)
    job = hunt.db.get_job(hunt.submit())
    assert (job.lane, job.byte_budget, job.lane_reason) == ("batch", 0, None)


@pytest.mark.parametrize(
    "hits, lane",
    [(0, "interactive"), (1, "batch"), (24, "batch"), (25, "sweep")],
)
def test_cost_guard_picks_the_lane_from_the_estimate(lane_hunt, hits, lane):
    # Thousandths of the indexed bytes: 1 is 0.1%, 25 are 2.5%.
    lane_hunt.files("a", 10)
    lane_hunt.thousandths["xyzw"] = hits
    job = lane_hunt.db.get_job(lane_hunt.submit_rule("xyzw"))
    assert job.lane == lane
    assert job.estimate["share"] == hits / 1000
    assert f"{hits / 1000:.4%} of the indexed bytes" in job.lane_reason
    # The index has 10 files of 1 kB each.
    corpus = 10 * 1000
    expected = {"interactive": corpus // 1000, "batch": corpus * 25 // 1000}
    assert job.byte_budget == expected.get(lane, 0)


def test_without_an_estimate_searches_go_to_the_batch_lane(lane_hunt):
    lane_hunt.files("a", 3)
    lane_hunt.thousandths = None
    job = lane_hunt.db.get_job(lane_hunt.submit_rule("xyzw"))
    assert (job.lane, job.byte_budget) == ("batch", 0)
    assert "unavailable" in job.lane_reason


def test_rule_without_index_plan_goes_to_the_sweep(lane_hunt):
    job = lane_hunt.db.get_job(lane_hunt.submit())  # condition: true
    assert job.lane == "sweep"
    assert "every file is a candidate" in job.lane_reason
    # It has nothing to do on its own: it waits for a sweep.
    assert job.status == JobStatus.processing
    assert lane_hunt.steps(job.id) == []


def test_interactive_steps_are_leased_before_queued_batch_steps(lane_hunt):
    lane_hunt.files("a", 200)
    # The narrow search has 3 candidates, the broad one all 200.
    lane_hunt.candidates["narrow"] = 3
    lane_hunt.thousandths["broad"] = 10
    broad = lane_hunt.submit_rule("broad")
    while lane_hunt.db.get_job(broad).total_files < 200:
        assert lane_hunt.run_one()  # selects of the broad search
    lane_hunt.thousandths["narrow"] = 0
    narrow = lane_hunt.submit_rule("narrow")
    assert lane_hunt.db.get_job(narrow).lane == "interactive"

    order = []
    while True:
        claim = lane_hunt.lease()
        if claim is None:
            break
        order.append(claim.job.id)
        lane_hunt.run(claim)
    # Every step of the narrow search ran before the broad search's
    # batches that were already waiting.
    assert set(order[: order.count(narrow)]) == {narrow}
    assert lane_hunt.db.get_job(narrow).status == JobStatus.done
    assert lane_hunt.db.get_job(broad).status == JobStatus.done


def test_a_reserved_worker_takes_interactive_steps_only(lane_hunt):
    lane_hunt.files("a", 20)
    lane_hunt.thousandths["broad"] = 10
    broad = lane_hunt.submit_rule("broad")
    assert lane_hunt.db.get_job(broad).lane == "batch"
    interactive = lanes.PRIORITY[lanes.INTERACTIVE]
    assert lane_hunt.db.lease(WORKER, interactive) is None
    assert lane_hunt.run_one()  # any worker takes it


def test_reserved_workers_leave_one_worker_for_every_lane(monkeypatch):
    monkeypatch.setenv("LANES_ENABLED", "true")
    monkeypatch.setenv("LANES_RESERVED_WORKERS", "2")
    app_config.lanes.clear_cache()
    assert [lanes.reserved_workers(n) for n in (1, 2, 3, 4)] == [0, 1, 2, 2]
    monkeypatch.delenv("LANES_RESERVED_WORKERS")
    app_config.lanes.clear_cache()
    assert [lanes.reserved_workers(n) for n in (1, 2, 3, 4, 5)] == [
        0,
        1,
        1,
        2,
        2,
    ]
    monkeypatch.setenv("LANES_ENABLED", "false")
    app_config.lanes.clear_cache()
    assert lanes.reserved_workers(4) == 0
    monkeypatch.undo()
    app_config.lanes.clear_cache()


def test_overrun_moves_an_interactive_search_to_batch(tmp, monkeypatch):
    # The interactive budget is 0.1% of 120 files x 1 kB (the estimate's
    # mean size): 120 bytes. The first batch of 50 scans 5 kB.
    monkeypatch.setenv("LANES_BATCH", "0.5")
    app_config.lanes.clear_cache()
    big_files(tmp, "a", 120, 100)
    tmp.thousandths["xyzw"] = 0
    job_id = tmp.submit_rule("xyzw")
    job = tmp.db.get_job(job_id)
    assert (job.lane, job.byte_budget) == ("interactive", 120)
    while tmp.db.get_job(job_id).bytes_scanned == 0:
        assert tmp.run_one()

    job = tmp.db.get_job(job_id)
    assert job.lane == "batch"
    assert job.byte_budget == 120 * 1000 // 2
    assert "more than the interactive lane's budget" in job.lane_reason
    left = tmp.steps(job_id, "queued")
    assert left and {step.lane for step in left} == {1}

    tmp.drain()
    job = tmp.db.get_job(job_id)
    assert (job.status, job.lane, job.files_processed) == (
        JobStatus.done,
        "batch",
        120,
    )
    assert job.bytes_scanned == 120 * 100


def test_overrun_in_batch_goes_to_the_sweep_and_the_preview_never_completes(
    tmp,
):
    big_files(tmp, "a", 120, 1000)
    tmp.thousandths["xyzw"] = 10  # 1%: batch, 3,000 bytes of budget
    job_id = tmp.submit_rule("xyzw")
    assert tmp.db.get_job(job_id).lane == "batch"
    tmp.drain()

    # It ran past its budget after one batch and every step it had left
    # was dropped. What it found so far is there, as a preview: the
    # search is not done although nothing is left to run.
    job = tmp.db.get_job(job_id)
    assert (job.status, job.lane, job.sweep_id) == (
        JobStatus.processing,
        "sweep",
        None,
    )
    assert tmp.steps(job_id, "queued") == []
    page = tmp.db.get_job_matches(job_id)
    assert page.job.status != JobStatus.done and len(page.matches) == 50

    # The sweep starts on the next round of the watchdog and finishes it.
    tmp.db.watch_searches(tmp.db.now())
    job = tmp.db.get_job(job_id)
    assert job.sweep_id is not None and job.files_matched == 0
    tmp.drain()
    job = tmp.db.get_job(job_id)
    assert (job.status, job.files_processed, job.files_matched) == (
        JobStatus.done,
        120,
        120,
    )
    page = tmp.db.get_job_matches(job_id)
    assert {tuple(m["matches"]) for m in page.matches} == {("r",)}


def test_a_sweep_waits_until_it_is_worth_a_full_read(lane_hunt, monkeypatch):
    lane_hunt.files("a", 3)
    monkeypatch.setenv("LANES_SWEEP_INTERVAL", "3600")
    app_config.lanes.clear_cache()
    lane_hunt.thousandths["xyzw"] = 300  # 30% of the index
    first = lane_hunt.submit_rule("xyzw")
    assert lane_hunt.db.get_job(first).lane == "sweep"
    now = lane_hunt.db.now()
    lane_hunt.db.watch_searches(now)
    assert lane_hunt.db.get_job(first).sweep_id is None
    # It waited the interval: a sweep reads everything for it alone.
    lane_hunt.db.watch_searches(now + 3601)
    lane_hunt.drain()
    assert lane_hunt.db.get_job(first).status == JobStatus.done
    # Two that would together read the whole index start one at once.
    lane_hunt.thousandths["abcd"] = 600
    pair = [lane_hunt.submit_rule("abcd") for _ in range(2)]
    lane_hunt.db.watch_searches(lane_hunt.db.now())
    assert all(lane_hunt.db.get_job(job).sweep_id for job in pair)


def test_one_sweep_scans_for_all_waiting_searches(tmp):
    from ..huntcertificate import verify

    lane_hunt = tmp
    lane_hunt.files("a", 30)
    big_files(lane_hunt, "b", 30, 100)
    jobs = {
        "all": "rule s { condition: true }",
        "none": "rule s { condition: false }",
        "some": "rule s { condition: uint8(50) >= 0 }",
    }
    ids = {key: lane_hunt.submit(raw_yara=rule) for key, rule in jobs.items()}
    lane_hunt.db.watch_searches(lane_hunt.db.now())
    sweeps = {lane_hunt.db.get_job(i).sweep_id for i in ids.values()}
    assert len(sweeps) == 1 and None not in sweeps
    lane_hunt.drain()

    # Each file was read once for the three of them.
    assert lane_hunt.scanned == []  # no search scanned on its own
    for key, expected in (("all", 60), ("none", 0), ("some", 30)):
        job = lane_hunt.db.get_job(ids[key])
        assert (job.status, job.total_files, job.files_matched) == (
            JobStatus.done,
            60,
            expected,
        )
        accounting = lane_hunt.db.get_job_detail(ids[key]).accounting
        assert accounting.candidates == accounting.files_scanned == 60
        assert accounting.bytes_scanned == 30 * (len(b"candidate") + 100)
        assert accounting.scan_cpu_seconds > 0
        certificate = lane_hunt.db.get_job_detail(ids[key]).certificate
        assert certificate is not None
        assert certificate["candidate_count"] == 60
        assert certificate["outcome_counts"]["match"] == expected
        with lane_hunt.db.session() as session:
            assert verify(session, ids[key])
    # The sweep itself is not listed as a search.
    listed = {job.id for job in lane_hunt.db.get_valid_jobs(None)}
    assert listed == set(ids.values())


def test_slow_searches_share_a_sweep_of_their_own(lane_hunt, monkeypatch):
    monkeypatch.setenv("LANES_SWEEP_SAMPLES", "sample")
    monkeypatch.setenv("LANES_SWEEP_MAX_RULES", "2")
    app_config.lanes.clear_cache()
    lane_hunt.files("a", 5)
    # Rules, CPU s/GB per rule (budget 0.5) and files matched. "big" has
    # more rules than the cap and "untimed" could not be timed.
    cases = {
        "fast": ("rule fast { condition: true }", 0.05, 5),
        "slow": ("rule slow { condition: not false }", 0.9, 5),
        "slow2": ("rule slow2 { condition: false }", float("inf"), 0),
        "big": (
            "rule a { condition: false } rule b { condition: false }\n"
            "rule c { condition: true }",
            0.0,
            5,
        ),
        "untimed": ("rule untimed { condition: false }", None, 0),
    }
    timed = []

    def measure(source, sample, *args):
        assert sample == [("sample", "sample", False)]
        timed.append(source)
        return "sample-1", next(c[1] for c in cases.values() if c[0] == source)

    monkeypatch.setattr(yarax, "measure_isolated", measure)
    ids = {
        key: lane_hunt.submit(raw_yara=case[0]) for key, case in cases.items()
    }
    # Not before the rules are timed.
    lane_hunt.db.watch_searches(lane_hunt.db.now())
    assert all(lane_hunt.db.get_job(i).sweep_id is None for i in ids.values())
    lane_hunt.db.measure_sweeps()
    for _ in range(3):
        lane_hunt.db.watch_searches(lane_hunt.db.now())
        lane_hunt.drain()
    jobs = {key: lane_hunt.db.get_job(i) for key, i in ids.items()}
    sweeps = {key: job.sweep_id for key, job in jobs.items()}
    assert sweeps["fast"] == sweeps["untimed"]
    assert sweeps["slow"] == sweeps["slow2"]
    assert len({sweeps["fast"], sweeps["slow"], sweeps["big"]}) == 3
    for key, job in jobs.items():
        assert job.status == JobStatus.done and job.files_errored == 0
        assert (job.files_processed, job.files_matched) == (5, cases[key][2])
        slow = key in ("slow", "slow2", "big")
        assert (job.lane_reason == lanes.SLOW_REASON) == slow
    # The same rules again are not timed again.
    lane_hunt.submit(raw_yara=cases["slow"][0], full_run=True)
    lane_hunt.db.measure_sweeps()
    assert len(timed) == len(cases)


def test_a_slow_sweep_waits_like_any_other(monkeypatch):
    monkeypatch.setenv("LANES_SWEEP_SAMPLES", "sample")
    monkeypatch.setenv("LANES_SWEEP_INTERVAL", "100")
    app_config.lanes.clear_cache()
    fast, slow, untimed = (
        SimpleNamespace(sweep_sample=sample, sweep_cost=cost)
        for sample, cost in (("", None), ("", 1.0), (None, None))
    )
    jobs = [
        Job(internal_id=i, raw_yara=MATCHING, estimate={"share": share})
        for i, share in enumerate((0.1, 0.1, 1, 0.95), 1)
    ]
    for job in jobs:
        job.last_progress = 100
    waiting = list(zip(jobs[:3], (slow, fast, untimed), strict=True))

    def pick(now):
        members, is_slow = lanes.sweep_members(waiting, now)
        return [job.internal_id for job in members], is_slow

    try:
        assert pick(150) == ([], False)
        waiting.append((jobs[3], fast))
        assert pick(150) == ([2, 4], False)
        # Both are ready: the one with the oldest search goes first.
        assert pick(200) == ([1], True)
    finally:
        app_config.lanes.clear_cache()


def test_rules_are_timed_on_the_sample_content(tmp_path):
    raw, stored = tmp_path / "raw", tmp_path / "stored"
    raw.write_bytes(b"candidate" * 4096)
    stored.write_bytes(samples.encode(b"candidate" * 4096))
    missing = (str(tmp_path / "missing"), "missing", False)

    def measure(*sample):
        return yarax.measure_isolated(MATCHING, list(sample), timeout=60)

    fingerprint, cost = measure((str(raw), "x", False), missing)
    assert fingerprint and cost is not None and cost >= 0
    # The catalog says which file is stored, whatever its name.
    assert measure((str(stored), "x", True))[0] == fingerprint
    raw.write_bytes(b"changed")
    assert measure((str(raw), "x", False))[0] != fingerprint
    assert measure(missing) == ("", None)


def test_a_lone_member_is_not_scanned_again_after_a_timeout():
    member = sweep.Member(1, "a", MATCHING)
    scanner = sweep.SharedScanner([member], yarax.Options(), 5)
    timeout = yarax.Outcome(yarax.TIMEOUT, "timeout")
    scanner.together = SimpleNamespace(scan=lambda *_: timeout)
    assert scanner.scan(b"candidate", {}) == {1: timeout}
    assert scanner.alone == {}


def test_a_member_that_times_out_ends_incomplete_the_others_done(
    tmp, monkeypatch
):
    # The slow file takes two timeouts (the shared scan, then the slow
    # search alone), longer than a lease: the worker's heartbeat has to
    # keep going meanwhile.
    monkeypatch.setenv("YARAX_SCAN_TIMEOUT", "4")
    monkeypatch.setenv("QUEUE_LEASE", "3")
    app_config.yarax.clear_cache()
    app_config.queue.clear_cache()
    big_files(tmp, "a", 1, 200_000)
    big_files(tmp, "b", 2, 100)
    slow = tmp.submit(
        raw_yara="rule slow { condition: for all i in (0..filesize) : "
        "(for all j in (0..filesize) : (uint8(i) != 0xFF or "
        "uint8(j) != 0xFE)) }"
    )
    fast = tmp.submit(raw_yara="rule fast { condition: true }")
    try:
        tmp.db.watch_searches(tmp.db.now())
        tmp.drain()
    finally:
        app_config.yarax.clear_cache()
        app_config.queue.clear_cache()
    slow_job, fast_job = tmp.db.get_job(slow), tmp.db.get_job(fast)
    assert (fast_job.status, fast_job.files_matched) == (JobStatus.done, 3)
    assert slow_job.status == JobStatus.incomplete
    assert slow_job.files_errored == 1
    assert "no verdict" in slow_job.error
    # The sweep's batches say which file it was, and for which search.
    with tmp.db.session() as session:
        rows = session.exec(
            select(JobDelivery).where(JobDelivery.job_id == slow_job.sweep_id)
        ).all()
    listed = [entry for row in rows for entry in row.exceptions or []]
    assert listed == [[tmp.datasets["a"][0], "timeout:engine", slow]]


@pytest.mark.parametrize("change", ["unlinked", "replaced"])
def test_a_sweep_match_keeps_the_hash_of_the_bytes_it_scanned(
    tmp, monkeypatch, change
):
    big_files(tmp, "a", 1, 10)
    path = tmp.datasets["a"][0]
    scanned = sha256(Path(path).read_bytes()).hexdigest()
    job_id = tmp.submit()
    real = sweep.scan_files

    def then_change(*args, **kwargs):
        # The file changes after the engine scanned it, before the worker
        # records the match.
        for name, entry in real(*args, **kwargs):
            if change == "unlinked":
                os.unlink(name)
            else:
                Path(name).write_bytes(b"candidate, but other bytes")
            yield name, entry

    monkeypatch.setattr(sweep, "scan_files", then_change)
    tmp.db.watch_searches(tmp.db.now())
    tmp.drain()
    job = tmp.db.get_job(job_id)
    assert job.sweep_id is not None
    assert (job.status, job.files_matched) == (JobStatus.done, 1)
    [match] = tmp.db.get_job_matches(job_id).matches
    assert match["meta"]["sha256"]["display_text"] == scanned


@pytest.mark.parametrize("ending", ["cancelled", "failed"])
def test_a_sweep_that_ends_early_puts_its_searches_back_in_line(
    lane_hunt, ending
):
    lane_hunt.files("a", 3)
    job_id = lane_hunt.submit()
    lane_hunt.db.watch_searches(lane_hunt.db.now())
    sweep_id = lane_hunt.db.get_job(job_id).sweep_id
    with lane_hunt.db.session() as session:
        sweep_job = session.get(Job, sweep_id)
        assert sweep_job is not None and sweep_job.shared_sweep
        if ending == "failed":
            lane_hunt.db._mark_incomplete(
                session, sweep_job, "broken", lane_hunt.db.now(), False
            )
            session.commit()
        sweep_public_id = sweep_job.id
    if ending == "cancelled":
        lane_hunt.db.cancel_job(sweep_public_id)
    job = lane_hunt.db.get_job(job_id)
    # A failed sweep costs its searches an attempt, a cancelled one not.
    assert (job.status, job.sweep_id, job.attempt_no) == (
        JobStatus.processing,
        None,
        2 if ending == "failed" else 1,
    )
    lane_hunt.db.watch_searches(lane_hunt.db.now())
    lane_hunt.drain()
    assert lane_hunt.db.get_job(job_id).status == JobStatus.done


def test_a_sweep_with_errored_files_still_ends(lane_hunt):
    lane_hunt.files("a", 3)
    job_id = lane_hunt.submit()
    lane_hunt.db.watch_searches(lane_hunt.db.now())
    sweep_id = lane_hunt.db.get_job(job_id).sweep_id
    with lane_hunt.db.session() as session:
        session.exec(
            update(Job)
            .where(Job.internal_id == sweep_id)
            .values(files_errored=1)
        )
        session.commit()
    lane_hunt.drain()
    with lane_hunt.db.session() as session:
        assert session.get(Job, sweep_id).status == JobStatus.done
    job = lane_hunt.db.get_job(job_id)
    assert (job.status, job.files_errored) == (JobStatus.incomplete, 1)


@pytest.mark.parametrize("member_errors", [0, 1, 2])
def test_sweep_close_counts_shared_errors(monkeypatch, member_errors):
    db = dbmodule.Database()
    sweep_job = Job(status=JobStatus.done, files_errored=1)
    member = Job(status=JobStatus.processing, files_errored=member_errors)
    monkeypatch.setattr(db, "_members", lambda session, sweep: [member])
    with Session() as session:
        db._close_sweep(session, sweep_job, 123)
    assert member.status == JobStatus.incomplete
    assert member.files_errored == max(1, member_errors)
    assert member.finished == 123


def test_sweep_without_searches_left_stops(lane_hunt):
    lane_hunt.files("a", 3)
    job_id = lane_hunt.submit()
    lane_hunt.db.watch_searches(lane_hunt.db.now())
    lane_hunt.db.cancel_job(job_id)
    lane_hunt.drain()
    with lane_hunt.db.session() as session:
        sweeps = session.exec(select(Job).where(Job.shared_sweep)).all()
        assert [s.status for s in sweeps] == [JobStatus.cancelled]
        assert not session.exec(
            select(JobDelivery).where(JobDelivery.state == "queued")
        ).all()


# The shared scan itself, without the queue: for every file and member,
# the same outcome as a scan for that member alone.

SOURCES = {
    1: 'rule a { strings: $x = "abc" condition: $x }',
    # A global rule only gates the rules of its own search.
    2: "global rule small { condition: filesize < 100 } "
    'rule a { strings: $x = "abc" condition: $x }',
    # Private rules are never reported.
    3: 'private rule p { strings: $x = "abc" condition: $x } '
    "rule b { condition: p }",
    # Externals come from the file name.
    4: 'rule e { condition: filename == "x.bin" }',
    # Slow on big files only: a timeout there, a verdict elsewhere.
    5: "rule slow { condition: for all i in (0..filesize) : "
    "(for all j in (0..filesize) : (uint8(i) != 0xFF or uint8(j) != 0xFE)) }",
    # The same rule names as another search, without any clash.
    6: 'rule a { strings: $x = "zzz" condition: $x }',
}
FILES = {
    "x.bin": b"abc",
    "y.bin": b"abc".ljust(500, b"\0"),
    "z.bin": b"zzz abc",
    "big.bin": b"abc".ljust(150_000, b"a"),
}


def test_shared_scan_equals_a_scan_for_each_search_alone():
    options = yarax.Options(externals=("filename",))
    members = [
        sweep.Member(key, f"J{key}", source) for key, source in SOURCES.items()
    ]
    shared = sweep.SharedScanner(members, options, timeout=1)
    kinds = set()
    for name, data in FILES.items():
        externals = yarax.externals_for(name, options)
        together = shared.scan(data, externals)
        for member in members:
            alone = yarax.FileScanner(
                yarax.compile_rules(member.raw_yara, options).rules,
                options,
                timeout=1,
            ).scan(data, externals)
            got = together[member.internal_id]
            assert (got.kind, got.rules, got.context, got.size) == (
                alone.kind,
                alone.rules,
                alone.context,
                alone.size,
            ), (name, member.internal_id)
            kinds.add(got.kind)
    assert kinds == {yarax.MATCH, yarax.NO_MATCH, yarax.TIMEOUT}


def test_shared_scan_reports_a_rule_it_cannot_compile_for_that_search():
    members = [
        sweep.Member(1, "search-1", "rule a { condition: true }"),
        sweep.Member(2, "search-2", "rule b { condition: nope }"),
    ]
    out = sweep.SharedScanner(members, yarax.Options(), timeout=5).scan(
        b"x", {}
    )
    assert out[1].kind == yarax.MATCH and out[1].rules == ("a",)
    assert out[2].kind == yarax.ERROR


def test_lane_for_boundaries():
    assert lanes.lane_for(0.0) == "interactive"
    assert lanes.lane_for(0.000999) == "interactive"
    assert lanes.lane_for(0.001) == "batch"
    assert lanes.lane_for(0.0249) == "batch"
    assert lanes.lane_for(0.025) == "sweep"
    assert lanes.budget("sweep", 10**9) == 0
    assert lanes.budget("batch", None) == 0


def test_scan_bytes_are_counted_per_batch(hunt, tmp_path):  # noqa: F811
    for index in range(3):
        path = tmp_path / f"s{index}"
        path.write_bytes(b"x" * (index + 1) * 10)
        hunt.datasets["a"].append(str(path))
    job_id = hunt.submit()
    hunt.drain()
    assert hunt.db.get_job(job_id).bytes_scanned == 60


def test_yara_x_names_rules_with_namespaces_on_request():
    compiler = yara_x.Compiler()
    compiler.new_namespace("n1")
    compiler.add_source('rule a { strings: $x = "q" condition: $x }')
    scanner = yarax.FileScanner(compiler.build(), namespaced=True)
    outcome = scanner.scan(b"q")
    assert outcome.rules == ("n1:a",)
    assert list(outcome.context or {}) == ["n1:a"]


# A rule that times out on any file of more than a few kilobytes.
SLOW = (
    "rule slow { condition: for all i in (0..filesize) : "
    "(for all j in (0..filesize) : (uint8(i) != 0xFF or uint8(j) != 0xFE)) }"
)


def run_all(state, *errors):
    """Lease and run steps until none is left, as workers would, letting
    `errors` through as a worker would survive them."""
    while True:
        claim = state.lease()
        if claim is None:
            return
        try:
            tasks.run_claim(state.db, WORKER, claim)
        except errors:
            pass


def test_engine_starts_again_after_its_process_dies():
    engine = sweep.Engine()
    engine.load(("k",), [sweep.Member(1, "s1", "rule a { condition: true }")])
    assert engine.scan(b"x", {})[1].kind == yarax.MATCH
    engine.process.kill()
    engine.process.join()
    assert engine.scan(b"x", {})[1].kind == yarax.MATCH
    engine.stop()


def test_a_dead_engine_costs_one_file_not_the_sweep(tmp, monkeypatch):
    big_files(tmp, "a", 3, 100)
    job_id = tmp.submit(raw_yara="rule fast { condition: true }")
    real = sweep.Engine.scan_many
    calls = []

    def scan_many(self, requests):
        calls.append(1)
        if len(calls) == 1:
            self._start()
            process, send = self.process, self.conn.send

            class Dying:
                def send(self, request):
                    # Hold the child before it can read the request, so
                    # it can't answer before the kill lands.
                    os.kill(process.pid, signal.SIGSTOP)
                    send(request)
                    process.kill()  # the out-of-memory killer, say
                    process.join()

                def __getattr__(self, name):
                    return getattr(conn, name)

            conn, self.conn = self.conn, Dying()
        return real(self, requests)

    monkeypatch.setattr(sweep.Engine, "scan_many", scan_many)
    tmp.db.watch_searches(tmp.db.now())
    run_all(tmp)
    with tmp.db.session() as session:
        shared = session.exec(select(Job).where(Job.shared_sweep)).one()
        assert (shared.status, shared.attempt_no) == (JobStatus.done, 1)
    job = tmp.db.get_job(job_id)
    assert (job.status, job.files_errored) == (JobStatus.incomplete, 1)


def test_an_interrupted_scan_never_answers_for_the_next_file(monkeypatch):
    monkeypatch.setenv("YARAX_SCAN_TIMEOUT", "1")
    app_config.yarax.clear_cache()
    engine = sweep.Engine()
    searches = [
        sweep.Member(1, "s1", SLOW),
        sweep.Member(2, "s2", 'rule z { strings: $a = "zzz" condition: $a }'),
    ]
    engine.load(("k",), searches)

    class Interrupted(Exception):
        pass

    def interrupt(*_):
        raise Interrupted()

    engine.scan(b"warm up", {})
    previous = signal.signal(signal.SIGALRM, interrupt)
    signal.setitimer(signal.ITIMER_REAL, 0.3)
    try:
        # A step timeout lands while the worker waits for a slow file.
        with pytest.raises(Interrupted):
            engine.scan(b"zzz".ljust(150_000, b"a"), {})
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        app_config.yarax.clear_cache()
    engine.load(("k",), searches)
    assert engine.scan(b"nothing here", {})[2].kind == yarax.NO_MATCH
    engine.stop()


def test_a_lost_step_does_not_shift_verdicts_onto_other_files(
    tmp, monkeypatch
):
    for index in range(3):
        path = tmp.tmp / f"f{index}"
        path.write_bytes(b"zzz" if index == 0 else b"clean")
        tmp.datasets["a"].append(str(path))
    monkeypatch.setattr(sweep, "_engine", sweep.Engine())
    job_id = tmp.submit(raw_yara="rule z { condition: uint8(0) == 0x7a }")
    tmp.db.watch_searches(tmp.db.now())
    real = sweep.Engine.scan_many
    calls = []

    class Expiring:
        """The worker asked, its lease ran out, and the step timeout
        landed while it waited for the reply."""

        def __init__(self, conn):
            self.conn = conn

        def send(self, request):
            self.conn.send(request)

        def poll(self, timeout):
            tmp.db.watch_searches(tmp.lease_expiry())
            raise StepTimeout("ran past its timeout")

    def scan_many(self, requests):
        calls.append(1)
        if len(calls) == 1:
            self._start()
            self.conn = Expiring(self.conn)
        return real(self, requests)

    monkeypatch.setattr(sweep.Engine, "scan_many", scan_many)
    run_all(tmp, StepTimeout)
    sweep._engine.stop()
    job = tmp.db.get_job(job_id)
    files = sorted(
        os.path.basename(m["file"])
        for m in tmp.db.get_job_matches(job_id).matches
    )
    assert (job.status, files) == (JobStatus.done, ["f0"])


def test_a_slow_rule_leaves_the_sweep_without_failing_it(tmp, monkeypatch):
    monkeypatch.setenv("YARAX_SCAN_TIMEOUT", "2")
    monkeypatch.setenv("QUEUE_JOB_TIMEOUT", "5")
    app_config.yarax.clear_cache()
    app_config.queue.clear_cache()
    try:
        big_files(tmp, "a", 5, 200_000)
        slow = tmp.submit(raw_yara=SLOW)
        fast = tmp.submit(raw_yara="rule fast { condition: true }")
        tmp.db.watch_searches(tmp.db.now())
        run_all(tmp)
    finally:
        app_config.yarax.clear_cache()
        app_config.queue.clear_cache()
    assert tmp.db.get_job(fast).status == JobStatus.done
    slow_job = tmp.db.get_job(slow)
    assert slow_job.status == JobStatus.incomplete
    assert "taken out of the sweep" in slow_job.error


def slow_and_fast(tmp, monkeypatch, files, slow_rules, scan_timeout="2"):
    """Sweep `files` for `slow_rules` copies of SLOW and a fast rule, with
    a step timeout shorter than one file can take. The fast search and
    each sweep that ran."""
    monkeypatch.setenv("YARAX_SCAN_TIMEOUT", scan_timeout)
    monkeypatch.setenv("QUEUE_JOB_TIMEOUT", "5")
    app_config.yarax.clear_cache()
    app_config.queue.clear_cache()
    try:
        for dataset, count in files.items():
            big_files(tmp, dataset, count, 200_000)
        slow = [
            tmp.submit(raw_yara=SLOW.replace("slow", f"slow{index}"))
            for index in range(slow_rules)
        ]
        fast = tmp.submit(raw_yara="rule fast { condition: true }")
        tmp.db.watch_searches(tmp.db.now())
        run_all(tmp)
    finally:
        app_config.yarax.clear_cache()
        app_config.queue.clear_cache()
    with tmp.db.session() as session:
        sweeps = session.exec(select(Job).where(Job.shared_sweep)).all()
    return tmp.db.get_job(fast), [tmp.db.get_job(s) for s in slow], sweeps


def test_slow_rules_together_do_not_fail_the_sweep(tmp, monkeypatch):
    fast, slow, sweeps = slow_and_fast(tmp, monkeypatch, {"a": 4}, 2)
    assert [(s.status, s.attempt_no) for s in sweeps] == [(JobStatus.done, 1)]
    assert fast.status == JobStatus.done
    assert all("taken out of the sweep" in job.error for job in slow)


def test_a_slow_file_alone_does_not_fail_the_sweep(tmp, monkeypatch):
    fast, slow, sweeps = slow_and_fast(tmp, monkeypatch, {"a": 1}, 2)
    assert [(s.status, s.attempt_no) for s in sweeps] == [(JobStatus.done, 1)]
    assert fast.status == JobStatus.done
    assert all(job.files_errored == 1 for job in slow)


def test_timeouts_count_over_the_whole_sweep(tmp, monkeypatch):
    # Two slow files in each of two batches.
    fast, slow, _ = slow_and_fast(
        tmp, monkeypatch, {"a": 2, "b": 2}, 1, scan_timeout="1"
    )
    assert fast.status == JobStatus.done
    assert "taken out of the sweep" in slow[0].error
    # Each search keeps its own timeouts; the sweep's work is shared.
    fast_work = tmp.db.get_job_detail(fast.id).accounting
    slow_work = tmp.db.get_job_detail(slow[0].id).accounting
    assert fast_work.timeouts == 0 < slow_work.timeouts
    assert fast_work.files_scanned == slow_work.files_scanned


def test_a_search_in_the_sweep_keeps_its_match_limit(tmp, monkeypatch):
    monkeypatch.setenv("MQUERY_MATCH_LIMIT", "10")
    app_config.mquery.clear_cache()
    try:
        big_files(tmp, "a", 60, 10)
        job_id = tmp.submit(raw_yara="rule everything { condition: true }")
        tmp.db.watch_searches(tmp.db.now())
        tmp.drain()
    finally:
        app_config.mquery.clear_cache()
    job = tmp.db.get_job(job_id)
    assert job.status == JobStatus.incomplete
    assert "limit of 10 matches" in job.error
    # The batch that crossed the limit still delivers what fits under it.
    assert job.files_matched == 10
    assert len(tmp.db.get_job_matches(job_id).matches) == 10


def test_a_member_taken_out_keeps_the_matches_of_that_batch(tmp, monkeypatch):
    """A batch in which a search both matches files and reaches its
    timeout limit still delivers those matches, and the files it timed
    out on count as having no verdict."""
    big_files(tmp, "a", 60, 10)
    slow = tmp.submit(raw_yara="rule slow { condition: true }")
    fast = tmp.submit(raw_yara="rule fast { condition: true }")
    real = tmp.db.acknowledge_batch
    found = {}

    def acknowledge_batch(*args, fan_out=None, **kwargs):
        if fan_out:
            for member, (matches, errored, timeouts) in list(fan_out.items()):
                if tmp.db.get_job(slow).internal_id == member and not found:
                    # Its last files timed out, the others matched.
                    cut = lanes.SWEEP_TIMEOUTS
                    matches = matches[:-cut]
                    fan_out[member] = (matches, errored + cut, timeouts + cut)
                    found["matches"] = len(matches)
        return real(*args, fan_out=fan_out, **kwargs)

    monkeypatch.setattr(tmp.db, "acknowledge_batch", acknowledge_batch)
    tmp.db.watch_searches(tmp.db.now())
    tmp.drain()
    job = tmp.db.get_job(slow)
    assert job.status == JobStatus.incomplete
    assert "taken out of the sweep" in job.error
    assert found["matches"] > 0
    assert job.files_matched == found["matches"]
    assert len(tmp.db.get_job_matches(slow).matches) == found["matches"]
    assert job.files_errored == lanes.SWEEP_TIMEOUTS
    assert tmp.db.get_job(fast).files_matched == 60


@pytest.mark.parametrize("files_limit, yara_limit", [(5, None), (0, "10")])
def test_a_search_with_a_scan_limit_stays_out_of_the_sweep(
    tmp, monkeypatch, files_limit, yara_limit
):
    if yara_limit:
        monkeypatch.setenv("MQUERY_YARA_LIMIT", yara_limit)
    app_config.mquery.clear_cache()
    try:
        big_files(tmp, "a", 60, 10)
        job_id = tmp.submit(
            raw_yara="rule everything { condition: true }",
            files_limit=files_limit,
        )
    finally:
        app_config.mquery.clear_cache()
    job = tmp.db.get_job(job_id)
    assert job.lane == "batch" and "YARA scan limit" in job.lane_reason


def test_a_search_that_scanned_its_last_file_is_not_demoted(tmp):
    big_files(tmp, "a", 40, 1000)
    tmp.thousandths["xyzw"] = 10  # 1%: batch, with a budget of 1,000 bytes
    job_id = tmp.submit_rule("xyzw")
    assert tmp.db.get_job(job_id).lane == "batch"
    tmp.drain()
    job = tmp.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.done, 40)


def test_a_waiting_step_moves_up_a_lane(tmp):
    big_files(tmp, "a", 60, 10)
    tmp.submit(raw_yara="rule everything { condition: true }")
    tmp.db.watch_searches(tmp.db.now())

    def sweep_batches():
        with tmp.db.session() as session:
            return session.exec(
                select(JobDelivery)
                .where(JobDelivery.lane == lanes.PRIORITY[lanes.SWEEP])
                .where(JobDelivery.state == "queued")
                .where(JobDelivery.part >= 0)
            ).all()

    while not sweep_batches():
        tmp.run(tmp.lease())  # the sweep's selects
    tmp.thousandths["mid"] = 10
    tmp.submit_rule("mid")
    tmp.run(tmp.lease())  # the batch search's select
    assert not tmp.lease().job.shared_sweep  # first come the batch steps
    wait(tmp, lanes.PRIORITY[lanes.SWEEP])
    tmp.db.watch_searches(tmp.db.now())
    assert tmp.lease().job.shared_sweep  # until the sweep's have waited


def wait(state, lane):
    """The queued steps of `lane` have waited past lanes.LANE_AGE."""
    with state.db.session() as session:
        session.execute(
            update(JobDelivery)
            .where(JobDelivery.lane == lane)
            .values(queued_at=JobDelivery.queued_at - 2 * lanes.LANE_AGE)
        )
        session.commit()


def test_a_waiting_step_never_goes_before_an_interactive_one(tmp):
    big_files(tmp, "a", 200, 10)
    tmp.thousandths["broad"] = 10
    broad = tmp.submit_rule("broad")
    while tmp.db.get_job(broad).total_files < 200:
        assert tmp.run_one()
    wait(tmp, lanes.PRIORITY[lanes.BATCH])
    tmp.db.watch_searches(tmp.db.now())
    tmp.thousandths["narrow"] = 0
    narrow = tmp.submit_rule("narrow")
    assert tmp.db.get_job(narrow).lane == "interactive"
    assert tmp.lease().job.id == narrow


def test_two_watchdogs_start_one_sweep(tmp):
    big_files(tmp, "a", 3, 10)
    tmp.submit(raw_yara="rule everything { condition: true }")
    both = threading.Barrier(2, timeout=5)
    real = tmp.db.get_active_agents

    def agents():
        try:
            both.wait()  # both watchdogs have decided to start a sweep
        except threading.BrokenBarrierError:
            pass
        return real()

    tmp.db.get_active_agents = agents
    now = tmp.db.now()
    watchdogs = [
        threading.Thread(target=tmp.db._start_sweep, args=(now,))
        for _ in range(2)
    ]
    for watchdog in watchdogs:
        watchdog.start()
    for watchdog in watchdogs:
        watchdog.join()
    with tmp.db.session() as session:
        assert (
            len(session.exec(select(Job).where(Job.shared_sweep)).all()) == 1
        )


def test_a_search_no_sweep_takes_ends(tmp, monkeypatch):
    monkeypatch.setenv("QUEUE_WAIT", "100")
    app_config.queue.clear_cache()
    try:
        big_files(tmp, "a", 3, 10)
        tmp.thousandths["xyzw"] = 300
        monkeypatch.setenv("LANES_SWEEP_INTERVAL", "3600")
        app_config.lanes.clear_cache()
        job_id = tmp.submit_rule("xyzw")
        # No worker group can take a sweep now.
        tmp.db.get_active_agents = lambda: {}
        tmp.db.watch_searches(tmp.db.now() + 3600 + 101)
    finally:
        app_config.queue.clear_cache()
    job = tmp.db.get_job(job_id)
    assert job.status == JobStatus.incomplete
    assert "No shared sweep took the search" in job.error


def test_a_sweep_of_only_slow_rules_takes_them_out(tmp, monkeypatch):
    monkeypatch.setenv("YARAX_SCAN_TIMEOUT", "1")
    app_config.yarax.clear_cache()
    try:
        big_files(tmp, "a", 6, 200_000)
        slow = [
            tmp.submit(raw_yara=SLOW.replace("slow", f"slow{index}"))
            for index in range(2)
        ]
        tmp.db.watch_searches(tmp.db.now())
        run_all(tmp)
    finally:
        app_config.yarax.clear_cache()
    for job_id in slow:
        assert "taken out of the sweep" in tmp.db.get_job(job_id).error


def test_batches_of_a_waiting_select_stay_in_the_sweep_lane(tmp):
    big_files(tmp, "a", 60, 10)
    tmp.submit(raw_yara="rule everything { condition: true }")
    tmp.db.watch_searches(tmp.db.now())
    wait(tmp, lanes.PRIORITY[lanes.SWEEP])
    tmp.db.watch_searches(tmp.db.now())  # the selects move up a lane
    claim = tmp.lease()
    while claim is not None and claim.count == 0:
        tmp.run(claim)
        claim = tmp.lease()
    with tmp.db.session() as session:
        batches = session.exec(
            select(JobDelivery.lane).where(JobDelivery.part >= 0)
        ).all()
    assert set(batches) == {lanes.PRIORITY[lanes.SWEEP]}


def test_a_search_waits_as_long_as_a_sweep_runs(tmp, monkeypatch):
    monkeypatch.setenv("QUEUE_WAIT", "100")
    app_config.queue.clear_cache()
    try:
        big_files(tmp, "a", 3, 10)
        tmp.submit(raw_yara="rule everything { condition: true }")
        tmp.db.watch_searches(tmp.db.now())
        job_id = tmp.submit(raw_yara="rule later { condition: true }")
        tmp.db.watch_searches(tmp.db.now() + 101)
    finally:
        app_config.queue.clear_cache()
    job = tmp.db.get_job(job_id)
    assert (job.status, job.sweep_id) == (JobStatus.processing, None)


def test_a_sweep_excludes_retired_files(tmp):
    big_files(tmp, "a", 3, 10)
    tmp.sync()
    assert tmp.db.retire_catalog_files(tmp.datasets["a"][:1]) == 1
    job_id = tmp.submit(raw_yara="rule everything { condition: true }")
    tmp.db.watch_searches(tmp.db.now())
    run_all(tmp)
    job = tmp.db.get_job(job_id)
    assert job.sweep_id is not None
    assert (job.status, job.files_retired, job.files_matched) == (
        JobStatus.done,
        1,
        2,
    )


def test_sweep_batches_shrink_towards_the_end_of_the_pass():
    sizes = dbmodule.sweep_batch_files(10_000, 4, 1000)
    assert sizes[0] == 1250 and sizes == sorted(sizes, reverse=True)
    assert sum(sizes) >= 10_000 and sizes[-1] == dbmodule.SWEEP_MIN_FILES
    most = dbmodule.SWEEP_BATCH_FILES
    assert dbmodule.sweep_batch_files(10**7, 4, 2) == [most, most]
    assert dbmodule.sweep_batch_files(0, 4, 5) == [dbmodule.SWEEP_MIN_FILES]


def test_a_sweep_batch_holds_at_most_its_bytes(tmp, monkeypatch):
    monkeypatch.setattr(dbmodule, "SWEEP_BATCH_BYTES", 3000)
    big_files(tmp, "a", 40, 1000)
    job_id = tmp.submit(raw_yara="rule everything { condition: true }")
    tmp.db.watch_searches(tmp.db.now())
    run_all(tmp)
    with tmp.db.session() as session:
        counts = session.exec(
            select(JobDelivery.count)
            .join(Job, col(Job.internal_id) == JobDelivery.job_id)
            .where(Job.shared_sweep, JobDelivery.part >= 0)
            .order_by(col(JobDelivery.part))
        ).all()
    assert counts == [3] * 13 + [1]
    job = tmp.db.get_job(job_id)
    assert (job.status, job.files_processed, job.files_matched) == (
        JobStatus.done,
        40,
        40,
    )


def test_one_engine_scans_every_batch_of_a_sweep(tmp, monkeypatch):
    monkeypatch.setattr(dbmodule, "SWEEP_BATCH_BYTES", 2000)
    monkeypatch.setattr(sweep, "_engine", sweep.Engine())
    big_files(tmp, "a", 6, 1000)
    spawned, sent = [], []
    spawn, scan_many = sweep.Engine._spawn, sweep.Engine.scan_many

    def counted_spawn(self):
        spawned.append(1)
        return spawn(self)

    def counted_scan_many(self, requests):
        sent.append(len(requests))
        return scan_many(self, requests)

    monkeypatch.setattr(sweep.Engine, "_spawn", counted_spawn)
    monkeypatch.setattr(sweep.Engine, "scan_many", counted_scan_many)
    job_id = tmp.submit(raw_yara="rule everything { condition: true }")
    tmp.db.watch_searches(tmp.db.now())
    run_all(tmp)
    sweep._engine.stop()
    # Three batches of two files: each sent to the engine in one request,
    # and one child, started once, for all of them.
    assert (sent, len(spawned)) == ([2, 2, 2], 1)
    job = tmp.db.get_job(job_id)
    assert (job.status, job.files_matched) == (JobStatus.done, 6)


def test_a_search_in_a_sweep_shows_its_progress(tmp):
    big_files(tmp, "a", 60, 10)
    job_id = tmp.submit(raw_yara="rule everything { condition: true }")
    tmp.db.watch_searches(tmp.db.now())
    while tmp.db.get_job(job_id).files_processed == 0:
        tmp.run(tmp.lease())
    job = tmp.db.get_job(job_id)
    first = dbmodule.sweep_batch_files(60, dbmodule.SWEEP_WORKERS, 1)[0]
    assert (job.status, job.total_files, job.files_processed) == (
        JobStatus.processing,
        60,
        first,
    )
    assert 0 < first < 60


def test_estimate_on_an_empty_catalog_is_zero():
    pin = indexbackend.PinnedScope(datasets=[])
    scope = lanes.UrsadbScope(None, {"default": pin}, "{}")
    agents = {"default": SimpleNamespace(id=None)}
    assert lanes.estimate(agents, scope) == (0, lanes.Estimate(0.0, 0, 0))


@pytest.fixture
def costs(lane_hunt):
    """lane_hunt with 10 indexed files of 1 kB and a literal "xyzw" whose
    candidates are 1% of them."""
    lane_hunt.files("a", 10)
    lane_hunt.thousandths["xyzw"] = 10
    return lane_hunt


def test_a_search_reports_its_predicted_cost_next_to_what_it_took(costs):
    job_id = costs.submit_rule("xyzw")
    costs.drain()
    detail = app.job_info(job_id)
    cost = detail.cost
    assert (cost.lane, cost.predicted_bytes) == ("batch", 100)
    # One rule, on the curve.
    per_gb = costestimate.FLOOR + costestimate.SLOPE
    assert cost.predicted_cpu_seconds == pytest.approx(100 / 1e9 * per_gb)
    assert cost.predicted_seconds == pytest.approx(costestimate.START)
    assert cost.bytes == detail.accounting.bytes_scanned
    assert cost.cpu_seconds == detail.accounting.scan_cpu_seconds
    assert 0 < cost.seconds < 60


def test_finished_searches_recalibrate_the_next_predictions(
    costs, monkeypatch
):
    for _ in range(costestimate.FEWEST):
        costs.submit_rule("xyzw")
    costs.drain()
    with Session(costs.db.engine) as session:
        for job in session.exec(select(Job)).all():
            # Took 3 s, and half the CPU the curve says.
            job.wall_ns = 3 * 10**9
            job.scan_cpu_ns = round(job.estimate["model_cpu_seconds"] * 5e8)
            session.add(job)
        session.commit()
    monkeypatch.setattr(costestimate, "_calibration", (0.0, {}))
    estimate = costs.db.get_job(costs.submit_rule("xyzw")).estimate
    assert estimate["cpu_seconds"] == pytest.approx(
        estimate["model_cpu_seconds"] / 2, rel=1e-2
    )
    assert estimate["seconds"] == pytest.approx(3, rel=1e-3)


def test_the_editor_check_says_what_a_search_would_cost(costs, monkeypatch):
    costs.sync()

    def check(literal):
        rule = f'rule r {{ strings: $a = "{literal}" condition: $a }}'
        return app.yara_check(RuleCheckSchema(raw_yara=rule))["cost"]

    assert check("xyzw")["text"] == "about 100 bytes, about 1 s, batch lane"

    counts = []

    def slow(*args):
        counts.append(args)
        raise indexbackend.BackendError("No time left for the estimate")

    # A count that takes too long gives the corpus size as an upper bound,
    # and is not tried again on the next keystroke.
    monkeypatch.setattr(indexbackend, "candidate_bytes", slow)
    for _ in range(2):
        cost = check("abcd")
        assert not cost["exact"]
        assert (
            cost["text"] == "at most 10 KB (estimate), about 1 s, batch lane"
        )
    assert len(counts) == 1
    # The count made in time is kept.
    assert check("xyzw")["exact"]
    # A query too long to prepare in time is not counted at all.
    monkeypatch.setattr(costestimate, "PREVIEW_MAX_IR", 10)
    assert not check("efgh")["exact"] and len(counts) == 1


def test_a_sweep_members_match_is_explained_as_one(tmp):
    from .. import explain

    lane_hunt = tmp
    lane_hunt.files("a", 3)
    job_id = lane_hunt.submit(raw_yara="rule s { condition: true }")
    lane_hunt.db.watch_searches(lane_hunt.db.now())
    assert lane_hunt.db.get_job(job_id).sweep_id
    lane_hunt.drain()
    match = lane_hunt.db.get_job_matches(job_id, limit=1).matches[0]
    plugins = tasks.PluginManager("", lane_hunt.db)
    # The member pinned nothing: the sweep that ran it did.
    found = explain.explain(
        lane_hunt.db, job_id, str(match["catalog_file_id"]), plugins
    )
    assert found["stage"] == "match"
