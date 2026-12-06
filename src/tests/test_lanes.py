"""Lanes, the cost guard and the shared sweep, on the same fake ursadb and
real queue as test_completion."""

import os
import signal
import threading

import pytest
import yara_x
from sqlmodel import delete, select, update

from .. import app, lanes, pilot, shadow, sweep, tasks
from ..jobqueue import StepTimeout
from ..config import app_config
from ..lib import yarax
from ..lib.ursadb import PILOT_TAINT, UrsaDb, decode_path, encode_path
from ..models.job import Job, JobStatus
from ..models.jobdataset import JobDelivery
from ..models.pilotfile import PilotFile, PilotName
from ..schema import QueryRequestSchema
from .test_completion import REAL_COMPILE, WORKER, hunt  # noqa: F401 (fixture)

MATCHING = 'rule r { strings: $a = "candidate" condition: $a }'
SLOW_PATTERN = 'rule r { strings: $a = "a" condition: $a }'


@pytest.fixture
def lane_hunt(hunt, monkeypatch):  # noqa: F811
    """The hunt fixture with lanes on and a pilot of 1,000 files of 1 kB
    each (as far as the pilot table says) in a dataset of its own. Each
    query selects the pilot files named in `hunt.pilot_hits`."""
    monkeypatch.setenv("LANES_ENABLED", "true")
    # A sweep starts as soon as a search waits for one.
    monkeypatch.setenv("LANES_SWEEP_INTERVAL", "0")
    app_config.lanes.clear_cache()
    yield_hunt = hunt
    real_topology = UrsaDb.topology

    def topology(ursa):
        result = real_topology(ursa)
        for key in hunt.hidden:
            result["datasets"].pop(key, None)
        for key, meta in result["datasets"].items():
            meta["file_count"] = len(hunt.datasets.get(key, []))
        return result

    monkeypatch.setattr(UrsaDb, "topology", topology)
    pilot = [f"/pilot/{index}" for index in range(1000)]
    hunt.datasets["pilot"] = pilot
    hunt.taints["pilot"] = [PILOT_TAINT]
    with hunt.db.session() as session:
        session.add_all(
            PilotFile(backend="fake://ursa", name=name, size=1000)
            for name in pilot
        )
        session.commit()
    hunt.pilot_hits = {}
    # Lists of names that fake select replies hand out, not datasets.
    hunt.hidden = set()

    def on_select(command):
        if f'"{PILOT_TAINT}"' not in command:
            return None
        query = command.split("into iterator ")[1][:-1]
        hits = 0
        for literal, count in hunt.pilot_hits.items():
            if literal.encode().hex() in query:
                hits = count
        hunt.datasets[f"pilothits{hits}"] = pilot[:hits]
        hunt.hidden.add(f"pilothits{hits}")
        return {
            "result": {
                "mode": "iterator",
                "iterator": f"pilothits{hits}-{len(hunt.select_calls)}",
                "file_count": hits,
            }
        }

    hunt.on_select = on_select

    def submit(raw_yara="rule r { condition: true }", **kwargs):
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
    yield yield_hunt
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
    job = hunt.db.get_job(hunt.submit())
    assert (job.lane, job.byte_budget, job.lane_reason) == ("batch", 0, None)


def test_pilot_datasets_are_never_searched(lane_hunt):
    lane_hunt.files("a", 1)
    job_id = lane_hunt.submit_rule("xyzw")
    lane_hunt.drain()
    selected = [c for c in lane_hunt.select_calls if c != PILOT_TAINT]
    assert sorted(set(selected)) == ["a", "b"]
    assert lane_hunt.db.get_job(job_id).status == JobStatus.done


@pytest.mark.parametrize(
    "hits, lane",
    [(0, "interactive"), (1, "batch"), (24, "batch"), (25, "sweep")],
)
def test_cost_guard_picks_the_lane_from_the_pilot(lane_hunt, hits, lane):
    # 1,000 pilot files of equal size: one file is 0.1% of the bytes,
    # 25 are 2.5%.
    lane_hunt.files("a", 10)
    lane_hunt.pilot_hits["xyzw"] = hits
    job = lane_hunt.db.get_job(lane_hunt.submit_rule("xyzw"))
    assert job.lane == lane
    assert job.estimate["pilot_candidates"] == hits
    assert job.estimate["pilot_files"] == 1000
    assert f"{hits} of 1000 pilot files" in job.lane_reason
    # The index has 10 files, and pilot files are 1 kB on average.
    corpus = 10 * 1000
    expected = {"interactive": corpus // 1000, "batch": corpus * 25 // 1000}
    assert job.byte_budget == expected.get(lane, 0)


def test_without_a_pilot_searches_go_to_the_batch_lane(lane_hunt):
    lane_hunt.files("a", 3)
    del lane_hunt.datasets["pilot"]
    job = lane_hunt.db.get_job(lane_hunt.submit_rule("xyzw"))
    assert (job.lane, job.byte_budget) == ("batch", 0)
    assert "No pilot" in job.lane_reason


def test_rule_without_index_plan_goes_to_the_sweep(lane_hunt):
    job = lane_hunt.db.get_job(lane_hunt.submit())  # condition: true
    assert job.lane == "sweep"
    assert "every file is a candidate" in job.lane_reason
    # It has nothing to do on its own: it waits for a sweep.
    assert job.status == JobStatus.processing
    assert lane_hunt.steps(job.id) == []


def test_broad_rule_yara_x_rejects_stays_in_batch(lane_hunt):
    lane_hunt.pilot_hits["xyzw"] = 500
    # libyara takes this, YARA-X does not (a slow pattern).
    rule = 'rule r { strings: $a = "xyzw" $b = "a" condition: $a or $b }'
    job = lane_hunt.db.get_job(lane_hunt.submit(raw_yara=rule))
    assert (job.lane, job.byte_budget) == ("batch", 0)
    assert "YARA-X" in job.lane_reason


def test_rejected_ruleset_is_not_sweepable():
    with pytest.raises(yarax.RuleRejected, match="slow pattern"):
        yarax.compile_rules(SLOW_PATTERN)
    assert not lanes.sweepable(SLOW_PATTERN, ruleset_id=1, rejected=True)


def test_admitted_rejected_rule_finishes_in_batch(lane_hunt, monkeypatch):
    monkeypatch.setenv("YARAX_MODE", "shadow")
    monkeypatch.setenv("YARAX_STRICT_SUBMIT", "false")
    monkeypatch.setattr(tasks.yara, "compile", REAL_COMPILE)
    app_config.yarax.clear_cache()
    try:
        lane_hunt.files("a", 1)
        job_id = lane_hunt.submit(raw_yara=SLOW_PATTERN)
        assert shadow.report(lane_hunt.db, job_id)["status"] == "rejected"
        lane_hunt.db.watch_searches(lane_hunt.db.now())
        lane_hunt.drain()
    finally:
        app_config.yarax.clear_cache()

    job = lane_hunt.db.get_job(job_id)
    assert (job.status, job.files_processed, job.files_matched) == (
        JobStatus.done,
        1,
        1,
    )
    assert job.lane == "batch"
    assert job.estimate["sweepable"] is False
    assert job.sweep_id is None


def test_interactive_steps_are_leased_before_queued_batch_steps(lane_hunt):
    lane_hunt.files("a", 200)
    pilot_select = lane_hunt.on_select

    def on_select(command):
        # The narrow search has 3 candidates, the broad one all 200.
        if "narrow".encode().hex() in command and '"a"' in command:
            lane_hunt.datasets["few"] = lane_hunt.datasets["a"][:3]
            lane_hunt.hidden.add("few")
            return {
                "result": {
                    "mode": "iterator",
                    "iterator": f"few-{len(lane_hunt.select_calls)}",
                    "file_count": 3,
                }
            }
        return pilot_select(command)

    lane_hunt.on_select = on_select
    lane_hunt.pilot_hits["broad"] = 10
    broad = lane_hunt.submit_rule("broad")
    while lane_hunt.db.get_job(broad).total_files < 200:
        assert lane_hunt.run_one()  # selects of the broad search
    lane_hunt.pilot_hits["narrow"] = 0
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
    lane_hunt.pilot_hits["broad"] = 10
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
    # The interactive budget is 0.1% of 120 files x 1 kB (the pilot's
    # mean size): 120 bytes. The first batch of 50 scans 5 kB.
    monkeypatch.setenv("LANES_BATCH", "0.5")
    app_config.lanes.clear_cache()
    big_files(tmp, "a", 120, 100)
    tmp.pilot_hits["xyzw"] = 0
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
    tmp.pilot_hits["xyzw"] = 10  # 1%: batch, 3,000 bytes of budget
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
    lane_hunt.pilot_hits["xyzw"] = 300  # 30% of the index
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
    lane_hunt.pilot_hits["abcd"] = 600
    pair = [lane_hunt.submit_rule("abcd") for _ in range(2)]
    lane_hunt.db.watch_searches(lane_hunt.db.now())
    assert all(lane_hunt.db.get_job(job).sweep_id for job in pair)


def test_one_sweep_scans_for_all_waiting_searches(tmp):
    lane_hunt = tmp
    lane_hunt.files("a", 30)
    big_files(lane_hunt, "b", 30, 100)
    jobs = {
        "all": "rule s { condition: true }",
        "none": "rule s { condition: false }",
        "some": "rule s { condition: filesize > 50 }",
    }
    ids = {key: lane_hunt.submit(raw_yara=rule) for key, rule in jobs.items()}
    lane_hunt.db.watch_searches(lane_hunt.db.now())
    sweeps = {lane_hunt.db.get_job(i).sweep_id for i in ids.values()}
    assert len(sweeps) == 1 and None not in sweeps
    lane_hunt.drain()

    # Each file was read once for the three of them.
    assert lane_hunt.scanned == []  # libyara never ran
    for key, expected in (("all", 60), ("none", 0), ("some", 30)):
        job = lane_hunt.db.get_job(ids[key])
        assert (job.status, job.total_files, job.files_matched) == (
            JobStatus.done,
            60,
            expected,
        )
    # The sweep itself is not listed as a search.
    listed = {job.id for job in lane_hunt.db.get_valid_jobs(None)}
    assert listed == set(ids.values())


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


def test_estimate_needs_every_group_to_have_a_pilot(lane_hunt):
    lane_hunt.files("a", 10)
    agents = lane_hunt.db.get_active_agents()
    assert lanes.estimate(lane_hunt.db, agents, "{78797a77}", []) is not None
    del lane_hunt.datasets["pilot"]
    assert lanes.estimate(lane_hunt.db, agents, "{78797a77}", []) is None


def test_the_estimate_keeps_to_the_taints_asked_for(lane_hunt):
    # Indexed: 10 files without a taint, 30 with "x". The pilot holds
    # one file for each part, standing for all of it.
    lane_hunt.files("a", 10)
    lane_hunt.files("x", 30)
    lane_hunt.taints["x"] = ["x"]
    lane_hunt.datasets["pilot"] = ["/pilot/0"]
    lane_hunt.datasets["pilotx"] = ["/pilot/x"]
    lane_hunt.taints["pilotx"] = [PILOT_TAINT, "x"]
    with lane_hunt.db.session() as session:
        session.execute(delete(PilotFile))
        session.add(
            PilotFile(
                backend="fake://ursa", name="/pilot/0", size=1000, weight=10
            )
        )
        session.add(
            PilotFile(
                backend="fake://ursa",
                name="/pilot/x",
                size=1000,
                weight=30,
                taints=["x"],
            )
        )
        session.commit()
    found = lanes.estimate_one(
        lane_hunt.db, "fake://ursa", "{78797a77}", ["x"]
    )
    assert (found.pilot_files, found.corpus_bytes) == (1, 30 * 1000)
    found = lanes.estimate_one(lane_hunt.db, "fake://ursa", "{78797a77}", [])
    assert (found.pilot_files, found.corpus_bytes) == (2, 40 * 1000)


def test_the_estimate_weighs_each_pilot_file(lane_hunt):
    # The first pilot file is in the pilot as itself and is as large as
    # all the others together; each of the others stands for 9 files.
    lane_hunt.files("a", 10)
    with lane_hunt.db.session() as session:
        for row in session.exec(select(PilotFile)).all():
            if row.name == "/pilot/0":
                row.size, row.weight = 999 * 1000 * 9, 1.0
            else:
                row.weight = 9.0
            session.add(row)
        session.commit()
    lane_hunt.pilot_hits["xyzw"] = 1  # only /pilot/0
    found = lanes.estimate_one(lane_hunt.db, "fake://ursa", "{78797a77}", [])
    assert found.share == pytest.approx(0.5)
    # 10 files indexed, of the mean size of the 8,992 files meant.
    assert found.corpus_bytes == int(10 * 2 * 999 * 9000 / 8992)
    lane_hunt.pilot_hits["xyzw"] = 2  # and one sampled file
    found = lanes.estimate_one(lane_hunt.db, "fake://ursa", "{78797a77}", [])
    assert found.share == pytest.approx((999 * 9000 + 9000) / (2 * 999 * 9000))


def test_the_pilot_takes_large_files_as_themselves():
    sizes = {f"/small/{index}": 100 for index in range(10_000)}
    sizes.update({"/large/1": 10**6, "/large/2": 2 * 10**6})
    chosen = pilot.choose(sizes, 100, seed=1)
    assert len(chosen) == 100
    assert chosen["/large/1"] == chosen["/large/2"] == 1.0
    sampled = [name for name in chosen if name.startswith("/small/")]
    assert len(sampled) == 98
    assert {chosen[name] for name in sampled} == {10_000 / 98}
    assert sum(chosen[n] * sizes[n] for n in chosen) == pytest.approx(
        sum(sizes.values())
    )
    # The same seed picks the same files, another seed others.
    assert pilot.choose(sizes, 100, seed=1) == chosen
    assert pilot.choose(sizes, 100, seed=2) != chosen
    # Large files take at most half of the pilot.
    many = {f"/large/{index}": 10**6 for index in range(100)}
    weights = sorted(pilot.choose(many, 10, seed=1).values())
    assert weights == [1.0] * 5 + [95 / 5] * 5
    # A small index is all in the pilot, each file as itself.
    assert pilot.choose({"/a": 1, "/b": 2}, 100, seed=1) == {
        "/a": 1.0,
        "/b": 1.0,
    }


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
    real = sweep.Engine.scan
    calls = []

    def scan(self, data, externals):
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
        return real(self, data, externals)

    monkeypatch.setattr(sweep.Engine, "scan", scan)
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
    job_id = tmp.submit(raw_yara="rule z { condition: filesize == 3 }")
    tmp.db.watch_searches(tmp.db.now())
    real = sweep.Engine.scan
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

    def scan(self, data, externals):
        calls.append(1)
        if len(calls) == 1:
            self._start()
            self.conn = Expiring(self.conn)
        return real(self, data, externals)

    monkeypatch.setattr(sweep.Engine, "scan", scan)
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
    assert job.files_matched <= 10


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
    tmp.pilot_hits["xyzw"] = 10  # 1%: batch, with a budget of 1,000 bytes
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
    tmp.pilot_hits["mid"] = 10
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
    tmp.pilot_hits["broad"] = 10
    broad = tmp.submit_rule("broad")
    while tmp.db.get_job(broad).total_files < 200:
        assert tmp.run_one()
    wait(tmp, lanes.PRIORITY[lanes.BATCH])
    tmp.db.watch_searches(tmp.db.now())
    tmp.pilot_hits["narrow"] = 0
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
        tmp.pilot_hits["xyzw"] = 300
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


def test_a_search_in_a_sweep_shows_its_progress(tmp):
    big_files(tmp, "a", 60, 10)
    job_id = tmp.submit(raw_yara="rule everything { condition: true }")
    tmp.db.watch_searches(tmp.db.now())
    while tmp.db.get_job(job_id).files_processed == 0:
        tmp.run(tmp.lease())
    job = tmp.db.get_job(job_id)
    assert (job.status, job.total_files, job.files_processed) == (
        JobStatus.processing,
        60,
        50,
    )


def test_pilot_name_key_is_reversible_and_utf8_safe():
    import psycopg2.extensions

    col_type = PilotName()
    samples = [
        "/tmp/plain",
        "/tmp/bad\udcffname",
        "/tmp/bad\\xffname",
        "b64:literal",
    ]
    bound = [col_type.process_bind_param(s, None) for s in samples]
    assert len(set(bound)) == len(samples)
    for key in bound:
        adapted = psycopg2.extensions.adapt(key)
        adapted.encoding = "utf-8"
        adapted.getquoted()
    assert [col_type.process_result_value(k, None) for k in bound] == samples


def test_pilot_build_and_estimate_with_non_utf8_name(
    lane_hunt, tmp_path, monkeypatch
):
    raw_path = encode_path(str(tmp_path)) + b"/bad\xff.bin"
    payload = b"p" * 1234
    with open(raw_path, "wb") as fh:
        fh.write(payload)
    decoded = decode_path(raw_path)

    indexed = []
    lane_hunt.datasets.clear()
    lane_hunt.datasets["a"] = [raw_path]
    lane_hunt.taints.clear()
    lane_hunt.taints["a"] = []

    def topology(ursa):
        datasets = {
            "a": {
                "taints": [],
                "indexes": [{"type": "gram3"}],
                "file_count": 1,
            }
        }
        if indexed:
            datasets["pilot"] = {"taints": [PILOT_TAINT], "file_count": 1}
        return {"datasets": datasets}

    monkeypatch.setattr(UrsaDb, "topology", topology)

    def fake_index(ursa, paths, **kwargs):
        indexed.extend(paths)
        lane_hunt.datasets["pilot"] = [encode_path(p) for p in paths]
        return {"result": "ok"}

    monkeypatch.setattr(UrsaDb, "index", fake_index)
    lane_hunt.on_select = lambda cmd: (
        {
            "result": {
                "mode": "iterator",
                "iterator": "pilot-1",
                "file_count": 1,
            }
        }
        if f'"{PILOT_TAINT}"' in cmd
        else None
    )

    chosen = pilot.build(lane_hunt.db, "fake://ursa", size=10, seed=1)
    assert chosen == {decoded: 1.0}
    found = lanes.estimate_one(lane_hunt.db, "fake://ursa", "{a}", [])
    assert found is not None
    assert found.pilot_candidates == 1
    assert found.candidate_bytes == len(payload)
