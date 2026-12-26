"""Selects a submission does itself, for no worker to do: the search ends
up as a worker's select would leave it, or is left to one."""

import os
import time
from contextlib import contextmanager
from threading import Event, Thread

import pytest
from sqlalchemy import text

from .. import app, huntcertificate, jobqueue, library
from .. import db as dbmodule
from ..config import app_config
from ..lib import indexbackend
from ..models.job import JobStatus
from .test_index_backend import (  # noqa: F401 (fixtures)
    _wait_for_blocked,
    fake_ursadb,
    ursadb_hunt,
)

HIT = 'rule hit { strings: $a = "HIT!" condition: $a }'
ALL = "rule every { condition: true }"
MISS = 'rule miss { strings: $a = "ABSENT" condition: $a }'
DEFAULT_ADMIT_FILES = dbmodule.ADMIT_FILES


@pytest.fixture
def small(ursadb_hunt, fake_ursadb, monkeypatch):  # noqa: F811
    """A searched corpus of 5 stored files, of which 3 are candidates for
    HIT and 2 match it, and 1 raw one the index has not seen."""
    ids, paths = ursadb_hunt.add_files(
        [
            ("a", b"HIT! a"),
            ("b", b"HIT! b"),
            ("close", b"HI T!"),
            ("d", b"no"),
            ("e", b"nor this"),
        ],
        stored=True,
    )
    tail, tail_paths = ursadb_hunt.add_files([("tail", b"HIT! tail")])
    ursadb_hunt.db.publish_generation(
        "default", ids[-1], [ursadb_hunt.segment("g", ids)]
    )

    def select(segments, ir, deadline):
        return ids[:3] if b"HIT!".hex() in ir else [], True

    fake_ursadb.select = select
    monkeypatch.setattr(dbmodule, "ADMIT_FILES", 1000)
    # On a busy machine a select can take longer than it is given.
    monkeypatch.setattr(indexbackend, "ADMIT_MS", 60_000)
    ursadb_hunt.hits = set(paths[:2] + tail_paths)
    return ursadb_hunt


def certified(hunt, job_id):
    app.certifier.submit(int).result()  # The certificates before are made.
    return hunt.db.get_job(job_id)


def outcome(job):
    return (
        job.status,
        job.total_files,
        job.files_processed,
        job.files_matched,
        job.candidates_reused,
        job.datasets_left,
        job.agents_left,
        job.index_bytes,
        job.certificate["outcome_counts"],
        job.certificate["candidate_digest"],
        job.certificate["coverage_ok"],
    )


@pytest.mark.parametrize("batch_size", [1, 2, 50])
def test_a_submission_leaves_what_a_worker_select_does(
    small, monkeypatch, batch_size
):
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", batch_size)
    seen = []
    for most in (-1, 1000):
        monkeypatch.setattr(dbmodule, "ADMIT_FILES", most)
        job_id = small.submit(HIT, full_run=True)
        small.drain()
        assert small.matched(job_id) == small.hits
        seen.append(outcome(certified(small, job_id)))
    assert seen[0] == seen[1]
    assert seen[0][0] == JobStatus.done and seen[0][-1]


def test_workers_get_batches_at_once(small):
    job_id = small.submit(HIT)
    assert small.db.get_job(job_id).total_files == 4
    claim = small.db.lease("default")
    assert claim.part == 0 and len(claim.files) == 4
    assert small.db.get_job_detail(job_id).files_in_progress == 4


def test_a_broad_select_starts_with_a_cancellable_batch(
    ursadb_hunt,  # noqa: F811
    fake_ursadb,  # noqa: F811
    monkeypatch,
):
    hunt = ursadb_hunt
    monkeypatch.setattr(dbmodule, "ADMIT_FILES", DEFAULT_ADMIT_FILES)
    monkeypatch.setattr(indexbackend, "ADMIT_MS", 60_000)
    ids, paths = hunt.add_files(
        [(str(i), b"HIT!") for i in range(dbmodule.STREAM_LONG_FILES)]
    )
    hunt.db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    fake_ursadb.select = lambda *_: (ids, True)
    job_id = hunt.submit(HIT)
    assert hunt.db.get_job(job_id).total_files == len(ids)
    claim = hunt.db.lease("default")
    assert (
        claim.part == 0 and claim.files == paths[: dbmodule.STREAM_BATCH_FILES]
    )
    hunt.db.cancel_job(job_id)
    assert not hunt.db.heartbeat(claim.token)
    assert hunt.db.lease("default") is None
    assert hunt.db.get_job(job_id).status == JobStatus.cancelled


@pytest.mark.parametrize("case", ["known", "unknown", "limited"])
def test_a_long_admitted_select_uses_the_worker_batch_sizes(
    small, monkeypatch, case
):
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 1)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_FILES", 3)
    monkeypatch.setattr(dbmodule, "STREAM_LONG_FILES", 4)
    spans = [(0, 3), (3, 4)]
    if case == "unknown":
        with small.db.engine.begin() as conn:
            conn.execute(text("UPDATE catalogfile SET size = NULL"))
    if case == "limited":
        monkeypatch.setenv("MQUERY_YARA_LIMIT", "100")
        app_config.mquery.clear_cache()
    if case != "known":
        spans = [(i, i + 1) for i in range(4)]
    job_id = small.submit(HIT)
    job = small.db.get_job(job_id)
    assert job.total_files == 4
    with small.db.session() as session:
        assert (
            session.execute(
                text(
                    "SELECT start_offset, end_offset FROM jobdelivery "
                    "WHERE state = 'queued' ORDER BY part"
                )
            ).all()
            == spans
        )
    small.drain()
    assert small.matched(job_id) == small.hits
    assert certified(small, job_id).certificate["coverage_ok"]


def test_full_scan_starts_with_batches_and_refills(small, monkeypatch):
    monkeypatch.setattr(dbmodule, "BATCH_WINDOW", 1)
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 2)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_FILES", 2)
    first = small.submit(ALL)
    assert small.db.get_job(first).total_files == 6
    with small.db.session() as session:
        assert session.execute(
            text("SELECT part, count FROM jobdelivery WHERE state = 'queued'")
        ).all() == [(0, 2)]
    small.drain()
    job = certified(small, first)
    assert job.files_processed == job.files_matched == 6
    assert job.certificate["coverage_ok"]
    again = small.submit(ALL)
    small.drain()
    job = certified(small, again)
    assert (job.candidates_reused, job.total_files) == (5, 1)
    assert small.matched(again) == small.matched(first)
    assert job.certificate["coverage_ok"]


def test_a_repeated_raw_scan_starts_in_the_submission(
    ursadb_hunt,  # noqa: F811
    fake_ursadb,  # noqa: F811
    monkeypatch,
):
    hunt = ursadb_hunt
    ids, paths = hunt.add_files([("a", b"HIT"), ("b", b"no")])
    hunt.db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    monkeypatch.setattr(dbmodule, "ADMIT_FILES", 1)
    monkeypatch.setattr(indexbackend, "ADMIT_MS", 60_000)
    time.sleep(0.05)
    for _ in range(2):
        job_id = hunt.submit(ALL)
        assert hunt.db.get_job(job_id).total_files == 2
        hunt.drain()
        job = certified(hunt, job_id)
        assert job.certificate["coverage_ok"] and hunt.matched(job_id) == set(
            paths
        )
    assert job.bytes_scanned == 0


def test_a_search_without_candidates_is_done_when_it_is_answered(small):
    small.db.retire_catalog_files(list(small.hits))
    job_id = small.submit(MISS)
    assert small.db.get_job(job_id).status == JobStatus.done
    assert small.db.lease("default") is None
    job = certified(small, job_id)
    assert job.finished and job.wall_ns and job.certificate["coverage_ok"]


def test_a_library_rule_set_waits_for_no_worker_to_select(small):
    """The daemon submits a whole collection faster than workers could."""
    small.db.retire_catalog_files(list(small.hits))
    library.save(small.db, {"r": MISS}, "admin")
    assert library.search_pending(small.db)
    assert small.db.lease("default") is None
    found = library.listing(small.db, None, True)["rules"][0]["search"]
    job = small.db.get_job(found["job"])
    assert job.status == JobStatus.done and job.certificate["coverage_ok"]


@pytest.mark.parametrize("broken", [None, 1])
def test_searches_that_end_together_are_certified_together(
    small, monkeypatch, broken
):
    """One that can't be certified goes without, and the others do not."""
    calls, certify, build = [], small.db._certify, huntcertificate.build
    ids = []

    def fails(session, job, work, scope):
        if broken is not None and job.id == ids[broken]:
            raise ValueError("no certificate")
        return build(session, job, work, scope)

    def counted(job_ids):
        calls.append(len(job_ids))
        return certify(job_ids)

    monkeypatch.setattr(huntcertificate, "build", fails)
    monkeypatch.setattr(small.db, "_certify", counted)
    small.db.retire_catalog_files(list(small.hits))
    busy = Event()
    app.certifier.submit(busy.wait)
    ids += [small.submit(MISS.replace("miss", f"m{n}")) for n in range(3)]
    busy.set()
    jobs = [certified(small, job_id) for job_id in ids]
    done = [n != broken for n in range(3)]
    assert [bool(job.certificate) for job in jobs] == done
    assert calls == [3] if broken is None else [3, 1, 1, 1]
    with small.db.engine.connect() as connection:
        ranges = text("SELECT closed FROM huntrange ORDER BY job_id")
        assert connection.execute(ranges).scalars().all() == done


def test_a_submission_takes_over_verdicts(small):
    first = small.submit(HIT)
    small.drain()
    again = small.submit(HIT)
    small.drain()
    job = certified(small, again)
    assert small.matched(again) == small.matched(first) == small.hits
    # The stored candidates are answered, the raw one is scanned again.
    assert (job.candidates_reused, job.total_files) == (3, 1)
    assert job.certificate["coverage_ok"]


def batches(hunt):
    """Search for HIT: the files in each batch, and the matches."""
    job_id = hunt.submit(HIT)
    hunt.drain()
    found = [m["meta"] for m in hunt.db.get_job_matches(job_id).matches]
    assert len(found) == hunt.db.get_job(job_id).files_matched
    with hunt.db.engine.connect() as connection:
        counts = connection.execute(
            text(
                "SELECT array_agg(d.count ORDER BY part) FROM jobdelivery d "
                "JOIN job ON job_id = internal_id "
                "WHERE part >= 0 AND job.id = :job"
            ),
            {"job": job_id},
        ).scalar_one()
    certified(hunt, job_id)
    return counts, sorted(m["sha256"]["display_text"] for m in found)


def test_a_repeat_has_few_batches(small, monkeypatch):
    """Its files have verdicts from before, so next to none are scanned. A
    file it is the first to scan says nothing about the others."""
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 2)
    small.add_files([(f"raw{i}", b"HIT! %d" % i) for i in range(6)])
    time.sleep(0.05)
    first, found = batches(small)
    assert (first, len(found)) == ([2, 2, 2, 2, 2], 9)
    assert batches(small) == ([7], found)
    small.add_files([("late", b"HIT! late")])
    assert batches(small)[0] == [2, 2, 2, 2]


def test_a_repeat_is_not_spread(small, monkeypatch):
    """Workers with nothing to scan would only wait for each other."""
    monkeypatch.setattr(dbmodule, "SPREAD_MIN_BYTES", 1)
    three = staticmethod(lambda *_, **__: 3)
    monkeypatch.setattr(dbmodule.Database, "_live_workers", three)
    small.add_files([(f"raw{i}", b"HIT! %d" % i) for i in range(6)])
    time.sleep(0.05)
    first, found = batches(small)
    assert (len(first), sum(first), len(found)) == (3, 10, 9)
    assert batches(small) == ([7], found)


@contextmanager
def revocation(small):
    """A canary's miss that revokes the ranges there are, not committed."""
    with small.db.session() as session:
        session.execute(
            text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": indexbackend.CLOSE_LOCK},
        )
        session.execute(
            text(
                "INSERT INTO huntrevocation (seq, plan_hash, "
                "engine_build_hash, translator_key, index_salt, agent_group) "
                "SELECT coalesce(closed_seq, 0) + 1, plan_hash, "
                "engine_build_hash, translator_key, index_salt, agent_group "
                "FROM huntrange"
            )
        )
        yield session
        session.commit()


@pytest.mark.parametrize("rule,count", [(HIT, 4), (ALL, 6)])
def test_a_submission_waits_for_a_revocation_in_flight(small, rule, count):
    first = small.submit(rule)
    small.drain()
    certified(small, first)
    again = []
    with revocation(small) as session:
        submission = Thread(target=lambda: again.append(small.submit(rule)))
        submission.start()
        _wait_for_blocked(session, submission)
    submission.join()
    small.drain()
    job = small.db.get_job(again[0])
    assert (job.candidates_reused, job.total_files) == (0, count)


def test_a_close_waits_for_a_revocation_in_flight(small):
    small.submit(HIT)
    with revocation(small) as session:
        worker = Thread(target=small.drain)
        worker.start()
        _wait_for_blocked(session, worker)
    worker.join()
    with small.db.engine.connect() as connection:
        ranges = text("SELECT count(*) FROM huntrange")
        assert connection.execute(ranges).scalar() == 0


def test_a_submission_holds_up_a_retirement_but_no_close(small, monkeypatch):
    """Nor a revocation: it reads the closing order and is done with it. A
    file is retired before the search is pinned, or after it is added."""
    free, select = [], indexbackend.select_small

    def selecting(*args):
        with small.db.session() as other:
            lock = text("SELECT pg_try_advisory_xact_lock(:key)")
            for key in indexbackend.CLOSE_LOCK, indexbackend.RETIRE_LOCK:
                free.append(other.execute(lock, {"key": key}).scalar())
        return select(*args)

    monkeypatch.setattr(indexbackend, "select_small", selecting)
    small.submit(HIT)
    assert free == [True, False]


def test_workers_are_woken_for_a_search_with_files_to_scan(small):
    waiter = jobqueue.Waiter(small.db.engine)

    def woken(seconds):
        start = time.monotonic()
        waiter.wait(seconds)
        return time.monotonic() - start < seconds

    assert not woken(0.1)
    small.submit(HIT)
    assert woken(10)
    small.db.retire_catalog_files(list(small.hits))
    small.submit(MISS)
    assert not woken(0.1)
    waiter.close()


def test_a_submission_waits_for_the_disk(small, monkeypatch):
    """Whatever the server does by itself."""
    seen, select = [], indexbackend.select_small

    def selecting(session, *args):
        setting = text(
            "SELECT setting || ' in ' || source FROM pg_settings"
            " WHERE name = 'synchronous_commit'"
        )
        seen.append(session.execute(setting).scalar())
        return select(session, *args)

    monkeypatch.setattr(indexbackend, "select_small", selecting)
    small.submit(HIT)
    assert seen == ["on in session"]


def test_a_file_moved_after_the_submission_is_scanned_where_it_is(small):
    """As a migration of the sample store does it: no batch holds it."""
    job_id = small.submit(HIT)
    moved = min(small.hits)
    os.rename(moved, moved + ".new")
    with small.db.session() as session:
        session.execute(
            text(
                "UPDATE catalogfile SET path = path || convert_to('.new', "
                "'UTF8') WHERE path = convert_to(:path, 'UTF8')"
            ),
            {"path": moved},
        )
        session.commit()
    small.drain()
    assert small.db.get_job(job_id).status == JobStatus.done
    assert small.matched(job_id) == small.hits - {moved} | {moved + ".new"}


def unread(hunt, monkeypatch):
    def refuse(*args, read, **kwargs):
        assert not read
        raise indexbackend.BackendError("not verified yet")

    monkeypatch.setattr(indexbackend, "open_segments", refuse)


def unpacks(hunt, monkeypatch):
    # Only the workers have the filter.
    hunt.db.register_active_agent("default", {"GzipPlugin": {}}, [])


def unpacks_here_too(hunt, monkeypatch):
    unpacks(hunt, monkeypatch)
    package = (__package__ or "").rpartition(".")[0]
    monkeypatch.setenv(
        "MQUERY_PLUGINS", f"{package}.plugins.archive:GzipPlugin"
    )
    app_config.mquery.clear_cache()


def too_many(hunt, monkeypatch):
    monkeypatch.setattr(dbmodule, "ADMIT_FILES", 3)


def too_slow(hunt, monkeypatch):
    monkeypatch.setattr(indexbackend, "ADMIT_MS", 0)


@pytest.mark.parametrize(
    "why, how",
    [
        (too_many, {}),
        (too_slow, {}),
        (unread, {}),
        (unpacks, {}),
        (unpacks_here_too, {}),
        (None, dict(files_limit=2)),
        (None, dict(raw_yara=ALL, files_limit=5)),
        (too_slow, dict(raw_yara=ALL)),
        (unread, dict(raw_yara=ALL)),
        (unpacks, dict(raw_yara=ALL)),
        (
            None,
            dict(
                raw_yara='import "pe" rule hash { condition: pe.imphash() == "f34d5f2d4577ed6d9ceec516c1f5a744" }'
            ),
        ),
    ],
)
def test_other_searches_are_left_to_a_worker(small, monkeypatch, why, how):
    if why:
        why(small, monkeypatch)
    small.submit(**{"raw_yara": HIT, **how})
    assert small.db.lease("default").part == indexbackend.SELECT_PART
