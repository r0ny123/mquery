"""A certificate's counted scope against the same scope row by row."""

from random import Random

import pytest
from sqlalchemy import func, select, text
from sqlmodel import col

from .. import huntcertificate
from ..lib import indexbackend
from ..models.generation import CatalogFile, IndexGeneration
from ..models.huntrange import HuntRange, HuntRevocation
from ..models.job import Job, JobStatus
from ..models.jobagent import JobAgent
from ..models.yarax import YaraxJob
from .test_index_backend import (  # noqa: F401 (fixtures)
    fake_ursadb,
    ursadb_hunt,
)

# Of a row retired before the pin, a certificate reads just that.
SUMS = (
    "SELECT agent_id, raw AND NOT retired, retired,"
    " inherited AND NOT retired, unindexed AND NOT retired,"
    " mandatory AND NOT retired, sum(n)"
    " FROM scope GROUP BY 1, 2, 3, 4, 5, 6 HAVING sum(n) <> 0"
    " ORDER BY 1, 2, 3, 4, 5, 6"
)


def catalog(session, rng, groups, size):
    """`size` rows, registered some at a time as the catalog lock orders
    them, with a count kept every few."""
    last = 0
    while size > 0:
        group, batch = rng.choice(groups), rng.randint(1, 7)
        for _ in range(batch):
            last += rng.choice([1, 1, 1, 4])  # Some ids are never used.
            session.add(
                CatalogFile(
                    id=last,
                    agent_group=group,
                    path=f"/{last}",
                    source=rng.choice([None, f"/was/{last}"]),
                    retired_ns=rng.choice([None] * 6 + [5, 20, 40]),
                )
            )
        session.flush()
        indexbackend.keep_count(session, group, last)
        size -= batch
    return last


def scope(session, rng, groups, last):
    """A search pinned at time 30, with ranges that it can reuse or not."""
    job = Job(
        id=str(rng.random()),
        status=JobStatus.done,
        rule_name="r",
        rule_author="a",
        raw_yara="",
        submitted=1,
        files_limit=0,
        reference="",
        **dict.fromkeys(
            (
                "files_processed",
                "files_matched",
                "files_in_progress",
                "total_files",
                "files_errored",
                "datasets_left",
                "total_datasets",
                "agents_left",
            ),
            0,
        ),
        pinned_ns=30,
        reuse_key="plan",
        reuse_seq=rng.choice([None, 2, 100]),
    )
    session.add(job)
    session.flush()
    session.add(
        YaraxJob(
            job_id=job.internal_id, engine_build_hash="b", translator_key="t"
        )
    )
    some = lambda: rng.randint(0, last + 3)  # noqa: E731
    for group in groups:
        generation = IndexGeneration(
            agent_group=group,
            generation=rng.randint(1, 10**9),
            watermark=some(),
            manifest={},
            not_indexed=sorted(
                rng.sample(range(1, last + 1), rng.randint(0, 5))
            ),
        )
        session.add(generation)
        session.flush()
        session.add(
            JobAgent(
                job_id=job.internal_id,
                agent_id=session.execute(
                    text("SELECT id FROM agentgroup WHERE name = :name"),
                    dict(name=group),
                ).scalar_one(),
                ursadb_url="",
                generation_id=rng.choice([None, generation.id]),
                tail_watermark=rng.choice([0, last, some(), some()]),
                reuse_floor=rng.choice([None, 0, some()]),
                blind=rng.choice([None, False, True]),
            )
        )
    return job


def counts_every_file(session, rng, groups, last):
    """A search of every file counts the ones it scans, and the ones that
    the ledger answers, as a walk over the catalog does."""
    group, pin = rng.choice(groups), rng.choice([None, 10, 30])
    floor = rng.choice([0, 0, last // 3])
    tail = rng.choice([floor, last, last + 9])
    ledger = rng.choice([None, ("plan", "b", "t", rng.choice([2, 100]))])
    counted = indexbackend.candidate_count(
        session, group, 1, tail, pin, ledger=ledger, floor=floor
    )
    active, scan = session.execute(
        select(
            func.count().filter(indexbackend.to_scan(pin)),
            func.count().filter(indexbackend.to_scan(pin, ledger)),
        ).where(
            CatalogFile.agent_group == group,
            col(CatalogFile.id).between(floor + 1, tail),
        )
    ).one()
    assert counted == (scan, active - scan)


@pytest.mark.parametrize("step", [1, 9, 10**6])
def test_counts_what_a_walk_over_the_catalog_finds(
    ursadb_hunt,  # noqa: F811
    monkeypatch,
    step,
):
    monkeypatch.setattr(indexbackend, "COUNT_STEP", step)
    monkeypatch.setattr(indexbackend, "_selected", lambda *_: None)
    rng, groups = Random(step), ["default", "other"]
    ursadb_hunt.db.register_active_agent("other", {}, [])
    seen = set()
    for _ in range(12):
        with ursadb_hunt.db.session() as session:
            last = catalog(session, rng, groups, rng.randint(5, 60))
            session.add_all(
                HuntRange(
                    plan_hash=rng.choice(["plan", "plan", "else"]),
                    engine_build_hash=rng.choice(["b", "b", "c"]),
                    translator_key=rng.choice(["t", "t", None]),
                    agent_group=rng.choice(groups),
                    last_id=rng.randint(1, last),
                    catalog_rows=0,
                    pinned_ns=rng.choice([1, 10, 30]),
                    job_id=0,
                    index_salt=1,
                    closed=rng.random() < 0.8,
                    closed_seq=place,
                )
                for place in range(1, 6)
            )
            if rng.random() < 0.3:
                session.add(
                    HuntRevocation(
                        seq=6,
                        plan_hash="plan",
                        engine_build_hash="b",
                        translator_key="t",
                        index_salt=1,
                        agent_group="default",
                    )
                )
            for _ in range(6):
                job = scope(session, rng, groups, last)
                params = dict(work=job.internal_id, pin=30, salt=1)
                run = session.connection().execute
                walked = run(text(huntcertificate.SCOPE + SUMS), params).all()
                counted = run(
                    text(huntcertificate.COUNTED_SCOPE + SUMS), params
                ).all()
                assert counted == walked
                seen.update(row[1:6] for row in walked)
                counts_every_file(session, rng, groups, last)
            for group in groups:
                for upto in (0, last // 2, last, last + 9):
                    where = dict(group=group, upto=upto)
                    counted = indexbackend.ROWS_UP_TO.format(
                        group=":group", last=":upto"
                    )
                    assert (
                        run(text(counted), where).all()
                        == run(
                            text(
                                "SELECT count(*), count(source)"
                                " FROM catalogfile"
                                " WHERE agent_group = :group AND id <= :upto"
                            ),
                            where,
                        ).all()
                    )
            session.rollback()
    assert len(seen) == 9  # Every kind of row there can be.


def test_a_registration_keeps_the_count(ursadb_hunt, monkeypatch):  # noqa: F811
    monkeypatch.setattr(indexbackend, "COUNT_STEP", 3)
    ursadb_hunt.add_files([("a", b"1"), ("b", b"2"), ("c", b"3")], stored=True)
    ursadb_hunt.add_files([("d", b"4")])
    ursadb_hunt.add_files([("e", b"5"), ("f", b"6")])
    with ursadb_hunt.db.session() as session:
        assert session.connection().execute(
            text("SELECT last_id, files, stored FROM catalogcount ORDER BY 1")
        ).all() == [(3, 3, 3), (6, 6, 3)]
