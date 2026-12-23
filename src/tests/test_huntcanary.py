from collections import Counter
from hashlib import sha256
import json
from random import Random
from time import process_time
import shutil
import subprocess
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
from sqlalchemy import inspect
from sqlalchemy.orm.attributes import set_committed_value
from sqlmodel import Session

from .. import huntcanary, huntcertificate
from ..lib import canaryplan, filerecord, samples, yarax
from ..models.generation import CatalogFile, IndexGeneration
from ..models.job import Job, JobStatus
from ..models.jobagent import JobAgent
from ..models.yarax import YaraxJob, YaraxRuleset
from .conftest import ursadb_or_skip


RULE = 'rule r { strings: $a = "needle" condition: $a }'


def job_row(**changes: Any) -> Job:
    fields: dict[str, Any] = {
        "id": "job",
        "status": JobStatus.done,
        "rule_name": "r",
        "rule_author": "owner",
        "raw_yara": RULE,
        "reference": "",
        "datasets_left": 0,
        "total_datasets": 1,
        "agents_left": 0,
    }
    return Job(**{**fields, **changes})


def lit(data):
    return {"lit": data.hex()}


@pytest.mark.parametrize(
    "query, expected",
    [
        (
            lit(b"abcdef"),
            {"min": 2, "of": [lit(b"abcd"), lit(b"bcde"), lit(b"cdef")]},
        ),
        (lit(b"abc"), "all"),
        (
            lit(b"A\0B\0C\0D\0"),
            {
                "min": 5,
                "of": [
                    lit(b"A\0B\0"),
                    lit(b"\0B\0C"),
                    lit(b"B\0C\0"),
                    lit(b"\0C\0D"),
                    lit(b"C\0D\0"),
                    lit(b"A\0B\0C\0D\0"),
                ],
            },
        ),
        (
            {
                "min": 3,
                "of": [
                    {"filesize_lt": 10},
                    {"filesize_le": 20},
                    {"size": [[100_000, 200_000]]},
                ],
            },
            {
                "min": 2,
                "of": [
                    {"filesize_lt": 65_546},
                    {"filesize_le": 65_556},
                    {"size": [[34_464, 265_536]]},
                ],
            },
        ),
        (
            {"near": {"or": [lit(b"abcde"), lit(b"fghij")]}, "span": 256},
            {
                "or": [
                    {"min": 1, "of": [lit(b"abcd"), lit(b"bcde")]},
                    {"min": 1, "of": [lit(b"fghi"), lit(b"ghij")]},
                ]
            },
        ),
        ({"size": [[0, 2**64 - 1]]}, {"size": [[0, 2**64 - 1]]}),
        ({"unknown": "constraint"}, "all"),
    ],
)
def test_relaxed_plan_widens_each_constraint(query, expected):
    before = json.dumps(query)
    assert canaryplan.relax(query) == expected
    assert json.dumps(query) == before


def packed(ids):
    return b"".join(huntcanary.ID.pack(file_id) for file_id in ids)


@pytest.mark.parametrize("real_end", [100, 2099])
def test_samples_the_relaxed_difference(real_end):
    drawn = huntcanary._sample(
        huntcanary._difference(
            packed(range(1, 2101)), packed(range(1, real_end))
        ),
        Random(1),
    )
    assert len(set(drawn)) == len(drawn) == min(32, 2101 - real_end)
    assert all(real_end <= file_id <= 2100 for file_id in drawn)


def test_unsound_draws_are_reported():
    real, rng = packed([2, 4, 6]), Random(1)
    assert huntcanary._faults(real, packed(range(1, 9)), [1, 3], rng) == []
    assert huntcanary._faults(real, None, [4], rng) == [
        "a drawn file is a candidate of the real plan"
    ]
    assert huntcanary._faults(real, packed([2, 4]), [1], rng) == [
        "the relaxed plan drops a real candidate"
    ]


def test_a_wide_relaxed_plan_draws_catalog_ids_without_listing_them(
    monkeypatch,
):
    listed = []

    def selection(segments, ir):
        listed.append(json.loads(ir))
        return packed(range(10, 20))

    monkeypatch.setattr(huntcanary, "_selection", selection)
    monkeypatch.setattr(
        huntcanary, "_count", lambda segments, ir: huntcanary.MAX_IDS + 1
    )
    session = MagicMock(spec=Session)
    with pytest.raises(ValueError, match="too wide"):
        huntcanary._draw(
            session,
            [],
            json.dumps(lit(b"abcdef")),
            "g",
            99,
            set(),
            Random(1),
            eligible=set,
        )

    monkeypatch.setattr(huntcanary, "_count", lambda segments, ir: 10)
    session.exec.return_value.one.return_value = 5
    population, drawn, short = huntcanary._draw(
        session,
        [],
        json.dumps(lit(b"abc")),
        "g",
        99,
        {7},
        Random(1),
        eligible=set,
    )
    assert listed == [lit(b"abc")] and population == "catalog" and not short
    assert drawn and set(drawn) <= set(range(5, 100)) - set(range(10, 20)) - {
        7
    }


def test_a_catalog_draw_samples_only_eligible_ids(monkeypatch):
    """Ids the ledger answers are left out before the draw, not after:
    a wide plan still draws its sample from the few files left."""
    monkeypatch.setattr(huntcanary, "_selection", lambda *args: packed([]))
    monkeypatch.setattr(huntcanary, "_count", lambda segments, ir: 0)
    session = MagicMock(spec=Session)
    session.exec.return_value.one.return_value = 1
    left = set(range(50_000, 100_000, 1000))  # 50 of 100,000
    checked = []

    def eligible(ids):
        checked.append(len(ids))
        assert len(ids) <= huntcanary.CHECK_SIZE
        return left & set(ids)

    # A plan the relaxing widens to every file is drawn by catalog id.
    monkeypatch.setattr(canaryplan, "relax", lambda ir: "all")
    population, drawn, short = huntcanary._draw(
        session,
        [],
        json.dumps(lit(b"abc")),
        "g",
        100_000,
        set(),
        Random(1),
        eligible=eligible,
    )
    assert population == "catalog" and not short
    assert len(set(drawn)) == len(drawn) == huntcanary.DRAW_SIZE
    assert set(drawn) <= left
    assert sum(checked) <= 100_000


@pytest.mark.parametrize("listable", [True, False])
def test_a_catalog_draw_of_a_rerun_that_reused_nearly_everything_is_bounded(
    monkeypatch, listable
):
    """A wide plan where the ledger answers 99.9% of 5,000,000 files: the
    draw lists the 5,000 left when it can and finds all 8 misses among
    them. When it can't, it gives up within its CPU slice and says so."""
    span, real_count = 5_000_000, 1_000_000
    real_ids = range(10, 10 + 3 * real_count, 3)
    real = packed(real_ids)
    monkeypatch.setattr(huntcanary, "_selection", lambda *args: real)
    counts = iter([real_count, huntcanary.MAX_IDS + 1])
    monkeypatch.setattr(huntcanary, "_count", lambda *args: next(counts))
    session = MagicMock(spec=Session)
    session.exec.return_value.one.return_value = 1
    misses = set(range(span - 8 * 7, span, 7))
    own = sorted(set(real_ids[::201]) | misses)  # 0.1% of the span
    assert len(own) < span // 990 and not misses & set(real_ids)

    def listed(low, high):
        return [i for i in own if low <= i <= high] if listable else None

    started = process_time()
    population, drawn, short = huntcanary._draw(
        session,
        [],
        json.dumps(lit(b"abcdef")),
        "g",
        span,
        set(),
        Random(1),
        eligible=lambda ids: set(ids) & set(own),
        listed=listed,
    )
    assert process_time() - started < 1
    assert population == "catalog" and set(drawn) <= misses
    if listable:
        assert sorted(drawn) == sorted(misses) and not short
    else:
        assert short


def test_a_relaxed_draw_samples_only_eligible_ids(monkeypatch):
    monkeypatch.setattr(
        huntcanary,
        "_selection",
        lambda segments, ir: (
            packed(range(1, 5001))
            if json.loads(ir) != lit(b"abcdefgh")
            else packed([])
        ),
    )
    monkeypatch.setattr(huntcanary, "_count", lambda segments, ir: 5000)
    left = {7, 4000, 4999}
    population, drawn, short = huntcanary._draw(
        MagicMock(spec=Session),
        [],
        json.dumps(lit(b"abcdefgh")),
        "g",
        5000,
        set(),
        Random(1),
        eligible=lambda ids: left & set(ids),
    )
    assert population == "relaxed" and sorted(drawn) == sorted(left)
    assert not short


@pytest.fixture
def indexed(tmp_path):
    cli = shutil.which("ursadb")
    if cli is None:
        raise pytest.skip.Exception("ursadb CLI is required")
    ursadb_or_skip()
    sample_bytes = [b"needle", b"needlex", b"none"]
    files = []
    for file_id, data in enumerate(sample_bytes, 1):
        path = tmp_path / str(file_id)
        path.write_bytes(data)
        files.append(
            CatalogFile(
                id=file_id,
                agent_group="g",
                path=str(path),
                size=len(data),
                raw_stamp=filerecord.stamp(path.stat()),
            )
        )
    manifest = tmp_path / "manifest"
    manifest.write_text("".join(f"{f.id}\t{f.path}\n" for f in files))
    segment = tmp_path / "segment.s2seg"
    subprocess.run(
        [cli, "build", str(segment), str(manifest), "--workers", "1"],
        check=True,
        capture_output=True,
    )
    spec, _ = huntcanary.indexbackend.verify_segment(segment)
    return files, IndexGeneration(
        id=3,
        generation=1,
        manifest={
            "version": 1,
            "base_segments": [spec._asdict()],
            "delta_segments": [],
        },
        watermark=3,
        agent_group="g",
    )


def test_hunt_audit_scans_relaxed_minus_real_and_reproduces_the_miss(
    indexed, monkeypatch
):
    files, generation = indexed
    job = job_row(
        internal_id=9,
        id="job",
        raw_yara=RULE,
        ursadb_query="{6e6565646c6578}",
        certificate={
            "canary": {"g": {"generation_id": 3}},
            "rule_plan_hash": "plan",
        },
    )
    admitted = YaraxJob(
        job_id=9, ruleset_id=1, translation={"combined_ir": lit(b"needlex")}
    )
    compiled = YaraxRuleset(
        status="compiled",
        engine_version=yarax.engine_version(),
        options=yarax.Options().key(),
        source_sha256=yarax.source_sha256(RULE),
        engine_build_hash=yarax.engine_build_hash(),
    )
    session = MagicMock(spec=Session)
    session.get.side_effect = lambda model, key: {
        IndexGeneration: generation,
        YaraxJob: admitted,
        YaraxRuleset: compiled,
    }[model]
    session.exec.side_effect = [
        SimpleNamespace(
            one_or_none=lambda: JobAgent(
                id=1, job_id=9, agent_id=1, generation_id=3, tail_watermark=3
            )
        ),
        [1],  # The excluded ids still in the search's scope.
        [files[0]],
    ]
    seen = []
    read = huntcanary._read

    def record(file):
        seen.append(file.id)
        return read(file)

    monkeypatch.setattr(huntcanary, "_read", record)
    report = huntcanary._hunt(session, job, "g")
    assert seen == [1]
    assert report["sampled"] == report["scanned"] == 1
    assert report["population"] == "relaxed"
    assert report["status"] == "miss"
    assert report["miss"] == dict(
        catalog_file_id=1,
        sha256=sha256(b"needle").hexdigest(),
        rule="r",
        rule_plan_hash="plan",
    )


def test_read_requires_the_registered_file_identity(tmp_path):
    raw = tmp_path / "raw"
    raw.write_bytes(b"old")
    file = CatalogFile(
        agent_group="g", path=str(raw), raw_stamp=filerecord.stamp(raw.stat())
    )
    assert huntcanary._read(file) == (b"old", None)
    raw.write_bytes(b"new content")
    assert huntcanary._read(file) is None

    with samples.PackWriter(str(tmp_path / "store")) as writer:
        name = samples.store_filename(
            sha256(b"new content").hexdigest(), str(raw)
        )
        stored_path = writer.append(samples.encode(b"new content"), name)
        writer.sync()
    stored_file = CatalogFile(
        agent_group="g", path=stored_path, source=str(raw)
    )
    assert huntcanary._read(stored_file) == (
        b"new content",
        sha256(b"new content").hexdigest(),
    )

    digest = sha256(b"stored bytes").hexdigest()
    stored = tmp_path / f"{digest}.zst"
    stored.write_bytes(samples.encode(b"stored bytes"))
    file = CatalogFile(agent_group="g", path=str(stored), source="original")
    assert huntcanary._read(file) == (b"stored bytes", digest)
    stored.write_bytes(samples.encode(b"other bytes"))
    assert huntcanary._read(file) is None


def test_canary_results_update_certificate_and_log_a_miss(caplog):
    job = job_row(id="public", status=JobStatus.done)
    original = {
        "coverage_ok": True,
        "canary": {
            "g": {"status": "pending", "generation_id": 1},
            "other": {"status": "complete", "generation_id": 2},
        },
    }
    set_committed_value(job, "certificate", original)
    db = MagicMock()
    session = db.session.return_value.__enter__.return_value
    session.get.return_value = job
    report = {"status": "miss", "miss": {"catalog_file_id": 1, "rule": "r"}}
    huntcanary._store(db, huntcanary.Audit(1, "g", None), report)
    state = inspect(job)
    assert state is not None and state.attrs.certificate.history.has_changes()
    assert job.certificate == {
        "coverage_ok": True,
        "canary": {
            "g": {"generation_id": 1, **report},
            "other": {"status": "complete", "generation_id": 2},
        },
    }
    huntcanary._store(
        db, huntcanary.Audit(1, "g", None), {"status": "complete"}
    )
    assert job.certificate["canary"]["g"]["status"] == "miss"
    assert any(
        r.levelname == "CRITICAL" and "job=public" in r.message
        for r in caplog.records
    )
    huntcanary._store(
        db,
        huntcanary.Audit(1, "other", None),
        {"status": "unavailable", "reason": "wall budget exhausted"},
    )
    assert any(
        r.levelname == "WARNING" and "wall budget exhausted" in r.message
        for r in caplog.records
    )


def test_an_audit_of_a_rebuilt_certificate_is_dropped():
    job = job_row(certificate={"coverage_ok": True, "canary": {"other": {}}})
    for certificate in (None, job.certificate):
        job.certificate = certificate
        report = huntcanary._hunt(MagicMock(), job, "g")
        assert report["status"] == "unavailable"
        db = MagicMock()
        db.session.return_value.__enter__.return_value.get.return_value = job
        huntcanary._store(db, huntcanary.Audit(1, "g", None), report)
        assert job.certificate == certificate  # Nothing stored for it.


def test_an_audit_of_an_earlier_pass_is_dropped():
    # A search kept live passed again while the audit ran: the new pass's
    # certificate waits for an audit of its own, with the same group.
    pending = {"canary": {"g": {"status": "pending", "generation_id": 2}}}
    job = job_row(pinned_ns=2, certificate=pending)
    db = MagicMock()
    session = db.session.return_value.__enter__.return_value
    session.get.return_value = job
    report = {"status": "complete", "sampled": 7}
    huntcanary._store(db, huntcanary.Audit(1, "g", 1), report)
    assert job.certificate == pending
    session.execute.assert_not_called()  # Its attempts stay as they are.
    huntcanary._store(db, huntcanary.Audit(1, "g", 2), report)
    assert job.certificate["canary"]["g"]["status"] == "complete"


@pytest.mark.parametrize("enabled", [False, True])
def test_switch_controls_pending_audits_on_finished_certificates(
    monkeypatch, enabled
):
    monkeypatch.setattr(
        huntcertificate,
        "app_config",
        SimpleNamespace(canary=SimpleNamespace(enabled=enabled)),
    )
    job = job_row(
        internal_id=9, index_backend="s2", ursadb_query="{6e6565646c6578}"
    )
    session = MagicMock(spec=Session)
    session.get.return_value = YaraxJob(
        job_id=9,
        plan_hash="plan",
        translation={"combined_ir": lit(b"needlex")},
    )
    scope = huntcertificate.ScopeEvidence(
        {"candidate_count": 0},
        {},
        Counter(),
        0,
        True,
        0,
        1,
    )
    session.connection.return_value.execute.return_value.all.return_value = [
        SimpleNamespace(id=1, name="g", generation_id=3)
    ]
    result = huntcertificate.build(session, job, job, scope)
    assert result["coverage_ok"]
    if enabled:
        assert result["canary"] == {
            "g": {
                "status": "pending",
                "generation_id": 3,
                "index_salt": huntcertificate.INDEX_SALT,
            }
        }
    else:
        assert "canary" not in result
        session.connection.assert_not_called()


def test_a_canary_that_cannot_be_queued_keeps_the_certificate(monkeypatch):
    monkeypatch.setattr(
        huntcertificate,
        "app_config",
        SimpleNamespace(canary=SimpleNamespace(enabled=True)),
    )
    job = job_row(internal_id=9, index_backend="s2")
    session = MagicMock(spec=Session)
    session.get.return_value = YaraxJob(job_id=9, plan_hash="plan")
    session.connection.side_effect = RuntimeError("lost connection")
    scope = huntcertificate.ScopeEvidence(
        {"candidate_count": 0}, {}, Counter(), 0, True, 0, 1
    )
    monkeypatch.setattr(
        huntcertificate.indexbackend, "resolve_ursadb_ir", lambda *args: "{}"
    )
    result = huntcertificate.build(session, job, job, scope)
    assert result["coverage_ok"] and "canary" not in result


def test_audit_child_lowers_priority_and_sets_hard_cpu_limit(monkeypatch):
    calls = []
    monkeypatch.setattr(
        huntcanary.os, "nice", lambda delta: calls.append(delta)
    )
    monkeypatch.setattr(
        huntcanary.resource,
        "setrlimit",
        lambda kind, values: calls.append((kind, values)),
    )
    monkeypatch.setattr(
        huntcanary, "_run", lambda *args: {"status": "complete"}
    )
    connection = MagicMock()
    huntcanary._child(connection, huntcanary.Audit(1, "g", None))
    cpu = huntcanary.CPU_SECONDS
    assert calls[:2] == [10, (huntcanary.resource.RLIMIT_CPU, (cpu, cpu))]
    assert connection.send.call_args.args[0]["status"] == "complete"
    connection.close.assert_called_once()
