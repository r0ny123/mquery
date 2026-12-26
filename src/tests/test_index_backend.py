"""Tests for the ursadb index: generations, pins, delta segments, the tail
scan, and the soundness rules. Most run on a fake ursadb whose segments are
JSON lists of catalog ids; the rest use the real binding when it is
installed, on a golden segment. The database tests use the throwaway
Postgres fixture in conftest.py (or MQUERY_TEST_DATABASE_URL).
"""

import gzip
import hashlib
import hmac
import importlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
from decimal import Decimal
from pathlib import Path
import struct
from types import SimpleNamespace
from unittest.mock import ANY, MagicMock

import pytest
from sqlalchemy import and_, create_engine, delete, event, insert, text, update
from sqlalchemy.exc import OperationalError
from sqlmodel import SQLModel, col, select

_src = Path(__file__).resolve().parents[1]
if str(_src.parent) not in sys.path:
    sys.path.insert(0, str(_src.parent))
_pkg = _src.name

app = importlib.import_module(f"{_pkg}.app")
config = importlib.import_module(f"{_pkg}.config")
dbmodule = importlib.import_module(f"{_pkg}.db")
huntcanary = importlib.import_module(f"{_pkg}.huntcanary")
canaryplan = importlib.import_module(f"{_pkg}.lib.canaryplan")
huntcertificate = importlib.import_module(f"{_pkg}.huntcertificate")
filerecord = importlib.import_module(f"{_pkg}.lib.filerecord")
indexbackend = importlib.import_module(f"{_pkg}.lib.indexbackend")
lanes = importlib.import_module(f"{_pkg}.lanes")
library = importlib.import_module(f"{_pkg}.library")
metadata = importlib.import_module(f"{_pkg}.metadata")
reuse = importlib.import_module(f"{_pkg}.reuse")
scanworker = importlib.import_module(f"{_pkg}.scanworker")
tasks = importlib.import_module(f"{_pkg}.tasks")
indexer = importlib.import_module(f"{_pkg}.indexer")
yarax = importlib.import_module(f"{_pkg}.lib.yarax")
webhooks = importlib.import_module(f"{_pkg}.webhooks")
conftest = importlib.import_module(f"{_pkg}.tests.conftest")
ursadb_or_skip = conftest.ursadb_or_skip

Job = importlib.import_module(f"{_pkg}.models.job").Job
JobStatus = importlib.import_module(f"{_pkg}.models.job").JobStatus
YaraxJob = importlib.import_module(f"{_pkg}.models.yarax").YaraxJob
HuntRange = importlib.import_module(f"{_pkg}.models.huntrange").HuntRange
HuntRevocation = importlib.import_module(
    f"{_pkg}.models.huntrange"
).HuntRevocation
CatalogFile = importlib.import_module(f"{_pkg}.models.generation").CatalogFile
_jobdataset = importlib.import_module(f"{_pkg}.models.jobdataset")
JobDataset, JobDelivery = _jobdataset.JobDataset, _jobdataset.JobDelivery
QueryRequestSchema = importlib.import_module(
    f"{_pkg}.schema"
).QueryRequestSchema
BackendError = indexbackend.BackendError
SegmentSpec = indexbackend.SegmentSpec
IndexGeneration = importlib.import_module(
    f"{_pkg}.models.generation"
).IndexGeneration
samples = importlib.import_module(f"{_pkg}.lib.samples")

GOLDEN_FILES = {
    1000: b"hello stage two",
    1001: "wide text".encode("utf-16-le"),
    1002: b"abc",
    1003: b"",
}
RULE = 'rule r { strings: $a = "HIT" condition: $a }'


def test_candidate_digest_encodes_sorted_distinct_ids():
    expected = hashlib.sha256(struct.pack(">QQQ", 1, 3, 2**40)).hexdigest()
    assert huntcertificate.candidate_digest([1, 3, 3, 2**40]) == expected
    assert huntcertificate.candidate_digest([1, 3, 2**40]) == expected


def test_verify_rejects_a_changed_certificate_count(monkeypatch):
    evidence = {"catalog_files": 3}
    record = {
        **evidence,
        "coverage_ok": True,
        "candidate_count": 2,
        "outcome_counts": {
            **dict.fromkeys((*yarax.OUTCOMES, "filtered"), 0),
            "match": 2,
            "reused": 1,
            "index_excluded": 0,
        },
    }
    session = MagicMock()
    job = Job(status=JobStatus.done, certificate=record)
    session.exec.return_value.one_or_none.return_value = job
    monkeypatch.setattr(
        huntcertificate, "catalog_evidence", lambda *args: (evidence, 0, 0, 0)
    )
    assert huntcertificate.verify(session, "job")
    job.certificate = {**record, "candidate_count": 3}
    assert not huntcertificate.verify(session, "job")


def price(session, pin, ir, ledger=None):
    """The candidate bytes the cost guard prices for `pin`."""
    remaining_ms = lanes._time_left(lanes.URSADB_ESTIMATE_SECONDS)
    return indexbackend.candidate_bytes(
        session,
        "default",
        pin.generation_id,
        pin.tail_watermark,
        ir,
        None,
        remaining_ms,
        ledger,
    )


def answers(session, read):
    """Have a fake session answer its statements by `read`, those that a
    connection prepares too."""
    connection = session.connection.return_value
    connection.info.__contains__.return_value = True
    connection.exec_driver_sql.side_effect = read
    session.execute.side_effect = read


def write_golden_segment(path: Path) -> Path:
    """A real segment that holds GOLDEN_FILES."""
    manifest = path.with_suffix(".manifest")
    lines = []
    for cid, data in GOLDEN_FILES.items():
        sample = path.with_suffix(f".{cid}")
        sample.write_bytes(data)
        lines.append(f"{cid}\t{sample}\n")
    manifest.write_text("".join(lines))
    subprocess.run(
        [indexer.resolve_ursadb_bin(), "build", str(path), str(manifest)],
        check=True,
    )
    return path


class FakeSegment:
    """A fake ursadb segment: a JSON list of the catalog ids it holds."""

    def __init__(self, path):
        self.ids = json.loads(Path(path).read_text())
        self.file_count = len(self.ids)
        self.capabilities = 0
        self.digest = hashlib.sha256(Path(path).read_bytes()).digest()

    def verify(self):
        pass


class PanicException(BaseException):
    """Named like the exception a Rust panic raises through pyo3."""


FAKE_PAGE = 4096
"""The index bytes the fake says a select read, per segment."""


class FakeUrsadb(SimpleNamespace):
    """A `select` a test sets answers `(ids, complete)`; the fake takes
    `with_bytes` as ursadb does and then adds FAKE_PAGE per segment."""

    def __setattr__(self, name, value):
        if name == "select":
            value = _counting(value)
        super().__setattr__(name, value)

    def select_count(self, segments, ir, deadline_ms):
        ids, complete = self.select(segments, ir, deadline_ms)
        return len(ids), complete

    def select_ids(self, segments, ir, deadline_ms, *, with_bytes):
        ids, complete, touched = self.select(
            segments, ir, deadline_ms, with_bytes=True
        )
        packed = struct.pack(f"<{len(ids)}Q", *ids)
        return (
            (packed, complete, touched) if with_bytes else (packed, complete)
        )


def _counting(answer):
    def select(segments, ir, deadline_ms=None, *, with_bytes=False):
        ids, complete = answer(segments, ir, deadline_ms)
        if not with_bytes:
            return ids, complete
        return ids, complete, FAKE_PAGE * len(segments)

    return select


@pytest.fixture
def fake_ursadb(monkeypatch):
    """A fake ursadb. `select` returns every id its segments hold, unless
    a test sets `fake.select` to something else; `seen` records the
    segment ids and IR of each call."""
    fake = FakeUrsadb(open=FakeSegment, seen=[])

    def select_all(segments, ir, deadline_ms=None):
        fake.seen.append(([s.ids for s in segments], json.loads(ir)))
        return sorted({i for s in segments for i in s.ids}), True

    fake.select = select_all
    monkeypatch.setitem(sys.modules, "ursadb", fake)
    return fake


def test_parse_manifest():
    base, delta = SegmentSpec("/b", "a" * 64), SegmentSpec("/d", "b" * 64)
    good = {
        "version": 2,
        "base_segments": [base._asdict()],
        "delta_segments": [delta._asdict()],
    }
    assert indexbackend.parse_manifest(good) == [base, delta]
    for bad in [
        "not-a-dict",
        {**good, "version": 1},
        {"version": 2, "base_segments": []},
        {**good, "base_segments": [{"path": "", "sha256": "a" * 64}]},
        {**good, "base_segments": [{"path": "/x", "sha256": "bad"}]},
        {**good, "delta_segments": ["/x"]},
        {
            **good,
            "base_segments": [{"path": "/x", "sha256": "a" * 64, "size": -1}],
        },
        {
            **good,
            "base_segments": [
                {"path": "/x", "sha256": "a" * 64, "size": True}
            ],
        },
        {
            **good,
            "base_segments": [{"path": "/x", "sha256": "a" * 64, "size": "1"}],
        },
    ]:
        with pytest.raises(BackendError):
            indexbackend.parse_manifest(bad)


def test_resolve_ursadb_ir():
    job = Job(
        id="j1",
        status=JobStatus.processing,
        rule_name="r",
        rule_author="a",
        raw_yara="",
        submitted=0,
        files_limit=0,
        reference="",
        files_processed=0,
        files_matched=0,
        files_in_progress=0,
        total_files=0,
        files_errored=0,
        datasets_left=0,
        total_datasets=0,
        agents_left=0,
        ursadb_query="{616263}",
    )
    yx = YaraxJob(job_id=1, translation={"combined_ir": {"lit": "616263"}})
    assert json.loads(indexbackend.resolve_ursadb_ir(job, yx)) == {
        "lit": "616263"
    }
    # Without a stored IR it is a full scan, never a narrower one.
    assert indexbackend.resolve_ursadb_ir(job, None) == '"all"'
    empty = YaraxJob(job_id=1, translation={})
    assert indexbackend.resolve_ursadb_ir(job, empty) == '"all"'
    every = Job(**{**job.model_dump(), "ursadb_query": "{}"})
    assert indexbackend.resolve_ursadb_ir(every, yx) == '"all"'


def _count_opens(fake_ursadb):
    """Record each ursadb open."""
    opened = []

    def counting_open(path):
        opened.append(path)
        return FakeSegment(path)

    fake_ursadb.open = counting_open
    return opened


def test_open_segments_refuses_a_file_other_than_the_published(
    fake_ursadb, tmp_path
):
    with pytest.raises(BackendError, match="Cannot read segment"):
        indexbackend.open_segments(
            [SegmentSpec(str(tmp_path / "missing"), "0" * 64)]
        )
    path = tmp_path / "seg"
    path.write_text("[1, 2]")
    spec, _ = indexbackend.verify_segment(path)
    opened = _count_opens(fake_ursadb)
    with pytest.raises(BackendError, match="size mismatch"):
        indexbackend.open_segments([spec._replace(size=1)])

    def put(content):
        new = tmp_path / "new"
        new.write_bytes(content)
        os.replace(new, path)

    # Opened once per process while the file stays the same.
    (segment,) = indexbackend.open_segments([spec])
    assert indexbackend.open_segments([spec]) == [segment]
    assert len(opened) == 1

    # Another file of the same size at the path is refused, every time.
    put(b"[1, 3]")
    for _ in range(2):
        with pytest.raises(BackendError, match="digest mismatch"):
            indexbackend.open_segments([spec])

    # The published bytes back, as a new file, are opened again.
    put(b"[1, 2]")
    (segment,) = indexbackend.open_segments([spec])
    assert segment.ids == [1, 2] and len(opened) == 4

    path.unlink()
    indexbackend.open_segments([])
    assert str(path) not in indexbackend._OPEN


def test_admission_and_worker_share_one_open(fake_ursadb, tmp_path):
    path = tmp_path / "base"
    path.write_text("[1]")
    spec, _ = indexbackend.verify_segment(path)
    entry = spec._asdict()
    opened = _count_opens(fake_ursadb)
    session = MagicMock()
    answers(session, lambda *_: session.execute.return_value)
    session.execute.return_value.first.return_value = SimpleNamespace(
        agent_group="default",
        watermark=1,
        file_count=1,
        not_indexed=[],
        manifest={
            "version": 2,
            "base_segments": [entry],
            "delta_segments": [],
        },
    )
    session.execute.return_value.one.return_value = (1, Decimal(10))
    # The catalog's count up to the watermark.
    session.execute.return_value.scalar_one.return_value = 1
    pin = indexbackend.PinnedScope(["ursadb:gen:1"], 1, 1)
    assert price(session, pin, '"all"') == 10
    session.execute.return_value.one.return_value = (1, 1)  # all active

    session.exec.return_value.one.return_value = (1, None)  # no floor
    agent = MagicMock(group_id="default")
    agent.plugins.changes_bytes = False
    agent.db.session.return_value.__enter__.return_value = session
    claim = SimpleNamespace(
        job=MagicMock(pinned_ns=None, reuse_key=None),
        part=indexbackend.SELECT_PART,
        generation_id=1,
        tail_watermark=1,
        timeout=0,
        token="t",
        dataset_pk=1,
    )
    indexbackend.select_dataset(agent, claim, lambda: None, 10)
    agent.db.open_stream.assert_called_once_with(claim.job.id, "t", 1, ANY, 0)
    assert opened == [str(path)]


def test_real_ursadb_segment(tmp_path):
    ursadb = ursadb_or_skip()
    path = write_golden_segment(tmp_path / "golden.s2seg")
    spec, verified = indexbackend.verify_segment(path)
    assert verified.file_count == 4 and verified.capabilities == 15
    (segment,) = indexbackend.open_segments([spec])
    assert ursadb.select([segment], '{"lit":"68656c6c"}') == ([1000], True)
    ids, complete, touched = ursadb.select(
        [segment], '{"lit":"68656c6c"}', with_bytes=True
    )
    assert (ids, complete) == ([1000], True) and touched > 0

    # A damaged file still opens, but no answer comes from a damaged page.
    data = bytearray(path.read_bytes())
    data[4096:] = bytes(byte ^ 0xFF for byte in data[4096:-4096])
    data += path.read_bytes()[-4096:]
    path.write_bytes(bytes(data))
    (segment,) = indexbackend.open_segments([spec])
    with pytest.raises(ValueError, match="checksum"):
        ursadb.select([segment], '{"lit":"68656c6c"}')
    with pytest.raises(BackendError, match="verify"):
        indexbackend.verify_segment(path)

    # A file that grew past the manifest size fails immediately.
    original = write_golden_segment(tmp_path / "grow.s2seg")
    grown, _ = indexbackend.verify_segment(original)
    assert grown.size == original.stat().st_size
    with open(original, "ab") as fh:
        fh.write(b"trailing")
    with pytest.raises(BackendError, match="size mismatch"):
        indexbackend.open_segments([grown])


@pytest.fixture
def ursadb_hunt(database_url, monkeypatch, tmp_path):
    db, certifier = dbmodule.Database(), app.certifier
    db.engine = create_engine(database_url, pool_size=20)
    with db.engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
        conn.execute(
            text(
                "CREATE TYPE jobstatus AS ENUM ('done', 'new', "
                "'cancelled', 'processing', 'incomplete')"
            )
        )
    SQLModel.metadata.create_all(db.engine)
    monkeypatch.setattr(app, "db", db)
    config.app_config.mquery.clear_cache()
    # Batches of the same size however fast the scans are.
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_NS", 0)
    monkeypatch.setattr(metadata, "FINE_SLACK_NS", 0)
    monkeypatch.setattr(tasks, "Database", lambda *args: db)

    def plugins(manager, *args):
        manager.active_plugins = []
        manager.plugin_classes = []

    monkeypatch.setattr(tasks.PluginManager, "__init__", plugins)

    def inline(job, files, records, next_file):
        results, reply = conftest.scan_here(db, job, files, records)
        _, results.exact, results.told = reply
        return results

    monkeypatch.setattr(scanworker, "run", inline)
    db.register_active_agent("default", {}, [])
    db.set_config_key("Mquery", "query_allow_slow", "true")

    def add_files(specs, stored=False):
        """Write and register (name, content) files, raw or as
        stored samples."""
        entries, sources = [], {}
        for name, content in specs:
            path = tmp_path / name
            if stored:
                sources[f"{path}.zst"] = str(path)
                path, content = Path(f"{path}.zst"), samples.encode(content)
            path.write_bytes(content)
            entries.append(str(path))
        ids = db.register_catalog_files("default", entries, sources)
        return ids, entries

    def segment(name, ids):
        (tmp_path / name).write_text(json.dumps(list(ids)))
        return tmp_path / name

    def submit(raw_yara=RULE, full_run=False, files_limit=0, user=None):
        data = QueryRequestSchema(
            method="query",
            raw_yara=raw_yara,
            force_slow_queries=True,
            full_run=full_run,
            files_limit=files_limit,
        )
        token = {"preferred_username": user} if user else None
        return app.query(data, app.User(token)).query_hash

    def drain():
        while (claim := db.lease("default")) is not None:
            try:
                tasks.run_claim(db, "default", claim)
            except (RuntimeError, OSError):
                pass

    def matched(job_id):
        found = db.get_job_matches(job_id, limit=1000).matches
        return {m["file"] for m in found}

    yield SimpleNamespace(
        db=db,
        add_files=add_files,
        segment=segment,
        submit=submit,
        drain=drain,
        matched=matched,
    )
    config.app_config.mquery.clear_cache()
    config.app_config.webhook.clear_cache()
    certifier.submit(int).result()  # The next test drops the tables.
    db.engine.dispose()


@pytest.mark.parametrize(
    ("stored", "tail"), [(False, False), (True, False), (True, True)]
)
def test_a_long_history_slows_no_search_down(
    ursadb_hunt, fake_ursadb, monkeypatch, stored, tail
):
    """Postgres keeps the plans that it made while the tables were small."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    monkeypatch.setattr(indexbackend, "COUNT_STEP", 1)
    files = [("a", b"HIT"), ("b", b"no")]
    rest = [(f"b{n}", b"no") for n in range(2000)]
    ids, paths = hunt.add_files(rest if tail else files + rest, stored)
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    if tail:
        _, paths = hunt.add_files(files, stored)
    path = paths[0]
    fake_ursadb.select = lambda *_: ([] if tail else ids[:2], True)
    time.sleep(0.05)

    @event.listens_for(db.engine, "begin")
    def keep_the_first_plan(conn):  # As after some searches.
        conn.exec_driver_sql("SET LOCAL plan_cache_mode = force_generic_plan")

    def search(name):
        for _ in range(2):  # Again takes over what the first found.
            job_id = hunt.submit(RULE.replace("rule r", f"rule {name}"))
            hunt.drain()
            assert hunt.matched(job_id) == {path}
            assert db.get_job(job_id).certificate["coverage_ok"]

    search("a")
    with db.engine.begin() as conn:
        conn.execute(text("ANALYZE"))
    search("b")
    with db.engine.begin() as conn:
        for add in (
            "huntmatch SELECT id, n, '{}', '{}', '{}'",
            "match (job_id, file, context)"
            " SELECT job_id, CAST('f' || n AS bytea), '{}'",
        ):
            conn.execute(
                text(
                    f"INSERT INTO {add} FROM huntrange,"
                    " generate_series(10, 2000) AS n"
                )
            )
    with conftest.rows_read(db.engine) as read:
        search("c")
    assert max(read.values()) < 1000, read


@pytest.mark.parametrize("wrong", (None, "twice", "foreign", "hidden"))
def test_batches_of_two_groups_may_overlap(
    ursadb_hunt, fake_ursadb, monkeypatch, wrong
):
    """The certificate names each file once, in order, and each group's
    range gets that group's matches. It does not cover the search when a
    file is in two batches, or in one of the other group, nor when the one
    makes up for the other."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    db.register_active_agent("other", {}, [])
    root, ids = hunt.segment("s", []).parent, {"default": [], "other": []}
    for n, group in enumerate([*ids] * 3):
        (root / f"f{n}").write_bytes(b"HIT" if n < 4 else b"no")
        ids[group] += db.register_catalog_files(group, [str(root / f"f{n}")])
    for group, own in ids.items():
        db.publish_generation(group, own[-1], [hunt.segment(group, own)])
    time.sleep(0.05)
    evidence, exact = huntcertificate.scope_evidence, []

    def tampered(session, work):
        batches = session.exec(
            select(JobDelivery).where(JobDelivery.part == 0)
        )
        first, second = batches.all()
        mine = first.candidate_ids
        if wrong == "hidden":
            first.candidate_ids = [*mine[:2], 10**9]
            again = first.model_dump(exclude={"id", "candidate_ids", "part"})
            again = JobDelivery(**again, candidate_ids=mine[:1], part=1)
            session.add(again)
        elif wrong:
            first.candidate_ids = second.candidate_ids
        if wrong == "foreign":
            second.candidate_ids = mine
        session.flush()
        found = evidence(session, work)
        exact.append(found.exact_candidates)
        return found

    monkeypatch.setattr(huntcertificate, "scope_evidence", tampered)
    search = hunt.submit(SCAN_ALL)
    for group in ids:
        while (claim := db.lease(group)) is not None:
            tasks.run_claim(db, group, claim)
    record = db.get_job(search).certificate
    assert exact == [not wrong] and record["coverage_ok"] == (not wrong)
    assert record["candidate_count"] == (3 if wrong == "twice" else 6)
    if not wrong:
        every = sorted(ids["default"] + ids["other"])
        digest = huntcertificate.candidate_digest(every)
        assert record["candidate_digest"] == digest
        assert ledger(db, search) == [
            (own[-1], True, own[:2]) for own in ids.values()
        ]


def test_finished_hunt_certificate_replays_its_pinned_coverage(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    ids, paths = ursadb_hunt.add_files(
        [
            ("match", b"HIT"),
            ("excluded", b"no"),
            ("omitted", b"no"),
            ("old", b"HIT"),
        ]
    )
    db = ursadb_hunt.db
    generation = db.publish_generation(
        "default",
        ids[-1],
        [ursadb_hunt.segment("seg", [ids[0], ids[1], ids[3]])],
        not_indexed=[ids[2]],
    )
    assert indexer.recheck_raw(db, "default", ids[-1], 10) == 0
    assert db.retire_catalog_files([paths[-1]]) == 1
    monkeypatch.setattr(
        indexbackend, "resolve_ursadb_ir", lambda *args: '{"lit":"484954"}'
    )
    fake_ursadb.select = lambda *args: ([ids[0]], True)
    job_id = ursadb_hunt.submit(full_run=True)
    monkeypatch.setattr(huntcertificate, "MANY_IDS", 1)
    assert indexer.recheck_raw(db, "default", ids[-1], 10) == 0
    ursadb_hunt.drain()
    detail = app.job_info(job_id)
    assert detail.status == JobStatus.done
    cert = detail.certificate
    assert cert is not None
    assert cert["coverage_ok"]
    assert cert["engine_build_hash"] == yarax.engine_build_hash()
    assert (
        cert["manifest_hash"]
        == hashlib.sha256(
            json.dumps(
                {"default": generation.manifest}, sort_keys=True
            ).encode()
        ).hexdigest()
    )
    assert cert["candidate_count"] == 2
    assert cert["candidate_digest"] == huntcertificate.candidate_digest(
        [ids[0], ids[2]]
    )
    assert cert["outcome_counts"]["match"] == 1
    assert cert["outcome_counts"]["no_match"] == 1
    assert cert["outcome_counts"]["index_excluded"] == 1
    assert cert["raw_rows"] == cert["catalog_files"] == 3
    assert 0 < cert["raw_rechecked_ns"]["default"] <= cert["pinned_ns"]
    assert cert["retired_rows"] == cert["not_indexed_count"] == 1
    assert "not_indexed_ids" not in cert
    assert cert["not_indexed_sha256"] == huntcertificate.candidate_digest(
        [ids[2]]
    )
    assert db.get_job_matches(job_id).job.certificate == cert

    with db.session() as session:
        job = session.exec(select(Job).where(Job.id == job_id)).one()
        assert job.internal_id is not None
        assert (
            cert["rule_plan_hash"]
            == session.get(YaraxJob, job.internal_id).plan_hash
        )
        assert huntcertificate.verify(session, job_id)
        job.certificate = {**cert, "candidate_count": 3}
        session.flush()
        assert not huntcertificate.verify(session, job_id)
        job.certificate = cert
        session.flush()
        batch = session.exec(
            select(JobDelivery)
            .where(JobDelivery.job_id == job.internal_id)
            .where(JobDelivery.part >= 0)
        ).one()
        # The digest is kept in the certificate, so the IDs are dropped.
        assert batch.candidate_ids is None


@pytest.mark.parametrize(
    "fault", [None, "duplicate", "overlap", "outside", "foreign"]
)
@pytest.mark.parametrize("cursor", [False, True])
def test_raw_stream_certificate_checks_each_batch_against_the_pin(
    ursadb_hunt, monkeypatch, fault, cursor
):
    hunt, db = ursadb_hunt, ursadb_hunt.db
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 3)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_FILES", 3)
    ids, paths = hunt.add_files([(str(i), b"HIT") for i in range(7)])
    db.retire_catalog_files([paths[1]])
    ids.pop(1)  # A real gap within an otherwise ordered batch.
    job_id = hunt.submit(SCAN_ALL)
    later, _ = hunt.add_files([("later", b"HIT")])
    db.register_active_agent("other", {}, [])
    evidence, checked = huntcertificate.scope_evidence, []
    detail, lookups = huntcertificate._CHOSEN, []

    def lookup(*args, **kwargs):
        lookups.append(1)
        return detail(*args, **kwargs)

    def compare(session, work):
        first, second = session.exec(
            select(JobDelivery)
            .where(JobDelivery.part >= 0)
            .order_by(JobDelivery.part)
        ).all()
        if fault == "duplicate":
            first.candidate_ids = [ids[0], ids[0], ids[2]]
        elif fault == "overlap":
            second.candidate_ids = ids[2:5]
        elif fault == "outside":
            second.candidate_ids = [*ids[3:5], *later]
        elif fault == "foreign":
            second.agent_id = session.scalar(
                text("SELECT id FROM agentgroup WHERE name = 'other'")
            )
        session.flush()
        # Force the general membership check for comparison.
        with monkeypatch.context() as patch:
            patch.setattr(
                huntcertificate,
                "_RAW_STREAM",
                lambda *a, **kw: SimpleNamespace(scalar_one=lambda: 0),
            )
            expected = evidence(session, work)
        with monkeypatch.context() as patch:
            if cursor:
                patch.setattr(huntcertificate, "MANY_IDS", 1)
            patch.setattr(huntcertificate, "_CHOSEN", lookup)
            actual = evidence(session, work)
        checked.append(actual == expected)
        return actual

    monkeypatch.setattr(huntcertificate, "scope_evidence", compare)
    hunt.drain()
    assert checked == [True]
    cert = db.get_job(job_id).certificate
    assert cert["coverage_ok"] == (fault is None)
    if fault is None:
        assert cert["candidate_digest"] == huntcertificate.candidate_digest(
            ids
        )
        assert not lookups


def test_finished_hunt_certificate_digest_survives_rebatching(
    ursadb_hunt, monkeypatch
):
    ids, _ = ursadb_hunt.add_files([(str(i), b"HIT") for i in range(3)])
    job_ids = []
    for size in (1, 2):
        monkeypatch.setattr(dbmodule, "BATCH_SIZE", size)
        job_ids.append(ursadb_hunt.submit(full_run=True))
        ursadb_hunt.drain()
    left, right = [app.job_info(job_id).certificate for job_id in job_ids]
    assert left is not None and right is not None
    assert left["coverage_ok"] and right["coverage_ok"]
    assert left["candidate_count"] == right["candidate_count"] == len(ids)
    assert left["candidate_digest"] == right["candidate_digest"]


def test_completed_catalog_hunt_records_a_canary_miss(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    ids, _ = ursadb_hunt.add_files([("lost", b"needle"), ("real", b"needlex")])
    db = ursadb_hunt.db
    gen = db.publish_generation(
        "default", ids[-1], [ursadb_hunt.segment("seg", ids)]
    )
    assert indexer.recheck_raw(db, "default", ids[-1], 10) == 0
    real = {"lit": b"needlex".hex()}

    def select_ids(segments, ir, deadline):
        if json.loads(ir) == real:
            return ids[1:], True
        return ids, True

    fake_ursadb.select = select_ids
    monkeypatch.setattr(
        huntcertificate,
        "app_config",
        SimpleNamespace(canary=SimpleNamespace(enabled=True)),
    )
    job_id = ursadb_hunt.submit(
        'rule r { strings: $a = "needle" condition: $a }', full_run=True
    )
    with db.session() as session:
        job = session.exec(select(Job).where(Job.id == job_id)).one()
        internal_id = job.internal_id
        admitted = session.get(YaraxJob, internal_id)
        admitted.translation = {"combined_ir": real}
        job.ursadb_query = "{6e6565646c6578}"
        session.commit()
    ursadb_hunt.drain()
    certificate = db.get_job_detail(job_id).certificate
    assert certificate["canary"] == {
        "default": {
            "status": "pending",
            "generation_id": gen.id,
            "index_salt": reuse.INDEX_SALT,
        }
    }
    assert certificate["outcome_counts"]["index_excluded"] == 1
    monkeypatch.setattr(
        huntcanary,
        "_bounded",
        lambda audit: huntcanary._run(db, audit),
    )
    huntcanary._tick(db, "default")
    detail = db.get_job_detail(job_id)
    assert detail.status == JobStatus.done and detail.files_matched == 1
    report = detail.certificate["canary"]["default"]
    assert (
        report["status"] == "miss"
        and report["miss"]["catalog_file_id"] == ids[0]
    )
    assert huntcanary._claim(db, "default") is None


def test_a_canary_whose_draw_runs_out_of_budget_is_partial(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    ids, _ = ursadb_hunt.add_files([("lost", b"needle"), ("real", b"needlex")])
    db = ursadb_hunt.db
    db.publish_generation("default", ids[-1], [ursadb_hunt.segment("s", ids)])
    assert indexer.recheck_raw(db, "default", ids[-1], 10) == 0
    real = {"lit": b"needlex".hex()}
    fake_ursadb.select = lambda segments, ir, deadline: (
        ids[1:] if json.loads(ir) == real else ids,
        True,
    )
    monkeypatch.setattr(
        huntcertificate,
        "app_config",
        SimpleNamespace(canary=SimpleNamespace(enabled=True)),
    )
    monkeypatch.setattr(
        indexbackend, "resolve_ursadb_ir", lambda *args: json.dumps(real)
    )
    # Too wide to list, too many to list, and no CPU left to try ids.
    monkeypatch.setattr(canaryplan, "relax", lambda ir: "all")
    monkeypatch.setattr(huntcanary, "LIST_SIZE", 0)
    monkeypatch.setattr(huntcanary, "DRAW_CPU_SECONDS", -1)
    monkeypatch.setattr(
        huntcanary, "_bounded", lambda audit: huntcanary._run(db, audit)
    )
    job_id = ursadb_hunt.submit(
        'rule r { strings: $a = "needle" condition: $a }'
    )
    ursadb_hunt.drain()
    huntcanary._tick(db, "default")
    report = db.get_job_detail(job_id).certificate["canary"]["default"]
    assert (report["status"], report["sampled"]) == ("partial", 0)
    assert report["reason"] == "the draw ran out of budget"


@pytest.mark.parametrize(
    "wide, list_size", [(False, None), (True, None), (True, 0), (True, "slow")]
)
def test_a_canary_audits_the_exclusions_the_ledger_leaves_open(
    ursadb_hunt, fake_ursadb, monkeypatch, wide, list_size
):
    """The audit draws only from the files the search itself excluded:
    600 the ledger answers do not crowd out 8 new real misses. A relaxed
    plan too wide to list draws catalog ids: it lists the few the search
    answered itself, or, when there are too many to list, tries random
    ones."""
    db = ursadb_hunt.db
    if wide:
        monkeypatch.setattr(canaryplan, "relax", lambda ir: "all")
    if list_size == "slow":
        # Every catalog query takes a few ms: the listing is cut off.
        monkeypatch.setattr(huntcanary, "LIST_MS", 1)
        to_scan = indexbackend.to_scan
        slow = text("(SELECT count(*) FROM generate_series(1, 300000)) > 0")
        monkeypatch.setattr(
            indexbackend, "to_scan", lambda *args: and_(to_scan(*args), slow)
        )
    elif list_size is not None:
        monkeypatch.setattr(huntcanary, "LIST_SIZE", list_size)
    probes = []
    probe = huntcanary._probe
    monkeypatch.setattr(
        huntcanary, "_probe", lambda *args: probes.append(1) or probe(*args)
    )
    content = {}
    root = ursadb_hunt.segment("probe", []).parent

    def add(specs):
        entries, sources = [], {}
        for name, data in specs:
            path = root / (hashlib.sha256(data).hexdigest() + samples.SUFFIX)
            path.write_bytes(samples.encode(data))
            entries.append(str(path))
            sources[str(path)] = str(root / name)
        ids = db.register_catalog_files("default", entries, sources)
        content.update(zip(ids, (data for _, data in specs), strict=True))
        return ids

    real = {"lit": b"needlex".hex()}

    def select_ids(segments, ir, deadline):
        every = sorted({i for s in segments for i in s.ids})
        if json.loads(ir) == real:
            return [i for i in every if content[i] == b"needlex"], True
        return every, True

    fake_ursadb.select = select_ids
    monkeypatch.setattr(
        huntcertificate,
        "app_config",
        SimpleNamespace(canary=SimpleNamespace(enabled=True)),
    )
    monkeypatch.setattr(
        huntcanary, "_bounded", lambda audit: huntcanary._run(db, audit)
    )
    monkeypatch.setattr(
        indexbackend, "resolve_ursadb_ir", lambda *args: json.dumps(real)
    )
    rule = 'rule r { strings: $a = "needle" condition: $a }'
    old = add(
        [("f0", b"needlex")] + [(f"o{i}", b"zzz%d" % i) for i in range(600)]
    )
    db.publish_generation("default", old[-1], [ursadb_hunt.segment("g1", old)])
    first = ursadb_hunt.submit(rule)
    ursadb_hunt.drain()
    huntcanary._tick(db, "default")
    assert ledger(db, first)[0][1]  # Its range is closed.
    new = add([(f"n{i}", b"needle lost %d" % i) for i in range(8)])
    db.publish_generation(
        "default", new[-1], [ursadb_hunt.segment("g2", old + new)]
    )
    for _ in range(3):
        job_id = ursadb_hunt.submit(rule)
        ursadb_hunt.drain()
        job = db.get_job(job_id)
        counts = job.certificate["outcome_counts"]
        assert (job.candidates_reused, counts["index_excluded"]) == (1, 8)
        huntcanary._tick(db, "default")
        report = db.get_job_detail(job_id).certificate["canary"]["default"]
        assert report["status"] == "miss" and report["sampled"] == 8
        assert report["population"] == ("catalog" if wide else "relaxed")
        assert report["miss"]["catalog_file_id"] in new
        assert bool(probes) == (list_size is not None)
        # The miss revoked the plan's ledger. Forget it, and this search's
        # range: the next search reuses the first one's range.
        with db.session() as session:
            session.execute(
                text("DELETE FROM huntrange WHERE job_id = :job"),
                {"job": job.internal_id},
            )
            session.execute(text("DELETE FROM huntrevocation"))
            session.commit()


def _missing_index(hunt, fake_ursadb, monkeypatch):
    """Stored samples of which 9 hold "needle", and an index that, while
    `broken[0]`, leaves out all but one; the canary runs inline. Returns
    the rule, the switch and the generation's ids."""
    db = hunt.db
    content = {}
    root = hunt.segment("probe", []).parent
    real = {"lit": b"needle".hex()}
    broken = [True]

    def add(specs):
        entries, sources = [], {}
        for name, data in specs:
            path = root / (hashlib.sha256(data).hexdigest() + samples.SUFFIX)
            path.write_bytes(samples.encode(data))
            entries.append(str(path))
            sources[str(path)] = str(root / name)
        ids = db.register_catalog_files("default", entries, sources)
        content.update(zip(ids, (data for _, data in specs), strict=True))
        return ids

    def select_ids(segments, ir, deadline):
        every = sorted({i for s in segments for i in s.ids})
        if json.loads(ir) != real:
            return every, True
        if broken[0]:
            return [i for i in every if content[i] == b"needlex"], True
        return [i for i in every if b"needle" in content[i]], True

    fake_ursadb.select = select_ids
    monkeypatch.setattr(
        huntcertificate,
        "app_config",
        SimpleNamespace(canary=SimpleNamespace(enabled=True)),
    )
    monkeypatch.setattr(
        huntcanary, "_bounded", lambda audit: huntcanary._run(db, audit)
    )
    monkeypatch.setattr(
        indexbackend, "resolve_ursadb_ir", lambda *args: json.dumps(real)
    )
    ids = add(
        [("f0", b"needlex")]
        + [(f"n{i}", b"needle %d" % i) for i in range(8)]
        # 31 files the index leaves out: a draw of 32 takes every one.
        + [(f"o{i}", b"zzz%d" % i) for i in range(23)]
    )
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    return 'rule r { strings: $a = "needle" condition: $a }', broken, add


def run_selects(hunt):
    """Run claims while they are selects; the first other one stays
    leased and is returned: its search has selected and not closed."""
    while (claim := hunt.db.lease("default")) is not None:
        if claim.part != indexbackend.SELECT_PART:
            return claim
        tasks.run_claim(hunt.db, "default", claim)
    return None


def canary_miss(db, job_id):
    huntcanary._tick(db, "default")
    report = db.get_job_detail(job_id).certificate["canary"]["default"]
    assert report["status"] == "miss"


def rerun_finds_all(hunt, rule, broken):
    broken[0] = False
    rerun = hunt.submit(rule)
    hunt.drain()
    assert len(hunt.matched(rerun)) == 9
    assert hunt.db.get_job(rerun).candidates_reused == 0
    return rerun


def test_a_canary_miss_closes_the_plans_ledger(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """A miss proves the plan's index exclusions on the group wrong: once
    the index is fixed, a rerun finds every match and takes over nothing,
    and no later search of the plan leaves a range to reuse."""
    hunt = ursadb_hunt
    rule, broken, _ = _missing_index(hunt, fake_ursadb, monkeypatch)
    bad = hunt.submit(rule)
    hunt.drain()
    assert len(hunt.matched(bad)) == 1
    canary_miss(hunt.db, bad)
    rerun_finds_all(hunt, rule, broken)
    again = rerun_finds_all(hunt, rule, broken)
    assert ledger(hunt.db, again) == []


def test_a_canary_miss_hides_a_range_that_took_the_verdicts_over(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """A search that took the bad verdicts over before the canary ran
    holds them in a range of its own: that range is hidden too."""
    hunt = ursadb_hunt
    rule, broken, add = _missing_index(hunt, fake_ursadb, monkeypatch)
    bad = hunt.submit(rule)
    hunt.drain()
    add([("t0", b"zzz tail")])  # Else the first range has all it could.
    taker = hunt.submit(rule)
    hunt.drain()
    assert hunt.db.get_job(taker).candidates_reused > 0
    assert len(ledger(hunt.db, taker)) == 1
    canary_miss(hunt.db, bad)
    rerun_finds_all(hunt, rule, broken)


def test_a_retry_after_a_miss_takes_nothing_over(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """A search that took the bad verdicts over fails, and the canary runs
    before its retry: the retry selects anew, so it reads the miss."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    rule, broken, add = _missing_index(hunt, fake_ursadb, monkeypatch)
    bad = hunt.submit(rule)
    hunt.drain()
    add([("t0", b"zzz tail")])  # A batch to scan after the select.
    taker = hunt.submit(rule)
    held = run_selects(hunt)
    assert db.get_job(taker).candidates_reused > 0
    db.fail_attempt(taker, held.token, "worker trouble")
    canary_miss(db, bad)
    broken[0] = False
    db.watch_searches(db.get_job(taker).retry_at)
    hunt.drain()
    job = db.get_job(taker)
    assert job.status == JobStatus.done and job.attempt_no == 2
    assert len(hunt.matched(taker)) == 9
    assert job.candidates_reused == 0


@pytest.mark.parametrize("before_record", [False, True])
def test_a_search_selecting_before_a_miss_keeps_its_count_and_closes_nothing(
    ursadb_hunt, fake_ursadb, monkeypatch, before_record
):
    """A search that selected before the miss, even one that takes the
    matches over only after it, keeps the verdicts it counted on, with a
    certificate that verifies, but closes no range; one that selects
    after reads the miss. No two closes or misses share a place in the
    closing order."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    rule, broken, add = _missing_index(hunt, fake_ursadb, monkeypatch)
    bad = hunt.submit(rule)
    hunt.drain()
    add([("t0", b"zzz tail")])  # A batch to scan after the select.
    taker = hunt.submit(rule)
    if before_record:
        record = dbmodule.Database.record_select

        def late(self, *args, **kwargs):
            canary_miss(db, bad)
            return record(self, *args, **kwargs)

        monkeypatch.setattr(dbmodule.Database, "record_select", late)
        held = run_selects(hunt)
        monkeypatch.setattr(dbmodule.Database, "record_select", record)
    else:
        held = run_selects(hunt)
        canary_miss(db, bad)
    tasks.run_claim(db, "default", held)
    hunt.drain()
    job = db.get_job(taker)
    assert job.status == JobStatus.done and job.candidates_reused > 0
    assert hunt.matched(taker) == hunt.matched(bad)
    assert job.certificate["outcome_counts"]["reused"] > 0
    with db.session() as session:
        assert huntcertificate.verify(session, taker)
    assert ledger(db, taker) == []
    later = hunt.submit(rule)
    run_selects(hunt)
    with db.session() as session:
        places = (
            session.execute(
                text(
                    "SELECT closed_seq FROM huntrange WHERE closed"
                    " UNION ALL SELECT seq FROM huntrevocation"
                )
            )
            .scalars()
            .all()
        )
        revoked = session.execute(
            text("SELECT min(seq) FROM huntrevocation")
        ).scalar_one()
        seq = session.execute(
            select(Job.reuse_seq).where(Job.id == later)
        ).scalar_one()
    assert seq >= revoked and len(set(places)) == len(places)
    hunt.drain()
    # Another plan still closes its ranges, after the miss.
    other = hunt.submit('rule o { strings: $a = "zzz" condition: $a }')
    hunt.drain()
    with db.session() as session:
        closed = session.execute(
            select(HuntRange.closed_seq)
            .join(Job, col(Job.internal_id) == HuntRange.job_id)
            .where(Job.id == other)
        ).scalar_one()
    assert closed > revoked
    rerun_finds_all(hunt, rule, broken)


@pytest.mark.parametrize("bad_first", [True, False])
def test_a_search_beside_a_missed_one_closes_nothing(
    ursadb_hunt, fake_ursadb, monkeypatch, bad_first
):
    """A search of the plan that ran beside the missed one, reusing
    nothing, read the same wrong exclusions: its range is hidden too."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    rule, broken, _ = _missing_index(hunt, fake_ursadb, monkeypatch)
    bad = hunt.submit(rule)
    first = run_selects(hunt)
    beside = hunt.submit(rule)
    second = run_selects(hunt)
    for claim in (first, second) if bad_first else (second, first):
        tasks.run_claim(db, "default", claim)
    hunt.drain()
    assert db.get_job(beside).candidates_reused == 0
    canary_miss(db, bad)
    rerun_finds_all(hunt, rule, broken)


def test_a_pass_open_at_a_miss_closes_nothing(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """A miss stored after the search took its next pass still closes
    the ledger: the pass, which inherits the bad verdicts below its
    floor, closes no range."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    rule, broken, add = _missing_index(hunt, fake_ursadb, monkeypatch)
    bad = hunt.submit(rule)
    hunt.drain()
    first = ledger(db, bad)
    audit, _ = huntcanary._claim(db, "default")
    report = huntcanary._run(db, audit)
    assert report["status"] == "miss"
    add([("t0", b"zzz tail")])
    keep_live(bad)
    assert [closed for _, closed, _ in ledger(db, bad)] == [True, False]
    huntcanary._store(db, audit, report)
    hunt.drain()
    assert ledger(db, bad) == first
    rerun_finds_all(hunt, rule, broken)


def test_a_pass_after_a_miss_opens_no_range(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """A pass after the miss opens no range on the bad one below it."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    rule, broken, add = _missing_index(hunt, fake_ursadb, monkeypatch)
    bad = hunt.submit(rule)
    hunt.drain()
    first = ledger(db, bad)
    canary_miss(db, bad)
    add([("t0", b"zzz tail")])
    keep_live(bad)
    assert ledger(db, bad) == first
    hunt.drain()
    assert ledger(db, bad) == first
    rerun_finds_all(hunt, rule, broken)


def test_a_full_run_miss_closes_the_plans_ledger(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """A full run reuses nothing, but its index left out what the plan's
    ranges did: its miss closes the ledger as well."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    rule, broken, _ = _missing_index(hunt, fake_ursadb, monkeypatch)
    hunt.submit(rule)
    hunt.drain()
    with db.session() as session:  # Its own audit drew no lost file.
        session.execute(text("UPDATE jobagent SET canary_attempts = NULL"))
        session.commit()
    full = hunt.submit(rule, full_run=True)
    hunt.drain()
    canary_miss(db, full)
    rerun_finds_all(hunt, rule, broken)


def test_a_miss_revokes_the_salt_its_pass_selected_with(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """An audit claimed after an index salt bump draws from and revokes
    the ledger of the salt its pass ran with, not the new one."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    rule, _, add = _missing_index(hunt, fake_ursadb, monkeypatch)
    bad = hunt.submit(rule)
    hunt.drain()
    add([("z0", b"zzz new"), ("z1", b"zzz newer")])
    with db.session() as session:
        ids = sorted(session.exec(select(CatalogFile.id)).all())
    db.publish_generation("default", ids[-1], [hunt.segment("g2", ids)])
    taker = hunt.submit(rule)
    hunt.drain()
    salt = reuse.INDEX_SALT
    monkeypatch.setattr(reuse, "INDEX_SALT", salt + 1)
    monkeypatch.setattr(huntcanary, "INDEX_SALT", salt + 1)
    canary_miss(db, bad)
    with db.session() as session:
        salts = session.execute(
            text("SELECT index_salt FROM huntrevocation")
        ).all()
    assert salts == [(salt,)]
    # Only the taker's own files: its ledger answered the rest.
    huntcanary._tick(db, "default")
    report = db.get_job_detail(taker).certificate["canary"]["default"]
    assert (report["status"], report["sampled"]) == ("complete", 2)


def _wait_for_blocked(holder, thread):
    """Until `thread` waits for a lock of the connection `holder`."""
    waiting = text(
        "SELECT count(*) FROM pg_locks WHERE NOT granted"
        " AND pg_backend_pid() = ANY(pg_blocking_pids(pid))"
    )
    deadline = time.monotonic() + 10
    while not holder.execute(waiting).scalar_one():
        assert thread.is_alive() and time.monotonic() < deadline
        time.sleep(0.01)


def test_a_miss_takes_the_closing_order_last(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """A miss updates its search's rows before it takes the closing order,
    as a certificate does: a transaction that holds the search's rows and
    then waits for the closing order does not deadlock with it."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    rule, _, _ = _missing_index(hunt, fake_ursadb, monkeypatch)
    bad = hunt.submit(rule)
    hunt.drain()
    audit, _ = huntcanary._claim(db, "default")
    report = huntcanary._run(db, audit)
    with db.engine.connect() as other:
        other.execute(text("SET lock_timeout = '5s'"))
        other.execute(
            text("SELECT 1 FROM jobagent WHERE job_id = :job FOR UPDATE"),
            {"job": audit.job_id},
        )
        store = threading.Thread(
            target=huntcanary._store, args=(db, audit, report)
        )
        store.start()
        _wait_for_blocked(other, store)
        other.execute(
            text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": indexbackend.CLOSE_LOCK},
        )
        other.commit()
    store.join(10)
    assert not store.is_alive()
    canary = db.get_job_detail(bad).certificate["canary"]["default"]
    assert canary["status"] == "miss"
    with db.session() as session:
        assert (
            session.execute(
                text("SELECT count(*) FROM huntrevocation")
            ).scalar_one()
            == 1
        )


@pytest.mark.parametrize("pairs, refill", [(4, 16), (3, 2)])
def test_a_streamed_search_keeps_its_count_across_a_miss(
    ursadb_hunt, fake_ursadb, monkeypatch, pairs, refill
):
    """A search of every file counts what the ledger leaves it at its
    select and reads it a window at a time: a miss between windows does
    not change what it reads."""
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 1)
    monkeypatch.setattr(dbmodule, "BATCH_WINDOW", 1)
    monkeypatch.setattr(dbmodule, "STREAM_REFILL", refill)
    hunt, db = ursadb_hunt, ursadb_hunt.db
    # Raw files, scanned again, between the stored samples it reuses.
    ids = []
    for i in range(pairs):
        ids += hunt.add_files([(f"r{i}", b"x")])[0]
        ids += hunt.add_files([(f"s{i}", b"x")], stored=True)[0]
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    hunt.submit(raw_yara=EVERY_FILE_RULE)
    hunt.drain()
    job_id = hunt.submit(raw_yara=EVERY_FILE_RULE)
    tasks.run_claim(db, "default", db.lease("default"))
    with db.session() as session:
        session.execute(
            text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": indexbackend.CLOSE_LOCK},
        )
        session.execute(
            text(
                "INSERT INTO huntrevocation SELECT :seq, plan_hash,"
                " engine_build_hash, translator_key, :salt, 'default'"
                " FROM yaraxjob"
                " JOIN job ON job.internal_id = yaraxjob.job_id"
                " WHERE job.id = :id"
            ),
            dict(
                seq=session.execute(
                    select(indexbackend.last_place())
                ).scalar_one()
                + 1,
                salt=reuse.INDEX_SALT,
                id=job_id,
            ),
        )
        session.commit()
    hunt.drain()
    job = db.get_job(job_id)
    assert (job.status, job.candidates_reused) == (JobStatus.done, pairs)
    assert (job.files_processed, job.files_matched) == (pairs, 2 * pairs)


def test_a_canary_that_keeps_failing_is_given_up(
    ursadb_hunt, fake_ursadb, monkeypatch, caplog
):
    ids, _ = ursadb_hunt.add_files([("one", b"needle"), ("two", b"other")])
    db = ursadb_hunt.db
    db.publish_generation(
        "default", ids[-1], [ursadb_hunt.segment("seg", ids)]
    )
    assert indexer.recheck_raw(db, "default", ids[-1], 10) == 0
    fake_ursadb.select = lambda segments, ir, deadline: (ids[:1], True)
    monkeypatch.setattr(
        huntcertificate,
        "app_config",
        SimpleNamespace(canary=SimpleNamespace(enabled=True)),
    )
    first = ursadb_hunt.submit(
        'rule r { strings: $a = "needle" condition: $a }', full_run=True
    )
    second = ursadb_hunt.submit(
        'rule s { strings: $a = "needle" condition: $a }', full_run=True
    )
    internal = {}
    with db.session() as session:
        for job in session.exec(
            select(Job).where(col(Job.id).in_([first, second]))
        ):
            internal[job.id] = job.internal_id
            admitted = session.get(YaraxJob, job.internal_id)
            admitted.translation = {"combined_ir": {"lit": b"needle".hex()}}
            job.ursadb_query = "{6e6565646c65}"
        session.commit()
    ursadb_hunt.drain()

    def poison(audit):
        if audit.job_id == internal[first]:
            raise RuntimeError("poison")
        return {"status": "complete"}

    monkeypatch.setattr(huntcanary, "_bounded", poison)
    with pytest.raises(RuntimeError):
        huntcanary._tick(db, "default")
    # The next tick moves on to the other hunt.
    huntcanary._tick(db, "default")
    assert (
        db.get_job_detail(second).certificate["canary"]["default"]["status"]
        == "complete"
    )
    for _ in range(huntcanary.MAX_ATTEMPTS - 1):
        with pytest.raises(RuntimeError):
            huntcanary._tick(db, "default")
    huntcanary._tick(db, "default")
    report = db.get_job_detail(first).certificate["canary"]["default"]
    assert report["status"] == "unavailable"
    assert "failed 3 times" in report["reason"]
    assert any("Canary audit unavailable" in r.message for r in caplog.records)
    assert huntcanary._claim(db, "default") is None


def test_unsuccessful_hunts_have_no_certificate(ursadb_hunt):
    _, (path,) = ursadb_hunt.add_files([("missing", b"HIT")])
    os.unlink(path)
    cancelled = ursadb_hunt.submit()
    ursadb_hunt.db.cancel_job(cancelled)
    incomplete = ursadb_hunt.submit()
    ursadb_hunt.drain()
    with ursadb_hunt.db.session() as session:
        for job_id, status in (
            (cancelled, JobStatus.cancelled),
            (incomplete, JobStatus.incomplete),
        ):
            detail = app.job_info(job_id)
            assert detail.status == status
            assert detail.certificate is None
            assert not huntcertificate.verify(session, job_id)


def test_pinned_generation_survives_publish_and_retry(
    ursadb_hunt, fake_ursadb
):
    """A search pinned on generation N, base and delta segments plus its
    tail, stays on N after N+1 is published, on a retry too."""
    ids, paths = ursadb_hunt.add_files(
        [
            ("base", b"HIT base"),
            ("delta", b"HIT delta"),
            ("tail", b"HIT tail"),
            ("decoy", b"nothing"),
        ]
    )
    base = ursadb_hunt.segment("base.seg", ids[:1])
    delta = ursadb_hunt.segment("delta.seg", ids[1:2])
    ursadb_hunt.db.publish_generation("default", ids[1], [base], [delta])

    select_all, calls = fake_ursadb.select, []

    def incomplete_once(segments, ir, deadline_ms=None):
        if deadline_ms is None:  # A publish.
            return select_all(segments, ir)
        assert deadline_ms > 0
        calls.append([s.ids for s in segments])
        if len(calls) == 1:
            return [], False
        return select_all(segments, ir)

    fake_ursadb.select = incomplete_once
    first = ursadb_hunt.submit()
    ursadb_hunt.drain()
    job = ursadb_hunt.db.get_job(first)
    assert job.status == JobStatus.incomplete and job.retry_at is not None

    more, new_paths = ursadb_hunt.add_files([("new", b"HIT gen2")])
    gen2 = ursadb_hunt.segment("gen2.seg", [ids[2], ids[3], more[0]])
    ursadb_hunt.db.publish_generation("default", more[0], [base, delta, gen2])
    second = ursadb_hunt.submit()
    ursadb_hunt.db.watch_searches(job.retry_at)
    ursadb_hunt.drain()

    job = ursadb_hunt.db.get_job(first)
    assert job.status == JobStatus.done and job.attempt_no == 2
    assert job.total_files == 4
    assert ursadb_hunt.matched(first) == set(paths[:3])
    assert ursadb_hunt.db.get_job(second).status == JobStatus.done
    assert ursadb_hunt.matched(second) == set(paths[:3] + new_paths)
    assert len(calls) == 3 and calls.count([ids[:1], ids[1:2]]) == 2


@pytest.mark.parametrize(
    "fault",
    ["deadline", "error", "panic", "missing_catalog", "rewritten", "unpinned"],
)
def test_ursadb_faults_never_complete(ursadb_hunt, fake_ursadb, fault):
    ids, _ = ursadb_hunt.add_files([("sample", b"HIT")])
    seg = ursadb_hunt.segment("seg", ids)
    ursadb_hunt.db.publish_generation("default", ids[0], [seg])

    def fail(*args):
        if fault == "error":
            raise ValueError("unsupported IR")
        if fault == "panic":
            raise PanicException("boom")
        return ([999999], True) if fault == "missing_catalog" else ([], False)

    if fault == "rewritten":
        seg.chmod(0o644)
        seg.write_text(json.dumps(ids + [5]))
    elif fault != "unpinned":
        fake_ursadb.select = fail
    job_id = ursadb_hunt.submit()
    if fault == "unpinned":
        # A search the ursadb path takes without an ursadb pin must not pass for
        # one that found nothing.
        with ursadb_hunt.db.session() as session:
            session.execute(text("UPDATE jobagent SET tail_watermark = NULL"))
            session.commit()
    ursadb_hunt.drain()
    job = ursadb_hunt.db.get_job(job_id)
    assert job.status == JobStatus.incomplete
    assert job.error


def test_retired_files_are_excluded_from_indexed_and_tail_candidates(
    ursadb_hunt, fake_ursadb
):
    ids, paths = ursadb_hunt.add_files([(str(i), b"HIT") for i in range(4)])
    seg = ursadb_hunt.segment("seg", ids[:2])
    ursadb_hunt.db.publish_generation("default", ids[1], [seg])
    assert ursadb_hunt.db.retire_catalog_files(paths[::2]) == 2
    job_id = ursadb_hunt.submit()
    ursadb_hunt.drain()
    job = ursadb_hunt.db.get_job(job_id)
    assert (job.status, job.files_retired) == (JobStatus.done, 2)
    assert ursadb_hunt.matched(job_id) == set(paths[1::2])


def test_a_hunt_records_the_bytes_it_read_from_disk(ursadb_hunt, fake_ursadb):
    """What a search reads is the files' size on disk (a stored sample
    compressed), apart from the bytes it scans (decoded)."""
    padding = b"x" * 5000
    ids, paths = ursadb_hunt.add_files(
        [("a", b"HIT a" + padding), ("c", b"no" + padding)]
    )
    more, stored = ursadb_hunt.add_files(
        [("b", b"HIT b" + padding), ("d", b"no" + padding)], stored=True
    )
    ursadb_hunt.db.publish_generation(
        "default", more[-1], [ursadb_hunt.segment("g1", ids + more)]
    )
    job_id = ursadb_hunt.submit()
    ursadb_hunt.drain()
    detail = ursadb_hunt.db.get_job_detail(job_id)
    assert detail.status == JobStatus.done and detail.files_matched == 2
    compressed = sum(Path(path).stat().st_size for path in stored)
    on_disk = sum(Path(path).stat().st_size for path in paths) + compressed
    assert compressed < 1000
    assert detail.accounting.bytes_read == on_disk
    assert detail.accounting.bytes_scanned == 2 * (5 + 2 + 2 * 5000)
    assert detail.accounting.bytes_read < detail.accounting.bytes_scanned


def test_a_hunt_records_the_index_bytes_its_selects_read(
    ursadb_hunt, fake_ursadb
):
    """Each select adds the index bytes ursadb says it read."""
    ids, _ = ursadb_hunt.add_files([("a", b"HIT a"), ("b", b"HIT b")])
    base = ursadb_hunt.segment("base", ids[:1])
    delta = ursadb_hunt.segment("delta", ids[1:])
    ursadb_hunt.db.publish_generation("default", ids[-1], [base], [delta])
    job_id = ursadb_hunt.submit()
    ursadb_hunt.drain()
    detail = ursadb_hunt.db.get_job_detail(job_id)
    assert detail.status == JobStatus.done and detail.files_matched == 2
    selects = [call for call in fake_ursadb.seen if call[1] != "all"]
    assert len(selects) == 1
    assert detail.accounting.index_bytes == 2 * FAKE_PAGE


def ledger(db, job_id):
    """The ranges a search left: (last id, closed, the catalog ids of its
    match rows)."""
    with db.session() as session:
        ranges = session.execute(
            text(
                "SELECT r.id, r.last_id, r.closed FROM huntrange r"
                " JOIN job j ON j.internal_id = r.job_id WHERE j.id = :id"
                " ORDER BY r.id"
            ),
            {"id": job_id},
        ).all()
        return [
            (
                last,
                closed,
                session.execute(
                    text(
                        "SELECT catalog_file_id FROM huntmatch"
                        " WHERE range_id = :id ORDER BY 1"
                    ),
                    {"id": id},
                )
                .scalars()
                .all(),
            )
            for id, last, closed in ranges
        ]


def test_a_rerun_reuses_final_outcomes_of_stored_samples(
    ursadb_hunt, fake_ursadb
):
    """A done search closes its range, with a row for each match. A
    rerun of the same plan takes over the outcomes of stored samples, a
    match with its match row, and scans new files and raw paths, which
    can be written over. It finds what a full run finds."""
    ids, stored = ursadb_hunt.add_files(
        [("a", b"HIT a"), ("b", b"nothing"), ("c", b"nothing")], stored=True
    )
    raw_ids, raw = ursadb_hunt.add_files([("d", b"nothing"), ("e", b"HIT e")])
    ursadb_hunt.db.publish_generation(
        "default", raw_ids[-1], [ursadb_hunt.segment("g1", ids + raw_ids)]
    )
    first = ursadb_hunt.submit()
    ursadb_hunt.drain()
    assert ledger(ursadb_hunt.db, first) == [
        (raw_ids[-1], True, [ids[0], raw_ids[1]])
    ]
    new, more = ursadb_hunt.add_files([("f", b"HIT f")], stored=True)
    Path(raw[0]).write_bytes(b"HIT d")
    rerun, full = ursadb_hunt.submit(), ursadb_hunt.submit(full_run=True)
    ursadb_hunt.drain()
    job = ursadb_hunt.db.get_job(rerun)
    assert (job.status, job.total_files, job.candidates_reused) == (
        JobStatus.done,
        3,
        3,
    )
    assert job.certificate["outcome_counts"]["reused"] == 3
    assert job.certificate["coverage_ok"]
    assert ursadb_hunt.db.get_job(full).total_files == 6
    assert ursadb_hunt.matched(rerun) == ursadb_hunt.matched(full)
    with ursadb_hunt.db.session() as session:
        attributed = session.execute(
            text("SELECT DISTINCT catalog_file_id, file FROM match")
        ).all()
    assert {(cid, os.fsdecode(bytes(f))) for cid, f in attributed} == {
        (ids[0], stored[0]),
        (raw_ids[0], raw[0]),
        (raw_ids[1], raw[1]),
        (new[0], more[0]),
    }


def test_a_batch_knows_its_files_whatever_their_names(
    ursadb_hunt, fake_ursadb
):
    """Names, sources and stamps of a batch are read as a few long values:
    no byte of a name moves another file's, and what a file lacks stays
    its own."""
    names = "a b", "new\nline", '{"x",\\y}', "\udcff\udcfe", "é", "NULL", "''"
    hunt, db = ursadb_hunt, ursadb_hunt.db
    _, raw = hunt.add_files([(name, b"r") for name in names])
    _, stored = hunt.add_files([(f"s{n}", b"s") for n in names], stored=True)
    ids, paths = hunt.add_files([("old", b"o"), ("large", b"l")])
    change = "UPDATE catalogfile SET {} WHERE id = {}"
    with db.engine.begin() as conn:
        lost = "raw_stamp = NULL, size = NULL"
        conn.execute(text(change.format(lost, ids[0])))
        conn.execute(text(change.format("size = 1000000000", ids[1])))
    hunt.submit(SCAN_ALL)
    tasks.run_claim(db, "default", db.lease("default"))
    claim = db.lease("default")
    assert claim.files == raw + stored + paths
    sources, stamps, large = claim.known
    assert claim.known == db.sources_and_stamps(claim.files, "default")
    assert sources == {path: path.removesuffix(".zst") for path in stored}
    assert list(stamps) == [*raw, paths[1]] and large == paths
    assert stamps == {path: filerecord.stamp(os.stat(path)) for path in stamps}


def test_batches_are_cut_by_files_and_bytes():
    split = dbmodule._split
    bytes = [5, 0, None, 5, 9, 1, 1, 30, 1]
    assert split(bytes, [4, 4, 4], None) == [(0, 4), (4, 8), (8, 9)]
    assert split(bytes, [4, 2], None) == [(0, 4), (4, 6)]
    # Full with 10 bytes, but with no fewer files than asked for.
    assert split(bytes, [9] * 9, 10) == [(0, 4), (4, 6), (6, 8), (8, 9)]
    assert split(bytes, [9] * 9, 10, 3) == [(0, 4), (4, 7), (7, 9)]
    assert split(bytes, [3] * 9, 10, 5) == [(0, 3), (3, 6), (6, 9)]
    assert split([], [4], 10) == split(bytes, [], 10) == []


def scans(monkeypatch):
    """The names given to scan processes from here on."""
    real, seen = tasks.Agent.execute_yara, []

    def scan(agent, job, files, *rest):
        seen.extend(files)
        return real(agent, job, files, *rest)

    monkeypatch.setattr(tasks.Agent, "execute_yara", scan)
    return seen


SCAN_ALL = 'rule all_of { strings: $a = "HIT" condition: $a or filesize > 40 }'


@pytest.mark.parametrize("streamed", (True, False))
def test_a_rerun_scans_only_raw_files_that_changed(
    ursadb_hunt, fake_ursadb, monkeypatch, streamed
):
    """A raw file with the stamp it was registered with, then and now,
    keeps the verdict of the earlier search, its match row and all. One
    that was written, replaced, touched or lost since is scanned. A full
    run takes nothing over."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    names = ("same", "hit", "written", "replaced", "touched", "lost")
    ids, paths = hunt.add_files(
        [(name, b"HIT" if name == "hit" else b"no") for name in names]
    )
    db.publish_generation("default", ids[-1], [hunt.segment("g1", ids)])
    rule = SCAN_ALL if streamed else RULE
    time.sleep(0.05)  # Older than the search by more than a clock tick.
    seen = scans(monkeypatch)
    first = hunt.submit(rule)
    hunt.drain()
    assert set(seen) == set(paths)
    by_name = dict(zip(names, paths, strict=True))

    seen.clear()
    again = hunt.submit(rule)
    hunt.drain()
    job = db.get_job_detail(again)
    assert not seen and job.status == JobStatus.done
    assert job.certificate["coverage_ok"] and job.total_files == len(ids)
    rows = "matches", "file", "meta", "context", "sha256"

    def found(job_id):
        return [
            {k: v for k, v in match.items() if k in rows}
            for match in db.get_job_matches(job_id, limit=100).matches
        ]

    assert found(again) == found(first) != []

    Path(by_name["written"]).write_bytes(b"HI")
    other = Path(by_name["replaced"] + ".new")
    other.write_bytes(b"no")
    other.rename(by_name["replaced"])
    os.utime(by_name["touched"])
    Path(by_name["lost"]).unlink()
    rerun = hunt.submit(rule)
    hunt.drain()
    assert set(seen) == {
        by_name[name] for name in ("written", "replaced", "touched", "lost")
    }
    assert hunt.matched(rerun) == {by_name["hit"]}

    seen.clear()
    hunt.submit(rule, full_run=True)
    hunt.drain()
    assert set(seen) == set(paths)


def test_batches_ask_only_for_earlier_verdicts_there_are(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """None of the first search does. Those of the next one, which has its
    verdicts, all do."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    for size in "BATCH_SIZE", "STREAM_BATCH_FILES", "SWEEP_BATCH_FILES":
        monkeypatch.setattr(dbmodule, size, 1)
    ids, paths = hunt.add_files([(f"f{i}", b"no") for i in range(3)])
    db.publish_generation("default", ids[-1], [hunt.segment("g1", ids)])
    time.sleep(0.05)
    seen, asked = scans(monkeypatch), []
    session, earlier = db.session, reuse.earlier

    def spy(agent, claim, files):
        with monkeypatch.context() as patch:
            patch.setattr(
                db, "session", lambda: asked.append(claim.part) or session()
            )
            return earlier(agent, claim, files)

    monkeypatch.setattr(reuse, "earlier", spy)
    hunt.submit(SCAN_ALL)
    hunt.drain()
    assert (asked, seen) == ([], paths)
    hunt.submit(SCAN_ALL)
    hunt.drain()
    assert (asked, seen) == ([0, 1, 2], paths)


def revoke(session, range):
    """As a canary does that found a miss in it."""
    ledger = "plan_hash", "engine_build_hash", "translator_key", "index_salt"
    same = {key: getattr(range, key) for key in (*ledger, "agent_group")}
    session.add(HuntRevocation(seq=range.closed_seq + 1, **same))


def test_a_miss_of_one_rule_leaves_the_verdicts_of_others(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, paths = hunt.add_files([("a", b"HIT a"), ("b", b"no")])
    db.publish_generation("default", ids[-1], [hunt.segment("g1", ids)])
    time.sleep(0.05)
    missed = SCAN_ALL.replace("all_of", "missed")
    seen = scans(monkeypatch)
    for rule in SCAN_ALL, missed:
        hunt.submit(rule)
        hunt.drain()
    with db.session() as session:
        last = select(HuntRange).order_by(col(HuntRange.closed_seq).desc())
        revoke(session, session.exec(last).first())
        session.commit()
    seen.clear()
    hunt.submit(missed)
    hunt.drain()
    assert seen == paths
    again = hunt.submit(SCAN_ALL)
    hunt.drain()
    assert seen == paths
    counts = db.get_job(again).certificate["outcome_counts"]
    assert (counts["match"], counts["no_match"]) == (1, 1)


def test_matches_that_are_taken_over_stand_in_the_order_of_the_files(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, paths = hunt.add_files([(name, b"HIT") for name in "abc"])
    db.publish_generation("default", ids[-1], [hunt.segment("g1", ids)])
    time.sleep(0.05)
    seen = scans(monkeypatch)
    for scanned in paths, paths[1:2]:
        search = hunt.submit(SCAN_ALL)
        hunt.drain()
        found = db.get_job_matches(search, limit=9).matches
        assert [match["file"] for match in found] == paths
        assert seen == scanned
        seen.clear()
        Path(paths[1]).write_bytes(b"another HIT")
        time.sleep(0.05)


@pytest.mark.parametrize(
    "case", ("young", "changed", "old", "revoked", "unlike")
)
def test_a_raw_verdict_needs_proof_of_its_file(
    ursadb_hunt, fake_ursadb, monkeypatch, case
):
    """Nothing is taken over for a file stamped too close to the earlier
    search to say which came first, from a range with a file that was not
    the registered one, that does not say, or that a miss revoked, or by
    a worker set up unlike the one the search was admitted for."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, paths = hunt.add_files([("a", b"HIT a"), ("b", b"no")])
    db.publish_generation("default", ids[-1], [hunt.segment("g1", ids)])
    if case == "changed":
        Path(paths[1]).write_bytes(b"HIT b")
    if case == "young":
        monkeypatch.setattr(metadata, "FINE_SLACK_NS", 10**12)
        monkeypatch.setattr(metadata, "COARSE_SLACK_NS", 10**12)
    else:
        time.sleep(0.05)
    first = hunt.submit(SCAN_ALL)
    hunt.drain()
    with db.session() as session:
        [range] = session.exec(select(HuntRange)).all()
        assert range.closed and range.raw == (case != "changed")
        if case == "old":
            range.raw = None
        if case == "revoked":
            revoke(session, range)
        session.commit()
    if case == "unlike":
        monkeypatch.setattr(reuse, "vouches", lambda *_: False)
    seen = scans(monkeypatch)
    again = hunt.submit(SCAN_ALL)
    hunt.drain()
    assert set(seen) == set(paths)
    assert hunt.matched(again) == hunt.matched(first)


@pytest.fixture
def blurred(monkeypatch):
    """File stamps that do not show a write, as when it comes in the same
    tick of the file system's clock. Only the real ctime does."""
    monkeypatch.setattr(
        filerecord, "stamp", lambda info: f"0:{info.st_ino}:{info.st_size}"
    )


def test_a_raw_file_is_older_than_every_search_that_may_have_scanned_it(
    ursadb_hunt, fake_ursadb, blurred
):
    """The second search scans the file, as it was written after the first
    began. The third must not take the first one's match of it."""
    hunt = ursadb_hunt
    ids, paths = hunt.add_files([("a", b"HIT"), ("b", b"no")])
    hunt.db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    time.sleep(0.05)
    for content, found in (b"HIT", {paths[0]}), (b"no!", set()), (None, set()):
        if content and found == set():
            Path(paths[0]).write_bytes(content)
            time.sleep(0.05)
        search = hunt.submit(SCAN_ALL)
        hunt.drain()
        assert hunt.matched(search) == found


@pytest.mark.parametrize("hours, scanned", ((-1, [0]), (1, [])))
def test_a_wider_range_that_is_older_counts_as_well(
    tmp_path, monkeypatch, hours, scanned
):
    """It may be the one that scanned the file, before it was written."""
    path = tmp_path / "file"
    path.write_bytes(b"new")
    info, hour = path.stat(), 3600 * 10**9
    pins = [(9, info.st_ctime_ns + hours * hour), (5, info.st_ctime_ns + hour)]
    found = SimpleNamespace(pins=pins, matches=None)
    monkeypatch.setattr(
        reuse, "_EARLIER", lambda *_, **__: MagicMock(first=lambda: found)
    )
    monkeypatch.setattr(reuse, "vouches", lambda *_: True)
    claim = MagicMock(ids=[3], reach=9, ledger=(1, 2, 3, 4))
    claim.known = {}, {str(path): filerecord.stamp(info)}
    assert reuse.earlier(MagicMock(), claim, [str(path)]) == (scanned, {})


@pytest.mark.parametrize("seen", (True, False))
def test_a_pass_vouches_for_no_file_below_its_floor(
    ursadb_hunt, fake_ursadb, blurred, seen
):
    """A pass of a search kept live scans new files only. A file the first
    pass scanned that was written since (its stamp does not show it), or
    was not the registered one then, is scanned again."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, paths = hunt.add_files([("a", b"no!"), ("b", b"no")])
    db.publish_generation("default", ids[-1], [hunt.segment("g1", ids)])
    if not seen:
        Path(paths[1]).write_bytes(b"longer")
    time.sleep(0.05)
    live = hunt.submit(SCAN_ALL)
    hunt.drain()
    if seen:
        Path(paths[0]).write_bytes(b"HIT")
        time.sleep(0.05)
    hunt.add_files([("c", b"no")])
    keep_live(live)
    hunt.drain()
    with db.session() as session:
        raw = session.exec(select(HuntRange.raw).order_by(HuntRange.id)).all()
    assert raw == [seen, seen]
    rerun = hunt.submit(SCAN_ALL)
    hunt.drain()
    assert hunt.matched(rerun) == ({paths[0]} if seen else set())


def test_a_raw_range_answers_only_for_its_files(
    ursadb_hunt, fake_ursadb, monkeypatch, tmp_path
):
    """Not for a file added after it, one its index left out that had
    changed before, or one retired before it that this search still has."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    late = tmp_path / "late"
    late.write_bytes(b"HIT late")
    ids, (gone, *paths) = hunt.add_files(
        [("gone", b"HIT g"), ("a", b"HIT a"), ("left out", b"no")]
    )
    db.publish_generation("default", ids[-1], [hunt.segment("g1", ids)])
    Path(paths[1]).write_bytes(b"HIT o")
    time.sleep(0.05)
    monkeypatch.setattr(
        indexbackend, "resolve_ursadb_ir", lambda *_: '{"lit":"484954"}'
    )
    fake_ursadb.select = lambda *_: ([ids[1]], True)
    monkeypatch.setattr(indexbackend, "select_small", lambda *_: None)

    def hold(state):
        with db.engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE jobdelivery SET state = :state WHERE job_id ="
                    " (SELECT internal_id FROM job WHERE id = :id)"
                ),
                dict(state=state, id=early),
            )

    early = hunt.submit()
    hold("waiting")
    db.retire_catalog_files([gone])
    first = hunt.submit()
    hunt.drain()
    assert hunt.matched(first) == {paths[0]}
    fake_ursadb.select = lambda segments, *_: (
        sorted({i for s in segments for i in s.ids}),
        True,
    )
    hold("queued")
    hunt.drain()
    assert hunt.matched(early) == {gone, *paths}
    more = db.register_catalog_files("default", [str(late)])
    db.publish_generation(
        "default", more[-1], [hunt.segment("g2", ids + more)]
    )
    again = hunt.submit()
    hunt.drain()
    assert hunt.matched(again) == {*paths, str(late)}


@pytest.mark.parametrize("workers", (1, 16))
def test_a_repeated_full_scan_is_read_to_its_end(
    ursadb_hunt, fake_ursadb, monkeypatch, workers
):
    """Its batches are large, but each refill still queues the one whose
    end brings the next refill."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    monkeypatch.setattr(dbmodule, "SWEEP_BATCH_FILES", 4)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_FILES", 2)
    monkeypatch.setattr(dbmodule.Database, "_live_workers", lambda *_: workers)
    ids, _ = hunt.add_files([(f"f{i}", b"no") for i in range(120)])
    db.publish_generation("default", ids[-1], [hunt.segment("g1", ids)])
    time.sleep(0.05)
    for batches in 60, 30:
        search = hunt.submit(SCAN_ALL)
        hunt.drain()
        job = db.get_job(search)
        assert job.status == JobStatus.done
        with db.session() as session:
            parts = session.exec(
                select(JobDelivery.part)
                .where(JobDelivery.job_id == job.internal_id)
                .where(JobDelivery.part >= 0)
            ).all()
        assert len(parts) == batches


def test_batches_of_a_repeat_grow_with_their_speed(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    hunt, db = ursadb_hunt, ursadb_hunt.db
    monkeypatch.setattr(dbmodule, "SWEEP_BATCH_FILES", 4)
    monkeypatch.setattr(dbmodule.Database, "_live_workers", lambda *_: 1)
    ids, _ = hunt.add_files([(f"f{i}", b"no") for i in range(120)])
    db.publish_generation("default", ids[-1], [hunt.segment("g1", ids)])
    time.sleep(0.05)
    hunt.submit(SCAN_ALL)
    hunt.drain()
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_FILES", 2)
    monkeypatch.setattr(dbmodule, "STREAM_BATCH_NS", 3600 * 10**9)
    job = db.get_job(hunt.submit(SCAN_ALL))
    hunt.drain()
    with db.session() as session:
        counts = session.exec(
            select(JobDelivery.count)
            .where(JobDelivery.job_id == job.internal_id)
            .where(JobDelivery.part >= 0)
            .order_by(col(JobDelivery.part))
        ).all()
    assert counts[:6] == [4] * 6 and sum(counts) == 120
    assert max(counts) > 20
    assert db.get_job(job.id).certificate["coverage_ok"]


def test_a_repeat_that_adds_nothing_leaves_no_range(ursadb_hunt, fake_ursadb):
    """A closed range has every answer of a search sent again, so another
    copy of its matches is not kept. A search leaves a range of its own when
    it answers for more files, or for raw ones where the others can't."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    old, _ = hunt.add_files([("s", b"HIT s"), ("t", b"no")], stored=True)
    raw, _ = hunt.add_files([("a", b"HIT a"), ("b", b"no")])
    db.publish_generation("default", raw[-1], [hunt.segment("g", old + raw)])
    time.sleep(0.05)

    def search():
        job_id = hunt.submit(SCAN_ALL)
        hunt.drain()
        assert db.get_job(job_id).certificate["coverage_ok"]
        return hunt.matched(job_id), ledger(db, job_id)

    found, kept = search()
    assert len(found) == 2 and kept == [(raw[-1], True, [old[0], raw[0]])]
    for _ in range(2):
        assert search() == (found, [])
    more, (path,) = hunt.add_files([("c", b"HIT c")])
    found.add(path)
    kept = [(more[0], True, [old[0], raw[0], more[0]])]
    assert search() == (found, kept)
    for other in (
        "raw = NULL",  # As a release without them left it.
        "closed = false",
        "last_id = last_id - 1",
        "pinned_ns = 2 * pinned_ns",
        "plan_hash = 'other'",
        "engine_build_hash = 'other'",
        "translator_key = 'other'",
        "index_salt = index_salt + 1",
        "agent_group = 'other'",
    ):
        with db.engine.begin() as conn:
            conn.execute(text(f"UPDATE huntrange SET {other}"))
        assert search() == (found, kept), other
        assert search() == (found, [])


@pytest.mark.parametrize("waited", (True, False))
def test_a_repeated_full_scan_waits_for_the_range_about_to_close(
    ursadb_hunt, fake_ursadb, monkeypatch, waited
):
    """Sent while the certificate of the first is being stored, it takes
    over the verdicts then. When that takes too long, half the time that the
    step has, it scans the files."""
    queue = type(config.app_config.queue)
    monkeypatch.setattr(queue, "job_timeout", 10**6 if waited else 20)
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, paths = hunt.add_files([("a", b"HIT"), ("b", b"no")])
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    time.sleep(0.05)
    seen, store = scans(monkeypatch), dbmodule.CERTIFY
    storing, go = threading.Event(), threading.Event()

    def slowly(*args, **values):
        storing.set()
        assert go.wait(30)
        return store(*args, **values)

    monkeypatch.setattr(dbmodule, "CERTIFY", slowly)
    wait, waits = indexbackend.await_close, []

    def shortly(session, job, seconds):
        waits.append(seconds)
        wait(session, job, seconds if waited else 0.05)

    monkeypatch.setattr(indexbackend, "await_close", shortly)
    first = hunt.submit(SCAN_ALL)
    workers = [threading.Thread(target=hunt.drain)]
    workers[0].start()
    assert storing.wait(30) and seen == paths
    # Even when the submission could count and start the scan itself.
    monkeypatch.setattr(dbmodule, "ADMIT_FILES", 1000)
    again = hunt.submit(SCAN_ALL)
    workers.append(threading.Thread(target=hunt.drain))
    workers[1].start()
    time.sleep(0.5)
    selected = db.get_job(again).total_files > 0
    go.set()
    for worker in workers:
        worker.join(30)
    assert waits == [30 if waited else 10] * 2
    assert selected == (not waited)
    assert seen == paths * (1 if waited else 2)
    assert db.get_job(again).status == JobStatus.done
    assert hunt.matched(again) == hunt.matched(first) == {paths[0]}


def test_a_repeat_that_waits_for_a_close_holds_no_lock(
    ursadb_hunt, fake_ursadb
):
    """The certificates of a sweep's searches may need one after another."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, _ = hunt.add_files([("a", b"HIT")])
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    first, last = hunt.submit(SCAN_ALL), hunt.submit(SCAN_ALL)
    hunt.drain()
    again = hunt.submit(SCAN_ALL)
    lock = text("SELECT 1 FROM job WHERE id = :id FOR UPDATE NOWAIT")
    with db.session() as session, db.session() as repeat:
        session.execute(
            text("UPDATE job SET certificate = NULL, finished = internal_id")
        )
        session.commit()
        session.execute(lock, {"id": last})
        job = repeat.exec(select(Job).where(Job.id == again)).one()
        waiting = threading.Thread(
            target=indexbackend.await_close, args=(repeat, job, 30)
        )
        waiting.start()
        _wait_for_blocked(session, waiting)
        session.execute(lock, {"id": first})
        session.commit()
        waiting.join(30)
    assert not waiting.is_alive()


def test_a_repeat_waits_for_one_close_only(ursadb_hunt, fake_ursadb):
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, _ = hunt.add_files([("a", b"HIT")])
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    first, last = hunt.submit(SCAN_ALL), hunt.submit(SCAN_ALL)
    hunt.drain()
    again = hunt.submit(SCAN_ALL)
    lock = text("SELECT 1 FROM job WHERE id = :id FOR UPDATE NOWAIT")
    with db.session() as a, db.session() as b, db.session() as repeat:
        a.execute(
            text("UPDATE job SET certificate = NULL, finished = internal_id")
        )
        a.commit()
        a.execute(lock, {"id": last})
        b.execute(lock, {"id": first})
        job = repeat.exec(select(Job).where(Job.id == again)).one()
        waiting = threading.Thread(
            target=indexbackend.await_close, args=(repeat, job, 30)
        )
        waiting.start()
        _wait_for_blocked(a, waiting)
        a.execute(
            text("UPDATE job SET certificate = '{}' WHERE id = :id"),
            {"id": last},
        )
        a.commit()
        waiting.join(5)
        waited = waiting.is_alive()
        b.rollback()
        waiting.join(30)
    assert not waited


def test_a_repeat_waits_for_no_other_repeat(ursadb_hunt, fake_ursadb):
    """One that scanned nothing adds nothing to the ledger."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, _ = hunt.add_files([("a", b"HIT")])
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    time.sleep(0.05)
    for _ in range(2):
        last = hunt.submit(SCAN_ALL)
        hunt.drain()
    assert db.get_job(last).bytes_scanned == 0
    again = hunt.submit(SCAN_ALL)
    with db.session() as holder, db.session() as repeat:
        holder.execute(
            text("UPDATE job SET certificate = NULL WHERE id = :id"),
            {"id": last},
        )
        holder.commit()
        holder.execute(
            text("SELECT 1 FROM job WHERE id = :id FOR UPDATE"), {"id": last}
        )
        job = repeat.exec(select(Job).where(Job.id == again)).one()
        started = time.monotonic()
        indexbackend.await_close(repeat, job, 10)
        assert time.monotonic() - started < 5


@pytest.mark.parametrize("lost", ["one", "all"])
def test_a_batch_that_lost_a_file_stops_only_its_search(
    ursadb_hunt, fake_ursadb, lost
):
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, paths = hunt.add_files([("a", b"HIT"), ("b", b"HIT"), ("c", b"HIT")])
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    broken = hunt.submit(SCAN_ALL)
    assert tasks.work_once(db, "default")  # its select
    gone = ids if lost == "all" else ids[1:2]
    with db.session() as session:
        rows = session.execute(
            delete(CatalogFile)
            .where(col(CatalogFile.id).in_(gone))
            .returning(CatalogFile.__table__)
        ).all()
        session.commit()
    hunt.drain()
    assert db.get_job(broken).status == JobStatus.incomplete
    with db.session() as session:
        session.execute(
            insert(CatalogFile.__table__), [dict(r._mapping) for r in rows]
        )
        session.commit()
    fine = hunt.submit(SCAN_ALL)
    hunt.drain()
    assert hunt.matched(fine) == set(paths)


def test_a_metadata_only_edit_reuses_the_ledger(ursadb_hunt, fake_ursadb):
    """Metadata changes no verdict, so a search whose rule differs only
    in its meta section takes over every outcome, scanning nothing. A
    renamed rule names its matches differently: it scans again."""
    ids, _ = ursadb_hunt.add_files(
        [("a", b"HIT a"), ("b", b"nothing")], stored=True
    )
    ursadb_hunt.db.publish_generation(
        "default", ids[-1], [ursadb_hunt.segment("g1", ids)]
    )
    rule = 'rule r {{ meta: v = "{}" strings: $a = "HIT" condition: $a }}'
    first = ursadb_hunt.submit(rule.format(1))
    ursadb_hunt.drain()
    edited = ursadb_hunt.submit(rule.format(2))
    renamed = ursadb_hunt.submit(rule.format(1).replace("r {", "q {"))
    ursadb_hunt.drain()
    job = ursadb_hunt.db.get_job_detail(edited)
    assert (job.candidates_reused, job.accounting.files_scanned) == (2, 0)
    assert ursadb_hunt.matched(edited) == ursadb_hunt.matched(first)
    assert ursadb_hunt.db.get_job(renamed).candidates_reused == 0


def test_each_library_rule_set_source_is_searched_once(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """The daemon searches the corpus for a library rule set whenever its
    source changed, by an import or a livehunt edit, and not again. A
    metadata-only edit scans nothing; a new condition does. A search that
    cannot start now is tried again."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, paths = hunt.add_files(
        [("a", b"HIT a"), ("b", b"nothing")], stored=True
    )
    db.publish_generation("default", ids[-1], [hunt.segment("g1", ids)])
    rule = 'rule r {{ meta: v = "{}" strings: $a = "{}" condition: $a }}'

    def search():
        complete = library.search_pending(db)
        hunt.drain()
        found = library.listing(db, None, True)["rules"][0]["search"]
        return complete, found and db.get_job_detail(found["job"])

    library.save(db, {"r": rule.format(1, "HIT")}, "admin")
    real = db.get_active_agents
    monkeypatch.setattr(db, "get_active_agents", lambda: {})
    assert search() == (False, None)
    monkeypatch.setattr(db, "get_active_agents", real)
    _, first = search()
    assert hunt.matched(first.id) == {paths[0]}
    assert search()[1].id == first.id
    library.save(db, {"r": rule.format(2, "HIT")}, "admin")
    _, edited = search()
    assert (edited.candidates_reused, edited.accounting.files_scanned) == (
        2,
        0,
    )
    assert hunt.matched(edited.id) == hunt.matched(first.id)
    rule_id = library.listing(db, None, True)["rules"][0]["id"]
    app.livehunt_update_rule(
        rule_id,
        app.LivehuntRuleSchema(raw_yara=rule.format(2, "nothing")),
        app.User(None),
    )
    _, changed = search()
    assert changed.accounting.files_scanned == 2
    assert hunt.matched(changed.id) == {paths[1]}


def test_a_range_pinned_later_answers_in_the_certificate(
    ursadb_hunt, fake_ursadb
):
    """A search that waits while a later one of the same plan closes its
    range takes over that range's outcomes, and its certificate counts
    them as reused, a tail file the index never saw included."""
    db = ursadb_hunt.db
    ids, paths = ursadb_hunt.add_files(
        [("a", b"HIT a"), ("b", b"nothing")], stored=True
    )
    db.publish_generation(
        "default", ids[0], [ursadb_hunt.segment("g", ids[:1])]
    )
    early = ursadb_hunt.submit()
    held = db.lease("default")
    late = ursadb_hunt.submit()
    ursadb_hunt.drain()
    assert db.get_job(late).status == JobStatus.done
    tasks.run_claim(db, "default", held)
    ursadb_hunt.drain()
    job = db.get_job(early)
    assert (job.status, job.candidates_reused) == (JobStatus.done, 2)
    assert ursadb_hunt.matched(early) == {paths[0]}
    assert job.certificate["outcome_counts"]["reused"] == 2
    assert job.certificate["coverage_ok"]


def test_a_range_closed_after_the_select_is_not_reused(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """A search that selected before a later one of the same plan closed
    its range had no outcome of them to take over: its certificate counts
    a file its index left out as excluded, not as reused."""
    db = ursadb_hunt.db
    ids, paths = ursadb_hunt.add_files(
        [("a", b"HIT a"), ("b", b"nothing")], stored=True
    )
    db.publish_generation("default", ids[1], [ursadb_hunt.segment("g", ids)])
    monkeypatch.setattr(
        indexbackend, "resolve_ursadb_ir", lambda *args: '{"lit":"484954"}'
    )
    fake_ursadb.select = lambda *args: ([ids[0]], True)
    early = ursadb_hunt.submit()
    tasks.run_claim(db, "default", db.lease("default"))
    held = db.lease("default")
    assert held is not None and held.part != indexbackend.SELECT_PART
    late = ursadb_hunt.submit()
    ursadb_hunt.drain()
    assert db.get_job(late).status == JobStatus.done
    tasks.run_claim(db, "default", held)
    ursadb_hunt.drain()
    job = db.get_job(early)
    assert (job.status, job.candidates_reused) == (JobStatus.done, 0)
    assert ursadb_hunt.matched(early) == {paths[0]}
    counts = job.certificate["outcome_counts"]
    assert counts["reused"] == 0
    # The file the index left out is excluded, not reused.
    assert counts["index_excluded"] == 1
    assert job.certificate["coverage_ok"]


def test_only_the_first_select_reads_the_closing_order(
    ursadb_hunt, fake_ursadb
):
    """What another group's select has counted would change with it."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    hunt.add_files([("a", b"HIT a")], stored=True)
    early = hunt.submit()
    claim = db.lease("default")

    def begin():
        with db.session() as session:
            binding = text("SELECT min(id) FROM jobagent")
            assert indexbackend.begin_select(
                session, db, claim, session.scalar(binding), False
            )
        return db.get_job(early).reuse_seq

    place = begin()
    late = hunt.submit()
    hunt.drain()
    assert len(ledger(db, late)) == 1
    assert begin() == place


def test_ledger_reuse_needs_the_same_plan(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """Other rules, another author, another index salt, a counted limit
    or another match limit is another plan: nothing is reused."""
    ids, _ = ursadb_hunt.add_files([("a", b"x"), ("b", b"y")], stored=True)
    ursadb_hunt.db.publish_generation(
        "default", ids[-1], [ursadb_hunt.segment("g", ids)]
    )
    ursadb_hunt.submit(user="alice")
    ursadb_hunt.drain()

    def reused(**kwargs):
        job_id = ursadb_hunt.submit(**kwargs)
        ursadb_hunt.drain()
        return ursadb_hunt.db.get_job(job_id).candidates_reused

    assert reused(user="alice") == 2
    assert reused(user="bob") == 0
    assert reused(raw_yara='rule r { strings: $a = "HI" condition: $a }') == 0
    assert reused(user="alice", files_limit=5) == 0
    monkeypatch.setattr(reuse, "INDEX_SALT", reuse.INDEX_SALT + 1)
    assert reused(user="alice") == 0
    monkeypatch.setenv("MQUERY_MATCH_LIMIT", "1")
    config.app_config.mquery.clear_cache()
    assert reused(user="alice") == 0


def test_a_range_counts_the_rows_its_pin_covers(ursadb_hunt, fake_ursadb):
    """A range records the rows of its generation, not indexed ones
    included, and of the tail, without counting the catalog below the
    watermark. A row there that no generation holds keeps it open."""
    db = ursadb_hunt.db
    ids, _ = ursadb_hunt.add_files(
        [(name, b"nothing") for name in "abcd"], stored=True
    )
    db.publish_generation(
        "default",
        ids[2],
        [ursadb_hunt.segment("g", ids[:2])],
        not_indexed=[ids[2]],
    )
    with db.session() as session:
        pin = indexbackend.pin(session, "default")
        scope = dict(
            group="default", generation=pin.generation_id, tail=ids[3]
        )
        covered = text(indexbackend.COVERED_ROWS)
        assert session.execute(covered, scope).scalar() == len(ids)
        session.execute(
            text(
                "INSERT INTO catalogfile (id, agent_group, path, source)"
                " VALUES (:id, 'default', :path, 'below')"
            ),
            {"id": 0, "path": b"below"},
        )
        assert session.execute(covered, scope).scalar() == len(ids)
        session.commit()
    job = ursadb_hunt.submit()
    ursadb_hunt.drain()
    assert db.get_job(job).status == JobStatus.done
    assert ledger(db, job) == []


def test_an_incomplete_run_closes_no_range(ursadb_hunt, fake_ursadb):
    """A file without a verdict leaves the range open, and a catalog row
    of the range committed after the pin drops it: a rerun scans all."""
    ids, paths = ursadb_hunt.add_files(
        [("a", b"nothing"), ("b", b"nothing")], stored=True
    )
    ursadb_hunt.db.publish_generation(
        "default", ids[-1], [ursadb_hunt.segment("g", ids)]
    )
    Path(paths[1]).unlink()
    broken = ursadb_hunt.submit()
    ursadb_hunt.drain()
    assert ursadb_hunt.db.get_job(broken).status == JobStatus.incomplete
    assert ledger(ursadb_hunt.db, broken) == [(ids[-1], False, [])]
    Path(paths[1]).write_bytes(samples.encode(b"HIT b"))
    late = Path(paths[0]).with_name("late.zst")
    late.write_bytes(samples.encode(b"HIT late"))
    with ursadb_hunt.db.session() as session:
        session.execute(text("SELECT setval('catalogfile_id_seq', 100)"))
        session.commit()
    more, _ = ursadb_hunt.add_files([("c", b"nothing")], stored=True)
    ursadb_hunt.db.publish_generation(
        "default", more[-1], [ursadb_hunt.segment("g2", ids + more)]
    )
    racing = ursadb_hunt.submit()
    with ursadb_hunt.db.session() as session:
        # Under the pin, and not committed yet when the range would close.
        session.execute(
            text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": indexbackend.CATALOG_LOCK},
        )
        session.execute(
            text(
                "INSERT INTO catalogfile (id, agent_group, path, source)"
                " VALUES (50, 'default', :path, 'late')"
            ),
            {"path": os.fsencode(late)},
        )
        worker = threading.Thread(target=ursadb_hunt.drain)
        worker.start()
        _wait_for_blocked(session, worker)
        session.commit()
    worker.join()
    assert ursadb_hunt.db.get_job(racing).status == JobStatus.done
    assert ledger(ursadb_hunt.db, racing) == []
    ursadb_hunt.db.publish_generation(
        "default", more[-1], [ursadb_hunt.segment("g3", [*ids, 50, *more])]
    )
    rerun = ursadb_hunt.submit()
    ursadb_hunt.drain()
    job = ursadb_hunt.db.get_job(rerun)
    assert (job.status, job.total_files, job.candidates_reused) == (
        JobStatus.done,
        4,
        0,
    )
    assert ursadb_hunt.matched(rerun) == {paths[1], str(late)}


@pytest.mark.parametrize(
    "change",
    [
        "match SET catalog_file_id = NULL",
        "jobdelivery SET candidate_ids = NULL",
        """jobdelivery SET exceptions = '[[1, "timeout"]]'""",
    ],
)
def test_a_range_without_a_verdict_for_each_file_is_dropped(
    ursadb_hunt, fake_ursadb, monkeypatch, change
):
    """What a worker of an older release leaves, or a file that failed."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, _ = hunt.add_files([("a", b"HIT a")], stored=True)
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    ended = []
    monkeypatch.setattr(db, "_certify", ended.extend)
    job_id = hunt.submit()
    hunt.drain()
    assert ledger(db, job_id) == [(ids[-1], False, [])]
    with db.session() as session:
        session.execute(text(f"UPDATE {change}"))
        session.commit()
    dbmodule.Database._certify(db, ended)
    assert ledger(db, job_id) == []


def test_a_group_registered_twice_closes_its_range_once(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """Two workers that start a new group together both add its row."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, _ = hunt.add_files([("a", b"HIT a")], stored=True)
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    ended = []
    monkeypatch.setattr(db, "_certify", ended.extend)
    job_id = hunt.submit()
    hunt.drain()
    with db.session() as session:
        session.execute(
            text(
                "INSERT INTO agentgroup"
                " (name, ursadb_url, plugins_spec, active_plugins)"
                " SELECT name, ursadb_url, plugins_spec, active_plugins"
                " FROM agentgroup WHERE name = 'default'"
            )
        )
        session.execute(text("UPDATE jobdelivery SET exceptions = 'null'"))
        session.commit()
    assert dbmodule.Database._certify(db, ended)
    ((last, closed, matched),) = ledger(db, job_id)
    assert (last, closed, len(matched)) == (ids[-1], True, 1)


def test_a_rule_admitted_before_the_ledger_is_run_local(
    ursadb_hunt, fake_ursadb
):
    ids, _ = ursadb_hunt.add_files([("a", b"x")], stored=True)
    ursadb_hunt.db.publish_generation(
        "default", ids[-1], [ursadb_hunt.segment("g", ids)]
    )
    ursadb_hunt.submit()
    ursadb_hunt.drain()
    with ursadb_hunt.db.session() as session:  # As if compiled before it.
        session.execute(
            text("UPDATE yaraxruleset SET engine_build_hash = NULL")
        )
        session.commit()
    legacy = ursadb_hunt.submit()
    ursadb_hunt.drain()
    job = ursadb_hunt.db.get_job(legacy)
    assert (job.status, job.total_files, job.candidates_reused) == (
        JobStatus.done,
        1,
        0,
    )
    assert ledger(ursadb_hunt.db, legacy) == []


def test_a_retired_file_is_not_answered_from_the_ledger(
    ursadb_hunt, fake_ursadb
):
    ids, paths = ursadb_hunt.add_files(
        [("a", b"HIT a"), ("b", b"nothing")], stored=True
    )
    ursadb_hunt.db.publish_generation(
        "default", ids[-1], [ursadb_hunt.segment("g", ids)]
    )
    ursadb_hunt.submit()
    ursadb_hunt.drain()
    assert ursadb_hunt.db.retire_catalog_files(paths[1:]) == 1
    rerun = ursadb_hunt.submit()
    ursadb_hunt.drain()
    job = ursadb_hunt.db.get_job(rerun)
    assert (job.files_retired, job.candidates_reused) == (1, 1)
    assert ursadb_hunt.matched(rerun) == {paths[0]}


def test_an_unpacking_filter_turns_off_narrowing_and_reuse(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """The gzip filter scans bytes it unpacks, which the index never
    read: its worker selects every file, and no search reuses another."""
    archive = importlib.import_module(f"{_pkg}.plugins.archive")

    def gzip_only(manager, *args):
        manager.plugin_classes = [archive.GzipPlugin]
        manager.active_plugins = [archive.GzipPlugin(MagicMock(), {})]

    monkeypatch.setattr(tasks.PluginManager, "__init__", gzip_only)
    monkeypatch.setenv("MQUERY_PLUGINS", f"{_pkg}.plugins.archive:GzipPlugin")
    config.app_config.mquery.clear_cache()
    ids, paths = ursadb_hunt.add_files(
        [("a.gz", gzip.compress(b"HIT a")), ("b", b"nothing")]
    )
    ursadb_hunt.db.publish_generation(
        "default", ids[-1], [ursadb_hunt.segment("g", ids)]
    )
    irs = []

    def narrow(segments, ir, deadline_ms=None):
        # What the index would say: no compressed file holds "HIT".
        irs.append(json.loads(ir))
        return (ids if irs[-1] == "all" else []), True

    fake_ursadb.select = narrow
    first = ursadb_hunt.submit()
    ursadb_hunt.drain()
    assert irs == []  # Every file, read from the catalog: ursadb isn't asked.
    assert ursadb_hunt.matched(first) == {paths[0]}
    rerun = ursadb_hunt.submit()
    ursadb_hunt.drain()
    job = ursadb_hunt.db.get_job(rerun)
    assert (job.candidates_reused, job.total_files) == (0, 2)
    assert ursadb_hunt.matched(rerun) == {paths[0]}


@pytest.mark.parametrize("first_blind", [False, True])
def test_a_byte_changing_worker_takes_nothing_from_the_ledger(
    ursadb_hunt, fake_ursadb, monkeypatch, first_blind
):
    """A worker whose filters change bytes selects every file and leaves
    the ledger alone: its count, its batches and the matches it takes
    over agree, so its search is done, and its own range never closes."""
    db = ursadb_hunt.db
    blind = property(lambda self: True)
    if first_blind:
        monkeypatch.setattr(tasks.PluginManager, "changes_bytes", blind)
    ids, paths = ursadb_hunt.add_files(
        [("a", b"HIT a"), ("b", b"no")], stored=True
    )
    db.publish_generation("default", ids[-1], [ursadb_hunt.segment("g", ids)])
    first = ursadb_hunt.submit()
    ursadb_hunt.drain()
    assert db.get_job(first).status == JobStatus.done
    assert ledger(db, first) == (
        [] if first_blind else [(ids[-1], True, [ids[0]])]
    )
    monkeypatch.setattr(tasks.PluginManager, "changes_bytes", blind)
    second = ursadb_hunt.submit()
    ursadb_hunt.drain()
    job = db.get_job(second)
    assert job.reuse_key is not None
    assert (job.status, job.error, job.total_files, job.candidates_reused) == (
        JobStatus.done,
        None,
        2,
        0,
    )
    assert ursadb_hunt.matched(second) == {paths[0]}
    assert job.certificate["outcome_counts"]["reused"] == 0
    assert job.certificate["coverage_ok"]
    assert ledger(db, second) == []


def _expire(db, job_id, claim):
    """The lease of the claim runs out."""
    with db.session() as session:
        job = db._job_for_update(session, job_id)
        step = session.exec(
            select(JobDelivery).where(JobDelivery.token == claim.token)
        ).one()
        db._expire(session, job, step, db._clock(session))
        session.commit()


def _late_select(db, job_id, before, after, monkeypatch):
    """Run a search's first select twice: its lease runs out, a worker of
    the `before` kind takes it over and selects, then the first worker
    (of the `after` kind) runs late."""
    late = db.lease("default")
    assert late.part == indexbackend.SELECT_PART
    _expire(db, job_id, late)
    live = db.lease("default")
    assert live.part == indexbackend.SELECT_PART
    for claim, blind in ((live, before), (late, after)):
        changes = property(lambda self, blind=blind: blind)
        monkeypatch.setattr(tasks.PluginManager, "changes_bytes", changes)
        tasks.run_claim(db, "default", claim)
    changes = property(lambda self: before)
    monkeypatch.setattr(tasks.PluginManager, "changes_bytes", changes)


def test_a_late_blind_select_leaves_the_live_one_its_ledger(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """A select whose lease ran out, run late on a worker whose filters
    change bytes, must not mark the group blind under the select that
    took its place: that one left answered files out."""
    db = ursadb_hunt.db
    ids, paths = ursadb_hunt.add_files(
        [("a", b"HIT a"), ("b", b"no")], stored=True
    )
    db.publish_generation("default", ids[-1], [ursadb_hunt.segment("g", ids)])
    ursadb_hunt.submit()
    ursadb_hunt.drain()
    _, more = ursadb_hunt.add_files([("c", b"HIT c")], stored=True)
    second = ursadb_hunt.submit()
    _late_select(db, second, False, True, monkeypatch)
    ursadb_hunt.drain()
    job = db.get_job(second)
    assert (job.status, job.candidates_reused) == (JobStatus.done, 2)
    assert job.certificate["outcome_counts"]["reused"] == 2
    assert job.certificate["coverage_ok"]
    with db.session() as session:
        assert huntcertificate.verify(session, second)
    assert ursadb_hunt.matched(second) == {paths[0], more[0]}


def test_a_late_plain_select_leaves_a_blind_stream_whole(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """The other way round: a late select on a plain worker must not
    clear the flag of a blind select whose stream reads every file."""
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 1)
    monkeypatch.setattr(dbmodule, "BATCH_WINDOW", 1)
    db = ursadb_hunt.db
    ids, paths = ursadb_hunt.add_files(
        [(f"f{i}", b"HIT" if i % 2 else b"no") for i in range(6)],
        stored=True,
    )
    db.publish_generation("default", ids[-1], [ursadb_hunt.segment("g", ids)])
    ursadb_hunt.submit()
    ursadb_hunt.drain()
    second = ursadb_hunt.submit()
    _late_select(db, second, True, False, monkeypatch)
    ursadb_hunt.drain()
    job = db.get_job(second)
    assert (job.status, job.error) == (JobStatus.done, None)
    assert (job.total_files, job.candidates_reused) == (6, 0)
    assert job.certificate["coverage_ok"]
    assert ursadb_hunt.matched(second) == set(paths[1::2])


def test_a_late_staged_batch_does_not_enter_a_blind_stream(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """Batches a select staged before it lost its lease are not part of
    the stream of the worker that took its place."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, paths = hunt.add_files([("a", b"HIT a"), ("b", b"no")], stored=True)
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    job_id = hunt.submit()
    late = db.lease("default")
    assert db.stage_batches(job_id, late.token, 0, 0, [(ids[0], 5)]) == 1
    _expire(db, job_id, late)
    monkeypatch.setattr(tasks.PluginManager, "changes_bytes", True)
    hunt.drain()
    job = db.get_job(job_id)
    assert (job.status, job.error) == (JobStatus.done, None)
    assert (job.total_files, hunt.matched(job_id)) == (2, set(paths[:1]))


def test_a_select_under_another_salt_closes_no_range(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """A worker of the release before an index fix selects a search the
    new release took in: what it missed is not the new salt's answer."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, paths = hunt.add_files([("a", b"HIT a"), ("b", b"no")], stored=True)
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    old, new = reuse.INDEX_SALT, reuse.INDEX_SALT + 1
    monkeypatch.setattr(reuse, "INDEX_SALT", new)
    missed = hunt.submit()
    monkeypatch.setattr(reuse, "INDEX_SALT", old)
    select_ids = fake_ursadb.select
    fake_ursadb.select = lambda *args: ([], True)
    hunt.drain()
    assert hunt.matched(missed) == set()
    monkeypatch.setattr(reuse, "INDEX_SALT", new)
    fake_ursadb.select = select_ids
    again = hunt.submit()
    hunt.drain()
    assert hunt.matched(again) == set(paths[:1])


@pytest.mark.parametrize("retire", [False, True])
def test_a_host_with_a_slow_clock_drops_no_pinned_file(
    ursadb_hunt, fake_ursadb, monkeypatch, retire
):
    """The host that registers a raw path again, or retires it, may be
    behind the one that took the search in: the search still scans the
    row it pinned."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, paths = hunt.add_files([("a", b"HIT a")])
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    now = dbmodule.time_ns()
    monkeypatch.setattr(dbmodule, "time_ns", lambda: now + 10**9)
    job_id = hunt.submit()
    monkeypatch.setattr(dbmodule, "time_ns", lambda: now - 10**9)
    if retire:
        db.retire_catalog_files(paths)
    else:
        db.register_catalog_files("default", paths)
    hunt.drain()
    assert hunt.matched(job_id) == set(paths)


@pytest.mark.parametrize("certified", [False, True])
def test_gc_keeps_the_generation_of_a_pending_canary_audit(
    ursadb_hunt, fake_ursadb, monkeypatch, tmp_path, certified
):
    """Generations are published while a search ends: the one it ran on
    stays until its certificate is stored and the audit has run."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    canary_on = SimpleNamespace(canary=SimpleNamespace(enabled=True))
    monkeypatch.setattr(huntcertificate, "app_config", canary_on)
    monkeypatch.setattr(
        indexbackend, "resolve_ursadb_ir", lambda *a: '{"lit": "484954"}'
    )
    monkeypatch.setattr(
        huntcanary, "_bounded", lambda audit: huntcanary._run(db, audit)
    )
    ids, _ = hunt.add_files([("a", b"HIT")], stored=True)
    db.publish_generation("default", ids[-1], [hunt.segment("g1", ids)])
    job_id = hunt.submit()
    fake_ursadb.select = lambda segments, ir, deadline: (
        [] if json.loads(ir) == {"lit": "484954"} else ids,
        True,
    )
    ended = []
    monkeypatch.setattr(db, "_certify", ended.extend)
    hunt.drain()

    def publish():
        db.publish_generation("default", ids[-1], [hunt.segment("g2", ids)])
        return indexer.gc_generations(db, "default", tmp_path, 1)

    if not certified:
        assert publish() == []
    dbmodule.Database._certify(db, ended)
    if certified:
        assert publish() == []
    huntcanary._tick(db, "default")
    canary = db.get_job(job_id).certificate["canary"]["default"]
    assert canary["status"] == "complete"
    assert indexer.gc_generations(db, "default", tmp_path, 1) == [1]


def test_gc_deletes_the_generation_of_a_search_left_uncertified(
    ursadb_hunt, fake_ursadb, monkeypatch, tmp_path
):
    """A shared sweep never gets a certificate, and a worker can die before
    it stores one: neither keeps the segments for long."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    monkeypatch.setattr(db, "_certify", lambda job_ids: None)
    ids, _ = hunt.add_files([("a", b"HIT")], stored=True)
    db.publish_generation("default", ids[-1], [hunt.segment("g1", ids)])
    hunt.submit()
    hunt.drain()
    db.publish_generation("default", ids[-1], [hunt.segment("g2", ids)])
    assert indexer.gc_generations(db, "default", tmp_path, 1) == []
    clock = db._clock
    monkeypatch.setattr(db, "_clock", lambda session: clock(session) + 700)
    assert indexer.gc_generations(db, "default", tmp_path, 1) == [1]


def test_a_match_dropped_before_the_ranges_close_is_no_verdict(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """A search kept live between its end and its certificate forgets the
    match of a retired file. A search pinned before that must not take
    the file for one that did not match."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, paths = hunt.add_files([("a", b"HIT a"), ("b", b"no")], stored=True)
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    ended = []
    monkeypatch.setattr(db, "_certify", ended.extend)
    first = hunt.submit()
    hunt.drain()
    second = hunt.submit()
    db.retire_catalog_files(paths[:1])
    db.keep_live(first, True)
    dbmodule.Database._certify(db, ended)
    hunt.drain()
    assert hunt.matched(second) == set(paths[:1])


def test_a_search_that_runs_again_gets_no_certificate_yet(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """Kept live between its end and its certificate, with a file to add."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, _ = hunt.add_files([("a", b"HIT a")], stored=True)
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    ended = []
    monkeypatch.setattr(db, "_certify", ended.extend)
    job_id = hunt.submit()
    hunt.drain()
    more, _ = hunt.add_files([("b", b"HIT b")], stored=True)
    both = [hunt.segment("g2", ids + more)]
    db.publish_generation("default", more[-1], both)
    db.keep_live(job_id, True)
    for certified in False, True:
        dbmodule.Database._certify(db, ended)
        job = db.get_job(job_id)
        assert (job.status == JobStatus.done) == certified
        assert bool(job.certificate) == certified
        hunt.drain()


def test_a_pass_that_waits_for_its_search_holds_no_retire_lock(
    ursadb_hunt, fake_ursadb
):
    """A certificate holds the search's row and then waits for the catalog
    lock, as does an add of a known raw path before the retire lock. A
    pass that held the retire lock too soon closed the circle."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    ids, _ = hunt.add_files([("a", b"HIT a")], stored=True)
    db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    job_id = hunt.submit()
    hunt.drain()
    with db.engine.connect() as other:
        internal_id = other.execute(
            text("SELECT internal_id FROM job WHERE id = :id FOR UPDATE"),
            {"id": job_id},
        ).scalar_one()
        started = threading.Thread(
            target=db._next_pass, args=(internal_id, True)
        )
        started.start()
        _wait_for_blocked(other, started)
        assert other.execute(
            text("SELECT pg_try_advisory_xact_lock(:key)"),
            {"key": indexbackend.RETIRE_LOCK},
        ).scalar_one()
        other.rollback()
    started.join(10)
    assert not started.is_alive()


def test_ursadb_without_an_index_refuses_searches(ursadb_hunt):
    with pytest.raises(Exception, match="no ursadb index"):
        ursadb_hunt.submit()


@pytest.mark.parametrize(
    "fault",
    ["count", "past", "back", "corrupt", "overlap", "foreign", "slice"],
)
def test_publish_refuses_a_generation_with_a_gap(
    ursadb_hunt, fake_ursadb, fault
):
    ids, _ = ursadb_hunt.add_files([("a", b"x"), ("b", b"y"), ("c", b"z")])
    (foreign,) = ursadb_hunt.db.register_catalog_files("other", ["x"])
    ids += ursadb_hunt.add_files([("d", b"w")])[0]
    ursadb_hunt.db.publish_generation(
        "default", ids[1], [ursadb_hunt.segment("ab", ids[:2])]
    )
    # Each case but corrupt and slice holds as many files as the catalog
    # has up to the watermark.
    watermark, held = {
        "count": (ids[2], [ids[1:3]]),
        "past": (ids[3] + 1, [ids]),
        "back": (ids[0], [ids[:1]]),
        "corrupt": (ids[2], [ids[:3]]),
        "overlap": (ids[3], [ids[:2], [ids[1], ids[3]]]),
        "foreign": (ids[3], [ids[:2], [foreign, ids[3]]]),
        "slice": (ids[2], [ids[:3]]),
    }[fault]
    segs = [
        ursadb_hunt.segment(f"new{n}", part) for n, part in enumerate(held)
    ]
    if fault == "corrupt":
        segs[0].write_text("not json")
    if fault == "slice":

        def sliced(path):
            segment = FakeSegment(path)
            segment.capabilities = indexbackend.CAP_SLICE
            return segment

        fake_ursadb.open = sliced
    with pytest.raises(BackendError):
        ursadb_hunt.db.publish_generation(
            "default", watermark, segs[:1], segs[1:]
        )
    assert ursadb_hunt.db.generation_files() == {"default:gen:1": 2}


def test_catalog_ids_commit_in_order(ursadb_hunt, fake_ursadb):
    """Ids come from a sequence: without the lock a later id could commit
    first, a generation could be published up to it, and the earlier id
    would then be below the watermark and in no segment."""
    db = ursadb_hunt.db
    later = []
    with db.engine.connect() as first:
        tx = first.begin()
        first.execute(
            text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": indexbackend.CATALOG_LOCK},
        )
        (early,) = first.execute(
            text(
                "INSERT INTO catalogfile (agent_group, path) "
                "VALUES ('default', 'early') RETURNING id"
            )
        ).one()
        writer = threading.Thread(
            target=lambda: later.extend(
                db.register_catalog_files("default", ["later"])
            )
        )
        writer.start()
        writer.join(1)
        assert writer.is_alive() and not later
        tx.commit()
    writer.join(10)
    assert later[0] > early
    with pytest.raises(BackendError, match="hold 1 files"):
        db.publish_generation(
            "default", later[0], [ursadb_hunt.segment("later", later)]
        )
    db.publish_generation(
        "default", later[0], [ursadb_hunt.segment("both", [early, *later])]
    )


def test_a_segment_replaced_after_publishing_fails_the_search(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    ids, (sample, _) = ursadb_hunt.add_files(
        [("sample", b"HIT"), ("other", b"no")]
    )
    seg = ursadb_hunt.segment("seg", ids)
    ursadb_hunt.db.publish_generation("default", ids[1], [seg])

    def search():
        # By a process that has not opened the segment yet.
        indexbackend._OPEN.clear()
        job_id = ursadb_hunt.submit()
        ursadb_hunt.drain()
        return job_id

    assert ursadb_hunt.matched(search()) == {str(sample)}

    # As long and as valid as the published one, without the sample.
    new = ursadb_hunt.segment("new", [ids[1], ids[1]])
    assert new.stat().st_size == seg.stat().st_size
    os.replace(new, seg)
    job_id = search()
    job = ursadb_hunt.db.get_job(job_id)
    assert job.status == JobStatus.incomplete
    assert "digest mismatch" in job.error


def test_real_ursadb_end_to_end(ursadb_hunt, tmp_path, monkeypatch):
    ursadb_or_skip()
    monkeypatch.setattr(indexbackend, "ID_CHUNK", 1)
    files = {**GOLDEN_FILES, 1004: b"hello from tail"}
    with ursadb_hunt.db.session() as session:
        for cid, data in files.items():
            (tmp_path / f"f{cid}").write_bytes(data)
            session.add(
                CatalogFile(
                    id=cid,
                    agent_group="default",
                    path=str(tmp_path / f"f{cid}"),
                )
            )
        session.commit()
    seg = write_golden_segment(tmp_path / "golden.s2seg")
    ursadb_hunt.db.publish_generation("default", 1003, [seg])
    job_id = ursadb_hunt.submit(
        'rule r { strings: $a = "hello" $b = "abc" condition: any of them }'
    )
    ursadb_hunt.drain()
    assert ursadb_hunt.db.get_job(job_id).status == JobStatus.done
    assert ursadb_hunt.matched(job_id) == {
        str(tmp_path / "f1000"),
        str(tmp_path / "f1002"),
        str(tmp_path / "f1004"),
    }


@pytest.mark.parametrize(
    "retire_tail,unknown,expected",
    [
        (False, False, lanes.Estimate(1.0, 100, 100)),
        (True, False, lanes.Estimate(1.0, 90, 90)),
        (False, True, None),
    ],
)
def test_ursadb_estimate_uses_the_pinned_catalog(
    ursadb_hunt, fake_ursadb, retire_tail, unknown, expected
):
    ids, _ = ursadb_hunt.add_files([("hit", b"H" * 90), ("miss", b"")])
    ursadb_hunt.db.publish_generation(
        "default", ids[-1], [ursadb_hunt.segment("base", ids)]
    )
    tail, paths = ursadb_hunt.add_files([("tail", b"T" * 10)])
    if retire_tail:
        assert ursadb_hunt.db.retire_catalog_files(paths) == 1
    if unknown:
        with ursadb_hunt.db.session() as session:
            session.execute(
                update(CatalogFile)
                .where(CatalogFile.id == ids[0])
                .values(size=None)
            )
            session.commit()
    fake_ursadb.select = lambda segments, ir, deadline_ms: ([ids[0]], True)
    with ursadb_hunt.db.session() as session:
        pin = indexbackend.pin(session, "default")
        assert pin.tail_watermark == tail[-1]
        scope = lanes.UrsadbScope(session, {"default": pin}, '"all"')
        agents = {"default": SimpleNamespace(id=None)}
        assert lanes.estimate(agents, scope)[1] == expected


def test_route_uses_the_ursadb_estimate(monkeypatch):
    app_config = config.app_config
    monkeypatch.setenv("LANES_ENABLED", "true")
    app_config.lanes.clear_cache()
    try:
        monkeypatch.setattr(lanes, "eligible_bytes", lambda *args: 1000)
        estimate = MagicMock(return_value=10)
        monkeypatch.setattr(indexbackend, "candidate_bytes", estimate)
        agents = {"g": SimpleNamespace(id=1)}
        pin = indexbackend.PinnedScope(["ursadb:tail"], None, 2)
        scope = lanes.UrsadbScope(MagicMock(), {"g": pin}, '"all"')
        route = lanes.route(agents, "{484954}", ursadb=scope)
        assert route.lane == "batch"
        assert route.byte_budget == 25
        assert route.estimate["share"] == 0.01
        estimate.assert_called_once_with(
            scope.session, "g", None, 2, scope.ir, None, ANY, None, ANY
        )
    finally:
        monkeypatch.undo()
        app_config.lanes.clear_cache()


def test_route_prices_a_byte_changing_filter_as_every_file(monkeypatch):
    """The worker scans every file then, so the narrowed rule isn't priced."""
    archive = importlib.import_module(f"{_pkg}.plugins.archive")
    monkeypatch.setenv("LANES_ENABLED", "true")
    monkeypatch.setenv("MQUERY_PLUGINS", f"{_pkg}.plugins.archive:GzipPlugin")
    config.app_config.lanes.clear_cache()
    config.app_config.mquery.clear_cache()
    assert archive.GzipPlugin.is_filter
    try:
        estimate = MagicMock(return_value=10)
        monkeypatch.setattr(indexbackend, "candidate_bytes", estimate)
        agents = {"g": SimpleNamespace(id=1)}
        pin = indexbackend.PinnedScope(["ursadb:tail"], None, 2)
        scope = lanes.UrsadbScope(MagicMock(), {"g": pin}, '"all"')
        assert lanes.route(agents, "{484954}", ursadb=scope).lane == "sweep"
        estimate.assert_not_called()
    finally:
        monkeypatch.undo()
        config.app_config.lanes.clear_cache()
        config.app_config.mquery.clear_cache()


def test_ursadb_estimate_prices_only_what_the_ledger_leaves_open():
    session = MagicMock()
    session.execute.return_value.one.return_value = (2, 3)
    pin = indexbackend.PinnedScope(["ursadb:tail"], None, 2)
    assert price(session, pin, '"all"', ("plan", "build", None)) == 3
    tail = session.execute.call_args.args[0].compile()
    assert "huntrange.closed" in str(tail)
    assert ["plan", "build"] < list(tail.params.values())


def test_narrow_select_and_pricing_include_unindexed_ids(
    fake_ursadb, monkeypatch
):
    monkeypatch.setattr(indexbackend, "open_segments", lambda *args, **kw: [])
    session = MagicMock()
    generation = IndexGeneration(
        agent_group="default",
        generation=1,
        watermark=2,
        manifest={"version": 2, "base_segments": [], "delta_segments": []},
        file_count=0,
        not_indexed=[2],
    )
    fake_ursadb.select = lambda *args: ([], True)

    def read(query, params={}):
        result = MagicMock()
        result.first.return_value = generation
        result.one.return_value = (1, 17)
        unindexed = params.get("ids") == [2]
        result.all.return_value = [(2, 5, True, None)] if unindexed else []
        return result

    answers(session, read)
    assert list(
        indexbackend.candidate_rows(
            session,
            "default",
            1,
            2,
            '{"lit":"484954"}',
            None,
        )
    ) == [(2, 5)]
    packed = MagicMock(wraps=fake_ursadb.select_ids)
    count = MagicMock(wraps=fake_ursadb.select_count)
    monkeypatch.setattr(fake_ursadb, "select_ids", packed)
    monkeypatch.setattr(fake_ursadb, "select_count", count)
    assert (
        indexbackend.candidate_bytes(
            session, "default", 1, 2, '{"lit":"484954"}', None, lambda: 2000
        )
        == 17
    )
    count.assert_called_once_with([], '{"lit":"484954"}', 2000)
    packed.assert_not_called()


def test_narrow_select_stages_before_the_next_id_chunk(
    fake_ursadb, monkeypatch
):
    monkeypatch.setattr(indexbackend, "ID_CHUNK", 3)
    monkeypatch.setattr(indexbackend, "open_segments", lambda *args, **kw: [])
    fake_ursadb.select = lambda *args: ([1, 3, 4, 5, 6], True)
    catalog = {
        1: ("raw", True, None),
        2: ("unindexed", True, None),
        3: ("matched before", True, True),
        4: ("active", True, None),
        5: ("retired", False, None),
        6: ("active again", True, None),
        7: ("tail", True, None),
    }
    events = []
    agent = MagicMock(group_id="default")
    agent.plugins.changes_bytes = False
    session = agent.db.session.return_value.__enter__.return_value
    generation = IndexGeneration(
        agent_group="default",
        generation=1,
        watermark=6,
        manifest={"version": 2, "base_segments": [], "delta_segments": []},
        file_count=5,
        not_indexed=[2],
    )
    job = MagicMock(pinned_ns=10, shared_sweep=False, ursadb_query="narrow")
    job.reuse_key = "plan"
    claim = SimpleNamespace(
        job=job,
        part=indexbackend.SELECT_PART,
        generation_id=1,
        tail_watermark=7,
        timeout=0,
        token="t",
        dataset_pk=1,
    )

    admitted = SimpleNamespace(
        translation={"combined_ir": {"lit": "484954"}},
        engine_build_hash="build",
        translator_key=None,
    )

    def lookup(query):
        result = MagicMock()
        if "yaraxjob" in str(query):
            result.first.return_value = admitted
        else:  # The select's group binding.
            result.one.return_value = (1, None)
        return result

    def read(query, params={}):
        result = MagicMock()
        result.first.return_value = generation
        # What the search reuses ranges of, the closing order it began at,
        # and a worker that keeps bytes.
        result.one.return_value = ("plan", "build", None, 0, None)
        if "tail" in params or "ids" in params:
            ids = params.get("ids", [7])
            result.all.return_value = [(i, *catalog[i]) for i in ids]
            events.append(("look up", ids))
        return result

    def stage(job, token, part, start, files):
        events.append(("stage", part, start, files))
        return 1

    session.exec.side_effect = lookup
    answers(session, read)
    agent.db.stage_batches.side_effect = stage
    indexbackend.select_dataset(agent, claim, lambda: None, 2)
    assert events == [
        ("look up", [1, 2, 3]),
        ("stage", 0, 0, [(1, "raw"), (2, "unindexed")]),
        ("look up", [4, 5, 6]),
        ("stage", 1, 2, [(4, "active"), (6, "active again")]),
        ("look up", [7]),
        ("stage", 2, 4, [(7, "tail")]),
    ]
    agent.db.record_select.assert_called_once_with(
        job.id, "t", 5, ANY, 0, 1, [3]
    )


def test_ursadb_estimate_sets_remaining_statement_timeout(monkeypatch):
    """Counting the corpus and pricing the candidates share one deadline."""
    session = MagicMock()
    # The corpus, the retirements, then the candidates.
    session.execute.return_value.one.side_effect = [
        (1, 1, 10),
        (0, 0, 0),
        (1, 10),
    ]
    pin = indexbackend.PinnedScope(["ursadb:tail"], None, 1)
    clock = iter([0, 0.5, 1.0, 1.5]).__next__
    monkeypatch.setattr(lanes, "monotonic", clock)
    agents = {"default": SimpleNamespace(id=None)}
    scope = lanes.UrsadbScope(session, {"default": pin}, '"all"')
    assert lanes.estimate(agents, scope) == (
        10,
        lanes.Estimate(1.0, 10, 10),
    )
    assert [
        args[1]["ms"]
        for args, _ in session.execute.call_args_list
        if str(args[0]).startswith("SET LOCAL statement_timeout")
    ] == [1500, 1000, 500]


def test_ursadb_estimate_has_a_deadline_and_needs_every_candidate(
    ursadb_hunt, fake_ursadb
):
    ids, _ = ursadb_hunt.add_files([("a", b"HIT")])
    ursadb_hunt.db.publish_generation(
        "default", ids[-1], [ursadb_hunt.segment("base", ids)]
    )
    deadlines = []

    def out_of_time(segments, ir, deadline_ms):
        deadlines.append(deadline_ms)
        return [], False

    fake_ursadb.select = out_of_time
    narrow = '{"lit":"484954"}'
    with ursadb_hunt.db.session() as session:
        pin = indexbackend.pin(session, "default")
        with pytest.raises(BackendError, match="ran out of time"):
            price(session, pin, narrow)
        assert 0 < deadlines[0] <= lanes.URSADB_ESTIMATE_SECONDS * 1000
        fake_ursadb.select = lambda *args: ([ids[0], ids[0] + 1], True)
        with pytest.raises(BackendError, match="missing 1 file"):
            price(session, pin, narrow)
        # Every file is counted in the catalog, which must still hold
        # every file of the generation.
        assert price(session, pin, '"all"')
        session.execute(text("DELETE FROM catalogfile"))
        with pytest.raises(BackendError, match="missing 1 file"):
            price(session, pin, '"all"')


@pytest.mark.parametrize("search", [True, False])
def test_retained_pin_waits_out_a_rollback(ursadb_hunt, fake_ursadb, search):
    """Admission pins the generation a rollback makes current, even when
    it has to wait for the rollback's row locks."""
    db = ursadb_hunt.db
    ids, _ = ursadb_hunt.add_files([("a", b"A"), ("b", b"B")])
    old = db.publish_generation(
        "default", ids[0], [ursadb_hunt.segment("1", ids[:1])]
    )
    new = db.publish_generation(
        "default", ids[1], [ursadb_hunt.segment("2", ids)]
    )
    pinned = []

    def locked(gen):
        with db.engine.connect() as other:
            try:
                other.execute(
                    text(
                        "SELECT id FROM indexgeneration WHERE id = :id "
                        "FOR UPDATE NOWAIT"
                    ),
                    {"id": gen.id},
                )
            except OperationalError:
                return True
        return False

    def admit():
        with db.session() as session:
            pinned.append(indexbackend.pin(session, "default", retain=True))
            # Only the pinned row stays locked, not the one it retried past.
            pinned.append((locked(old), locked(new)))

    def submit():
        ursadb_hunt.submit()
        bound = (
            "SELECT array_agg(dataset_id), generation_id, tail_watermark"
            " FROM jobagent a JOIN jobdataset d ON d.job_agent_id = a.id"
            " GROUP BY a.id"
        )
        with db.session() as session:
            row = session.execute(text(bound)).one()
        pinned.extend((indexbackend.PinnedScope(*row), (True, False)))

    with db.engine.connect() as rollback:
        held = rollback.begin()
        rollback.execute(
            text("SELECT id FROM indexgeneration ORDER BY id FOR UPDATE")
        )
        for gen, current in ((new, False), (old, True)):
            rollback.execute(
                text("UPDATE indexgeneration SET current = :c WHERE id = :id"),
                {"c": current, "id": gen.id},
            )
        admission = threading.Thread(target=submit if search else admit)
        admission.start()
        with db.engine.connect() as probe:
            # A transaction would see the first count again and again.
            probe.execution_options(isolation_level="AUTOCOMMIT")
            for _ in range(500):
                waiting = probe.execute(
                    text(
                        "SELECT count(*) FROM pg_stat_activity "
                        "WHERE wait_event_type = 'Lock'"
                    )
                ).scalar()
                if waiting:
                    break
                time.sleep(0.01)
        assert waiting
        held.commit()
        admission.join(10)
    assert new.id != old.id
    assert pinned == [
        indexbackend.PinnedScope([f"ursadb:gen:{old.id}"], old.id, ids[1]),
        (True, False),
    ]


def test_scan_size_uses_the_decoded_length_for_stored_samples(tmp_path):
    raw = tmp_path / "raw"
    stored = tmp_path / "stored"
    raw.write_bytes(b"x" * 1000)
    stored.write_bytes(samples.encode(raw.read_bytes()))
    assert samples.scan_size(str(raw), stored=False) == 1000
    assert samples.scan_size(str(stored), stored=True) == 1000
    assert (
        samples.scan_size(str(stored), stored=False) == stored.stat().st_size
    )
    assert samples.scan_size(str(tmp_path / "missing"), stored=False) is None


@pytest.fixture
def ursadb_lanes(request, monkeypatch):
    if not os.environ.get("MQUERY_TEST_DATABASE_URL"):
        pytest.skip(
            "Set MQUERY_TEST_DATABASE_URL for the ursadb routing tests"
        )
    hunt = request.getfixturevalue("ursadb_hunt")
    monkeypatch.setenv("LANES_ENABLED", "true")
    config.app_config.lanes.clear_cache()
    yield hunt
    config.app_config.lanes.clear_cache()


@pytest.mark.parametrize(
    "hits,unknown,expected",
    [
        ([], False, ("interactive", 0, 10_000)),
        ([0, 1], False, ("sweep", 10_000, 10_000)),
        ([0], True, ("batch", None, None)),
    ],
)
def test_ursadb_routes_by_catalog_bytes(
    ursadb_lanes, fake_ursadb, hits, unknown, expected
):
    db = ursadb_lanes.db
    ids, _ = ursadb_lanes.add_files([("a", b"HIT"), ("b", b"x" * 9997)])
    db.publish_generation(
        "default", ids[-1], [ursadb_lanes.segment("base", ids)]
    )
    if unknown:
        with db.session() as session:
            session.execute(update(CatalogFile).values(size=None))
            session.commit()
    fake_ursadb.select = lambda *args: ([ids[i] for i in hits], True)
    job = db.get_job(ursadb_lanes.submit())
    assert (
        job.lane,
        job.estimate.get("candidate_bytes"),
        job.estimate.get("corpus_bytes"),
    ) == expected


@pytest.mark.parametrize("rule", [RULE, "rule all_files { condition: true }"])
def test_ursadb_routes_reruns_by_new_candidate_bytes(
    ursadb_lanes, fake_ursadb, monkeypatch, rule
):
    db = ursadb_lanes.db
    ids, paths = ursadb_lanes.add_files(
        [("old", b"HIT" + b"x" * 9997)], stored=True
    )
    db.publish_generation(
        "default", ids[-1], [ursadb_lanes.segment("base", ids)]
    )
    first = ursadb_lanes.submit(rule)
    assert db.get_job(first).lane == "sweep"

    # Finish a direct run, whose outcomes go to the ledger.
    monkeypatch.setenv("LANES_ENABLED", "false")
    config.app_config.lanes.clear_cache()
    clean = ursadb_lanes.submit(rule)
    ursadb_lanes.drain()
    assert db.get_job(clean).status == JobStatus.done
    _, new_paths = ursadb_lanes.add_files([("new", b"HIT")], stored=True)

    monkeypatch.setenv("LANES_ENABLED", "true")
    config.app_config.lanes.clear_cache()
    rerun = ursadb_lanes.submit(rule)
    job = db.get_job(rerun)
    assert job.lane == "interactive"
    assert job.estimate["candidate_bytes"] == 3
    assert job.estimate["corpus_bytes"] == 10_003
    ursadb_lanes.drain()
    assert (
        db.get_job(rerun).total_files,
        db.get_job(rerun).candidates_reused,
    ) == (1, 1)
    assert ursadb_lanes.matched(rerun) == set(paths + new_paths)

    full = db.get_job(ursadb_lanes.submit(rule, full_run=True))
    assert full.lane == "sweep"
    if rule == RULE:
        # Past the batch boundary on the indexed file, the tail's 3 bytes
        # are not priced: the search goes to the sweep either way.
        assert full.estimate["candidate_bytes"] == 10_000


def test_corpus_totals_are_counted_once_per_watermark(
    ursadb_hunt, fake_ursadb
):
    db = ursadb_hunt.db
    ids, _ = ursadb_hunt.add_files([("a", b"A" * 10), ("b", b"B" * 20)])
    first = db.publish_generation(
        "default", ids[-1], [ursadb_hunt.segment("1", ids)]
    )

    def eligible(generation_id=None):
        with db.session() as session:
            pin = indexbackend.pin(session, "default")
            if generation_id is not None:
                pin = pin._replace(generation_id=generation_id)
            return lanes.eligible_bytes(session, "default", pin, None)

    assert eligible() == 30
    # Rows up to a published watermark never change, so they are not
    # read again: this change, which breaks that, goes unseen.
    with db.session() as session:
        session.execute(
            update(CatalogFile).where(CatalogFile.id == ids[0]).values(size=1)
        )
        session.commit()
    assert eligible() == 30
    tail, _ = ursadb_hunt.add_files([("c", b"C" * 5)])
    assert eligible() == 35
    # A new watermark adds only the rows above the one counted.
    db.publish_generation(
        "default", tail[-1], [ursadb_hunt.segment("2", [*ids, *tail])]
    )
    assert eligible() == 35
    assert lanes._corpus["default"] == (tail[-1], 0, 35)
    # A pin on an older generation counts its rows afresh.
    assert eligible(first.id) == 26


def test_a_corpus_total_cut_off_goes_on_from_there(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    db = ursadb_hunt.db
    ids, _ = ursadb_hunt.add_files([(n, b"x" * 10) for n in "abc"])
    db.publish_generation("default", ids[-1], [ursadb_hunt.segment("1", ids)])
    monkeypatch.setattr(lanes, "CORPUS_STEP", 1)
    statements = []

    def two_statements():
        statements.append(1)
        if len(statements) > 2:
            raise indexbackend.BackendError("No time left for the estimate")
        return 1000

    with db.session() as session:
        pin = indexbackend.pin(session, "default")
        with pytest.raises(indexbackend.BackendError):
            lanes.eligible_bytes(session, "default", pin, None, two_statements)
        # The ids counted in time are kept.
        assert lanes._corpus["default"] == (ids[1], 0, 20)
        assert lanes.eligible_bytes(session, "default", pin, None) == 30


@pytest.mark.parametrize(
    "hits,lane,priced,sums",
    [([], "interactive", 0, 0), ([0, 1, 2], "sweep", 1000, 1)],
)
def test_ursadb_pricing_stops_once_the_lane_is_certain(
    ursadb_lanes, fake_ursadb, monkeypatch, hits, lane, priced, sums
):
    db = ursadb_lanes.db
    ids, _ = ursadb_lanes.add_files([(name, b"x" * 1000) for name in "abc"])
    db.publish_generation(
        "default", ids[-1], [ursadb_lanes.segment("base", ids)]
    )
    # One aggregate per candidate.
    monkeypatch.setattr(indexbackend, "ID_CHUNK", 1)
    fake_ursadb.select = lambda *args: ([ids[i] for i in hits], True)
    statements = []

    @event.listens_for(db.engine, "before_cursor_execute")
    def record(conn, cursor, statement, params, context, many):
        statements.append(statement)

    job = db.get_job(ursadb_lanes.submit())
    assert (job.lane, job.estimate["candidate_bytes"]) == (lane, priced)
    assert sum("sum(catalogfile.size) FILTER" in s for s in statements) == sums
    # Stopped past the batch boundary, it records what it counted: a
    # share of at least the boundary, not of everything.
    assert job.estimate["share"] == priced / 3000


@pytest.mark.parametrize(
    "slow,corpus,budget",
    [
        # The eligible bytes: nothing to size a budget on.
        ("count(catalogfile.size)", None, 0),
        # The candidates: the batch lane's budget of the known corpus.
        ("FILTER", 3, 1),
    ],
)
def test_ursadb_catalog_statement_timeout_routes_to_batch(
    ursadb_lanes, monkeypatch, slow, corpus, budget
):
    db = ursadb_lanes.db
    ursadb_lanes.add_files([("sample", b"HIT")])
    monkeypatch.setattr(lanes, "URSADB_ESTIMATE_SECONDS", 0.05)
    errors = []

    @event.listens_for(db.engine, "before_cursor_execute", retval=True)
    def delay_catalog_count(conn, cursor, statement, params, context, many):
        if slow in statement and "FROM catalogfile" in statement:
            statement = statement.replace(
                "FROM catalogfile",
                "FROM catalogfile, (SELECT pg_sleep(0.2)) AS delay",
            )
        return statement, params

    @event.listens_for(db.engine, "handle_error")
    def record_error(context):
        errors.append(context.original_exception.pgcode)

    job_id = ursadb_lanes.submit()
    job = db.get_job(job_id)
    assert (
        job.lane == "batch"
        and job.lane_reason == "Candidate bytes are unavailable"
    )
    assert errors == ["57014"]  # query_canceled
    assert job.estimate["corpus_bytes"] == corpus
    assert job.byte_budget == budget
    ursadb_lanes.drain()
    assert db.get_job(job_id).status == JobStatus.done


def test_ursadb_routing_keeps_admission_candidates_and_matches(
    ursadb_lanes, fake_ursadb, monkeypatch
):
    db = ursadb_lanes.db
    ids, paths = ursadb_lanes.add_files(
        [("hit", b"HIT"), ("miss", b"x" * 10_000)]
    )
    first = db.publish_generation(
        "default", ids[-1], [ursadb_lanes.segment("base", ids)]
    )
    tail, tail_paths = ursadb_lanes.add_files(
        [("tail", b"HIT"), ("other", b"HIT")]
    )
    assert db.retire_catalog_files(tail_paths[1:]) == 1
    later = ursadb_lanes.segment("later", [*ids, *tail])
    select_all = fake_ursadb.select
    selected = []

    def narrow(segments, ir, deadline_ms=None):
        if json.loads(ir) == "all":
            return select_all(segments, ir, deadline_ms)
        return [ids[0]], True

    fake_ursadb.select = narrow
    select_ids = fake_ursadb.select_ids

    def select_with_publish(segments, ir, deadline_ms, *, with_bytes):
        selected.append(([s.ids for s in segments], ir))
        if len(selected) == 2:
            db.publish_generation("default", tail[-1], [later])
            ursadb_lanes.add_files([("after", b"HIT")])
        return select_ids(segments, ir, deadline_ms, with_bytes=with_bytes)

    monkeypatch.setattr(fake_ursadb, "select_ids", select_with_publish)
    batches = []
    stage = db.stage_batches

    def record_batch(job_id, token, part, start, files):
        batches.append([id for id, _ in files])
        return stage(job_id, token, part, start, files)

    monkeypatch.setattr(db, "stage_batches", record_batch)
    monkeypatch.setenv("LANES_ENABLED", "false")
    config.app_config.lanes.clear_cache()
    baseline = ursadb_lanes.submit()
    ursadb_lanes.drain()
    monkeypatch.setenv("LANES_ENABLED", "true")
    config.app_config.lanes.clear_cache()
    # A full run, so it is not served from the baseline's results.
    routed = ursadb_lanes.submit(full_run=True)
    claim = db.lease("default")
    assert claim is not None
    assert (claim.generation_id, claim.tail_watermark) == (first.id, tail[-1])
    tasks.run_claim(db, "default", claim)
    ursadb_lanes.drain()
    job = db.get_job(routed)
    assert job.lane == "interactive"
    assert job.estimate["candidate_bytes"] == 6
    assert job.estimate["corpus_bytes"] == 10_006
    assert job.byte_budget == 10
    assert len(selected) == 3 and selected[0] == selected[1] == selected[2]
    assert batches == [[ids[0], tail[0]]] * 2
    assert (
        ursadb_lanes.matched(baseline)
        == ursadb_lanes.matched(routed)
        == {
            paths[0],
            tail_paths[0],
        }
    )


EVERY_FILE_RULE = "rule r { condition: true }"


def test_every_file_is_streamed_and_covered_once(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """A search of every file reads its batches from the catalog a window
    at a time, never as one list, and covers each catalog file of its
    pinned scope that is still active exactly once, a batch whose lease
    ran out included."""
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 2)
    monkeypatch.setattr(dbmodule, "BATCH_WINDOW", 2)
    db = ursadb_hunt.db
    ids, paths = ursadb_hunt.add_files([(f"f{i}", b"x") for i in range(14)])
    db.publish_generation(
        "default", ids[8], [ursadb_hunt.segment("g", ids[:9])]
    )
    assert db.retire_catalog_files(paths[::3]) == 5
    active = [path for i, path in enumerate(paths) if i % 3]
    job_id = ursadb_hunt.submit(raw_yara=EVERY_FILE_RULE)
    # Above the pinned tail: not the search's.
    ursadb_hunt.add_files([("late", b"x")])

    tasks.run_claim(db, "default", db.lease("default"))
    with db.session() as session:
        batches = session.exec(
            select(JobDelivery).where(JobDelivery.part >= 0)
        ).all()
        assert [b.count for b in batches] == [2, 2]
    lost = db.lease("default")  # Its worker is gone.
    assert lost is not None and lost.files == active[:2]
    # A later retirement must not change the file count of this stream.
    assert db.retire_catalog_files(active[-1:]) == 1
    ursadb_hunt.drain()
    assert db.get_job(job_id).status == JobStatus.processing
    db.watch_searches(db.now() + dbmodule.lease_seconds() + 1)
    ursadb_hunt.drain()
    assert not db.acknowledge_batch(job_id, lost.token, [], 0)

    job = db.get_job(job_id)
    assert job.status == JobStatus.done
    assert job.files_retired == 5
    assert job.total_files == job.files_processed == len(active)
    assert ursadb_hunt.matched(job_id) == set(active)
    with db.session() as session:
        batches = session.exec(
            select(JobDelivery)
            .where(JobDelivery.part >= 0)
            .order_by(col(JobDelivery.part))
        ).all()
        dataset = session.exec(select(JobDataset)).one()
    assert [(b.start_offset, b.end_offset) for b in batches] == [
        (i, min(i + 2, len(active))) for i in range(0, len(active), 2)
    ]
    assert {b.state for b in batches} == {"done"}
    assert [b.attempts for b in batches].count(2) == 1
    assert (dataset.covered, dataset.stream_next) == (len(active), None)


@pytest.mark.parametrize("counted", (True, False))
def test_every_file_search_ends_when_the_catalog_changes_under_it(
    ursadb_hunt, fake_ursadb, monkeypatch, counted
):
    """After it counted the files, or after a registration did for it."""
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 1)
    monkeypatch.setattr(dbmodule, "BATCH_WINDOW", 1)
    monkeypatch.setattr(indexbackend, "COUNT_STEP", 1)
    ids, _ = ursadb_hunt.add_files([("a", b"x"), ("b", b"x")])
    job_id = ursadb_hunt.submit(raw_yara=EVERY_FILE_RULE)
    db = ursadb_hunt.db
    if counted:
        tasks.run_claim(db, "default", db.lease("default"))
    with db.session() as session:
        session.execute(
            text("DELETE FROM catalogfile WHERE id = :id"), {"id": ids[1]}
        )
        session.commit()
    ursadb_hunt.drain()
    job = db.get_job(job_id)
    assert job.status == JobStatus.incomplete
    assert "catalog changed" in job.error


def test_a_streamed_select_refills_its_window_until_the_end(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 1)
    monkeypatch.setattr(dbmodule, "BATCH_WINDOW", 2)
    _, paths = ursadb_hunt.add_files([(f"f{i}", b"x") for i in range(40)])
    job_id = ursadb_hunt.submit(raw_yara=EVERY_FILE_RULE)
    ursadb_hunt.drain()
    job = ursadb_hunt.db.get_job(job_id)
    assert (job.status, job.files_processed) == (JobStatus.done, 40)
    assert ursadb_hunt.matched(job_id) == set(paths)


def test_a_step_deadline_is_written_once_a_budget():
    written, timer = [], []
    db = SimpleNamespace(renew_deadline=lambda token, s: written.append(s))
    keep = dbmodule.Database.deadline_keeper(db, "t", 10, timer.append)
    for _ in range(100):
        keep(30)
    assert timer == [30] * 100 and written == [60]


def keep_live(job_id, live=True, webhook=None):
    return app.job_keep_live(job_id, live, app.User(None), webhook)


def test_a_search_kept_live_finds_what_a_fresh_run_finds(
    ursadb_hunt, fake_ursadb
):
    """Kept live, a done search takes a pass over the files added since
    it ran, now and at each generation: through the new segments and the
    tail only, dropping the matches of files retired since, and it is
    done, with a certificate of all it covered, in between."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    old, paths = hunt.add_files([("a", b"HIT a"), ("b", b"no")], stored=True)
    first = hunt.segment("g1", old)
    db.publish_generation("default", old[-1], [first])
    job_id = hunt.submit()
    with pytest.raises(app.HTTPException, match="Only a done search"):
        keep_live(job_id)
    hunt.drain()
    with pytest.raises(app.HTTPException, match="Job not found"):
        keep_live("nosuchjob")
    tail, _ = hunt.add_files([("c", b"HIT c")], stored=True)
    raw, _ = hunt.add_files([("e", b"HIT e")])
    keep_live(job_id)  # The tail, at once.
    hunt.drain()
    assert len(hunt.matched(job_id)) == 3

    assert db.retire_catalog_files([paths[0]]) == 1
    new, _ = hunt.add_files([("f", b"HIT f"), ("g", b"no")], stored=True)
    replaced, _ = hunt.add_files([("e", b"clean")])
    fake_ursadb.seen.clear()
    seg = tail + raw + new + replaced
    db.publish_generation("default", seg[-1], [first, hunt.segment("g2", seg)])
    hunt.drain()
    assert fake_ursadb.seen[-1][0] == [seg]  # Not the segment of before.
    job = db.get_job_detail(job_id)
    assert (job.status, job.live, job.total_files) == (JobStatus.done, True, 3)
    listed = db.get_job_matches(job_id).job
    assert (listed.live, listed.new_matches) == (True, job.new_matches)
    fresh = hunt.submit(full_run=True)
    hunt.drain()
    assert hunt.matched(job_id) == hunt.matched(fresh)
    assert len(hunt.matched(job_id)) == job.files_matched == 2
    with db.session() as session:
        assert huntcertificate.verify(session, job_id)

    keep_live(job_id, False)
    late, _ = hunt.add_files([("h", b"HIT h")], stored=True)
    db.publish_generation(
        "default", late[-1], [hunt.segment("g3", old + seg + late)]
    )
    hunt.drain()
    assert not db.get_job_detail(job_id).live
    assert not db.get_job_matches(job_id).job.live
    assert len(hunt.matched(job_id)) == 2


def _kept_live_hunt(hunt):
    old, paths = hunt.add_files([("a", b"HIT a"), ("b", b"no")], stored=True)
    segments = [hunt.segment("g1", old)]
    hunt.db.publish_generation("default", old[-1], segments)
    job_id = hunt.submit()
    hunt.drain()
    keep_live(job_id)

    def publish(specs, stored=True, lost=0):
        ids, names = (
            hunt.add_files(specs, stored=stored) if specs else ([], [])
        )
        for name in names[:lost]:
            os.unlink(name)  # No verdict for it.
        if ids:
            segments.append(hunt.segment(f"g{len(segments) + 1}", ids))
        top = max(json.loads(p.read_text())[-1] for p in segments)
        hunt.db.publish_generation("default", top, segments)
        hunt.drain()
        return hunt.db.get_job_detail(job_id)

    return job_id, paths, publish


def test_a_search_kept_live_outlives_failed_passes(ursadb_hunt, fake_ursadb):
    """A pass that ends incomplete runs again from its floor at the next
    publish, transient failures retry within each pass, and a cancel
    stops keeping it live."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    job_id, paths, publish = _kept_live_hunt(hunt)
    select_all, failures = fake_ursadb.select, []

    def flaky(segments, ir, deadline_ms=None):
        if deadline_ms is not None and failures:
            return failures.pop(), False
        return select_all(segments, ir)

    fake_ursadb.select = flaky
    for n in range(3):  # One timeout in each pass: it retries.
        failures.append([])
        job = publish([(f"c{n}", b"HIT c")])
        db.watch_searches(job.retry_at)
        hunt.drain()
    job = db.get_job_detail(job_id)
    assert (job.status, job.files_matched, job.live) == (
        JobStatus.done,
        4,
        True,
    )

    job = publish([("d", b"HIT d"), ("e", b"HIT e")], stored=False, lost=1)
    assert (job.status, job.live, job.files_matched) == (
        JobStatus.incomplete,
        True,
        5,
    )
    job = publish([("f", b"HIT f")])  # From the same floor again.
    assert (job.status, job.files_matched) == (JobStatus.incomplete, 6)

    keep_live(job_id)  # A pass now, from the floor, cancelled:
    db.cancel_job(job_id)  # what it had above the floor is gone.
    job = publish([("h", b"HIT h")])
    assert (job.status, job.live, job.files_matched) == (
        JobStatus.cancelled,
        False,
        4,
    )
    with pytest.raises(app.HTTPException, match="Only a done search"):
        keep_live(job_id)


def test_a_generation_published_during_a_failed_pass_is_searched(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """A pass that fails for good catches up with a generation published
    while it ran, as a done one does: no later publish may come."""
    hunt = ursadb_hunt
    job_id, _, publish = _kept_live_hunt(hunt)
    with monkeypatch.context() as patch:
        patch.setattr(hunt, "drain", lambda: None)  # The pass still runs.
        publish([("lost", b"HIT")], stored=False, lost=1)
    job = publish([("new", b"HIT new")])
    assert job.status == JobStatus.incomplete  # "lost" has no verdict.
    assert "new.zst" in {Path(p).name for p in hunt.matched(job_id)}


def test_a_search_older_than_catalog_ids_is_not_kept_live(
    ursadb_hunt, fake_ursadb
):
    hunt = ursadb_hunt
    ids, _ = hunt.add_files([("a", b"HIT a")], stored=True)
    hunt.db.publish_generation("default", ids[-1], [hunt.segment("g", ids)])
    job_id = hunt.submit()
    hunt.drain()
    with hunt.db.session() as session:
        session.execute(text("UPDATE match SET catalog_file_id = NULL"))
        session.commit()
    # Its matches could not be dropped when their files are retired.
    with pytest.raises(app.HTTPException, match="older than catalog ids"):
        keep_live(job_id)


def test_a_search_kept_live_before_catalog_ids_stops_at_its_next_pass(
    ursadb_hunt, fake_ursadb
):
    """Kept live by an older release, its matches can't be dropped when
    their files retire: the next publish stops keeping it live."""
    hunt = ursadb_hunt
    job_id, _, publish = _kept_live_hunt(hunt)
    with hunt.db.session() as session:
        session.execute(text("UPDATE match SET catalog_file_id = NULL"))
        session.commit()
    job = publish([("new", b"HIT new")])
    assert job.status == JobStatus.done
    assert "new.zst" not in {Path(p).name for p in hunt.matched(job_id)}
    with hunt.db.session() as session:
        assert session.execute(
            text("SELECT start_id FROM jobagent")
        ).scalars().all() == [None]


def test_a_pass_drops_retired_matches_and_keeps_its_lane(
    ursadb_hunt, fake_ursadb
):
    """A publish without new files still drops the matches of files
    retired since; a pass is never moved to another lane."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    job_id, paths, publish = _kept_live_hunt(hunt)
    assert db.retire_catalog_files([paths[0]]) == 1
    publish([])  # No new file.
    assert hunt.matched(job_id) == set()
    with db.session() as session:
        session.execute(
            update(Job).values(
                byte_budget=1,
                estimate={"sweepable": True, "corpus_bytes": 100},
            )
        )
        session.commit()
    job = publish([(f"c{i}", b"HIT c") for i in range(60)])
    assert (job.status, job.lane, job.files_matched) == (
        JobStatus.done,
        lanes.BATCH,
        60,
    )


def test_a_pass_closes_a_range_only_on_an_unbroken_chain(
    ursadb_hunt, fake_ursadb, monkeypatch
):
    """A pass's range holds its own matches and closes only on the
    search's closed range below it: verdicts of a pass by a worker the
    ledger does not vouch for are never reused, through later passes
    either."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    job_id, paths, publish = _kept_live_hunt(hunt)
    publish([("c", b"HIT c")])
    with db.session() as session:
        rows = session.execute(
            text("SELECT count(*) FROM huntmatch GROUP BY range_id")
        ).all()
    assert sorted(rows) == [(1,), (1,)]  # a, then c only
    real = reuse.vouches
    monkeypatch.setattr(reuse, "vouches", lambda *args: False)
    publish([("d", b"HIT d")])
    monkeypatch.setattr(reuse, "vouches", real)
    publish([("e", b"HIT e")])
    again = hunt.submit()
    hunt.drain()
    job = db.get_job_detail(again)
    assert (job.candidates_reused, job.accounting.files_scanned) == (3, 2)
    assert hunt.matched(again) == hunt.matched(job_id)


def test_a_pass_keeps_its_range_beside_a_search_that_has_all(
    ursadb_hunt, fake_ursadb
):
    """The range of the next pass closes only on top of it."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    job_id, _, publish = _kept_live_hunt(hunt)
    add = hunt.add_files

    def add_and_search(*args, **kwargs):
        added = add(*args, **kwargs)
        fresh = hunt.submit()
        hunt.drain()
        assert len(ledger(db, fresh)) == 1
        return added

    hunt.add_files = add_and_search
    publish([("c", b"HIT c")])
    assert len(ledger(db, job_id)) == 2


def test_a_pass_again_from_its_floor_forgets_what_it_found(
    ursadb_hunt, fake_ursadb
):
    """A pass that runs again from its floor finds again what an earlier
    attempt found, or not: a raw file rewritten in between is no match."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    job_id, paths, publish = _kept_live_hunt(hunt)
    assert publish([("c", b"HIT c"), ("e", b"HIT e")], False, 1).status == (
        JobStatus.incomplete
    )
    rewritten = [p for p in hunt.matched(job_id) if p.endswith("/e")]
    Path(rewritten[0]).write_bytes(b"clean now")
    db.retire_catalog_files([rewritten[0][:-1] + "c"])
    assert publish([("d", b"HIT d")]).status == JobStatus.done
    fresh = hunt.submit(full_run=True)
    hunt.drain()
    assert hunt.matched(job_id) == hunt.matched(fresh)
    assert len(hunt.matched(job_id)) == 2  # a and d


def test_explain_names_the_step_that_decided_each_file(
    ursadb_hunt, fake_ursadb
):
    hunt = ursadb_hunt
    explain = importlib.import_module(f"{_pkg}.explain").explain
    files = {"hit": b"HIT!", "late": b"xxHIT", "none": b"x", "retired": b"HIT"}
    ids, paths = hunt.add_files(files.items())
    by_name = dict(zip(files, paths, strict=True))
    hunt.db.publish_generation("default", ids[-1], [hunt.segment("s", ids)])
    hunt.db.retire_catalog_files([by_name["retired"]])

    def select(segments, ir, deadline_ms=None):
        # The index has no "HIT" in "none", no "ZZZZ" and no file under 3
        # bytes.
        held = {i for s in segments for i in s.ids} - {ids[2]}
        gone = "filesize" in ir or "5a5a5a5a" in ir
        return sorted(set() if gone else held), True

    fake_ursadb.select = select
    job_id = hunt.submit(
        "rule r { strings: $a = { 48 49 54 } condition: $a at 0 }"
    )
    hunt.drain()
    after, _ = hunt.add_files([("after", b"HIT")])
    plugins = tasks.PluginManager("", hunt.db)

    def why(file, job=job_id):
        return explain(hunt.db, job, str(file), plugins)

    found = why(by_name["hit"])
    assert found["stage"] == "match"
    (hit,) = found["rules"]["r"]["$a"]
    assert (hit["offset"], hit["ascii"]) == (0, "HIT!")
    sha256 = hashlib.sha256(b"HIT!").hexdigest()
    assert why(sha256)["file"]["id"] == ids[0]
    late = why(ids[1])
    assert late["stage"] == "condition_false"
    assert late["hits"] == {"r": {"$a": 1}}
    assert "hex" not in json.dumps(late)
    none = why(by_name["none"])
    assert none["stage"] == "index"
    assert none["index"]["missing"] == [{"lit": "484954", "gram": "484954"}]
    assert why(by_name["retired"])["stage"] == "retired"
    assert why(after[0])["stage"] == "not_pinned"
    assert why("/nowhere")["stage"] == "not_found"
    assert why("\u00b2")["stage"] == "not_found"

    sized = hunt.submit(
        'rule s { strings: $a = "HIT" condition: $a and filesize < 3 }'
    )
    hunt.drain()
    assert why(by_name["hit"], sized)["stage"] == "gate"
    both = hunt.submit(
        'rule b { strings: $a = "HIT" $b = "ZZZZ" condition: $a and $b }'
    )
    hunt.drain()
    assert why(by_name["hit"], both)["index"]["missing"] == [
        {"lit": "5a5a5a5a", "gram": "5a5a5a5a"}
    ]
    waiting = hunt.submit(RULE)
    assert why(by_name["hit"], waiting)["stage"] == "not_scanned"
    # A path written again after the search still names what it matched.
    hunt.add_files([("hit", b"HIT!!")])
    assert why(by_name["hit"])["file"]["id"] == ids[0]
    # A match stored without its catalog id is found by its path.
    with hunt.db.session() as session:
        session.execute(text("UPDATE match SET catalog_file_id = NULL"))
        session.commit()
    assert why(by_name["hit"])["stage"] == "match"
    # A match needs no index; an index that can't answer says so.
    fake_ursadb.select = lambda segments, ir, deadline_ms=None: ([], False)
    assert why(by_name["hit"])["stage"] == "match"
    assert why(ids[1])["stage"] == "unknown"
    fake_ursadb.select = select
    # A file that can't be probed lacks nothing it is known to lack.
    Path(by_name["none"]).unlink()
    assert why(by_name["none"])["index"]["missing"] is None
    with pytest.raises(app.HTTPException, match="Job not found"):
        app.job_explain("nope", "1", plugins)


@pytest.fixture
def hooks(monkeypatch, tmp_path):
    """Webhook hosts resolve to a public address; POSTs are recorded,
    and answered with the statuses (or exceptions) in `replies`."""
    found = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))
    ]
    monkeypatch.setattr(webhooks.socket, "getaddrinfo", lambda *a, **k: found)
    state = SimpleNamespace(posts=[], replies=[])

    def post(url, body, headers):
        webhooks.check_url(url)
        state.posts.append((url, json.loads(body), headers))
        reply = state.replies.pop(0) if state.replies else 204
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(webhooks, "post", post)
    return state


def test_a_pass_reports_its_diff_and_posts_it_once(
    ursadb_hunt, fake_ursadb, monkeypatch, tmp_path, hooks
):
    """A pass's new matches and the files it dropped as retired show in
    its diff and go out in one signed POST, tried again with the same
    key after a failure and with the rows behind it held back too."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    job_id, paths, publish = _kept_live_hunt(hunt)
    with pytest.raises(app.HTTPException, match="http:// or https://"):
        keep_live(job_id, webhook="file:///etc/passwd")
    keep_live(job_id, webhook="http://hook.test/in/SECRET")
    assert db.get_job_detail(job_id).new_matches is None  # No pass yet.
    with pytest.raises(app.HTTPException, match="no pass"):
        app.job_diff(job_id, 1, None, app.User(None))
    assert db.retire_catalog_files([paths[0]]) == 1
    job = publish([("c", b"HIT c"), ("d", b"HIT d"), ("e", b"no")])
    assert job.new_matches == 2
    diff = app.job_diff(job_id, 1, None, app.User(None))
    assert diff["gone"] == [paths[0]] and diff["new_matches"] == 2
    assert [m["rules"] for m in diff["new"]] == [["r"]]
    after = diff["next_cursor"]
    assert len(app.job_diff(job_id, 10, after, app.User(None))["new"]) == 1
    publish([("f", b"HIT f")])  # A second POST for the same URL.

    secret = tmp_path / "secret"
    secret.write_text("s3cret\n")
    monkeypatch.setenv("WEBHOOK_SECRET_FILE", str(secret))
    config.app_config.webhook.clear_cache()
    hooks.replies = [ConnectionRefusedError("to /in/SECRET"), 204, 204]
    now = int(time.time())
    assert webhooks.send_due(db, now)
    assert not webhooks.send_due(db, now + 1)  # The second waits too.
    assert webhooks.send_due(db, now + 2)
    url, body, headers = hooks.posts[-1]
    assert hooks.posts[0] == hooks.posts[1]
    assert url == "http://hook.test/in/SECRET"
    assert body["gone"] == [paths[0]] and len(body["matches"]) == 2
    assert headers["Idempotency-Key"] == body["key"]
    sign = hmac.new(b"s3cret", json.dumps(body).encode(), hashlib.sha256)
    assert headers["X-Mquery-Signature"] == "sha256=" + sign.hexdigest()
    assert body["text"].startswith("mquery: 2 new matches for search")
    sent = app.job_diff(job_id, 1, None, app.User(None))["webhooks"]
    assert [(d["attempts"], d["sent"], d["error"]) for d in sent] == [
        (0, None, None),
        (1, now + 2, None),
    ]
    assert webhooks.send_due(db, now + 2)
    assert not webhooks.send_due(db, now + 2)
    assert webhooks.prune(db, now + webhooks.KEEP + 1) == 0
    with db.session() as session:
        assert dict(session.execute(webhooks.COUNTS).all()) == {"sent": 2}


def test_a_pass_that_ends_incomplete_posts_once(
    ursadb_hunt, fake_ursadb, hooks
):
    """A pass posts what it found however it ends, out of attempts too;
    run again from its floor, it posts only what it had not, and a file
    it posted that is retired since as gone."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    job_id, paths, publish = _kept_live_hunt(hunt)
    keep_live(job_id, webhook="http://hook.test/")
    job = publish([("x", b"HIT x"), ("d", b"HIT d")], stored=False, lost=1)
    assert job.status == JobStatus.incomplete
    job = publish([("f", b"HIT f")])
    assert job.status == JobStatus.incomplete  # x is still lost.
    while webhooks.send_due(db):
        pass
    posted = [m["file"] for _, b, _ in hooks.posts for m in b["matches"]]
    assert [p.rsplit("/")[-1] for p in posted] == ["d", "f.zst"]

    assert db.retire_catalog_files([posted[0]]) == 1
    select_all = fake_ursadb.select
    fake_ursadb.select = lambda segments, ir, deadline_ms=None: (
        ([], False) if deadline_ms else select_all(segments, ir)
    )
    job = publish([("g", b"HIT g")])
    while job.retry_at is not None:  # Every attempt runs out of time.
        db.watch_searches(job.retry_at)
        hunt.drain()
        job = db.get_job_detail(job_id)
    assert job.status == JobStatus.incomplete
    while webhooks.send_due(db):
        pass
    assert [b["gone"] for _, b, _ in hooks.posts[2:]] == [[posted[0]]]


def test_a_file_retired_during_a_failed_pass_is_posted_gone(
    ursadb_hunt, fake_ursadb, hooks, monkeypatch
):
    """The catch-up after a pass that failed for good drops the matches
    of files retired meanwhile, and no pass follows to post them."""
    hunt, db = ursadb_hunt, ursadb_hunt.db
    job_id, paths, publish = _kept_live_hunt(hunt)
    keep_live(job_id, webhook="http://hook.test/")
    with monkeypatch.context() as patch:
        patch.setattr(hunt, "drain", lambda: None)
        publish([("lost", b"HIT")], stored=False, lost=1)
    assert db.retire_catalog_files([paths[0]]) == 1
    hunt.drain()
    assert db.get_job_detail(job_id).status == JobStatus.incomplete
    assert hunt.matched(job_id) == set()
    while webhooks.send_due(db):
        pass
    assert [paths[0]] in [b["gone"] for _, b, _ in hooks.posts]


def test_a_webhook_is_set_by_an_admin_to_a_public_host(
    ursadb_hunt, fake_ursadb, monkeypatch, hooks
):
    job_id, _, _ = _kept_live_hunt(ursadb_hunt)
    private = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))
    ]
    monkeypatch.setattr(
        webhooks.socket, "getaddrinfo", lambda *a, **k: private
    )
    with pytest.raises(app.HTTPException, match="not a public address"):
        keep_live(job_id, webhook="http://metadata.test/")
    for address in (
        "64:ff9b::a9fe:a9fe",
        "::7f00:1",
        "fec0::1",
        "192.88.99.1",
    ):
        assert not webhooks._public(address)
    assert webhooks._public("64:ff9b::5db8:d822")  # 93.184.216.34
    for bad in (
        "http://a..b/",
        "http://" + "a" * 64 + ".test/",
        "http://h:x/",
    ):
        with pytest.raises(app.HTTPException, match="valid host"):
            keep_live(job_id, webhook=bad)
    monkeypatch.setattr(app, "get_user_roles", lambda user: [])
    with pytest.raises(app.HTTPException, match="Only an admin"):
        keep_live(job_id, webhook="http://hook.test/")


def test_one_bad_webhook_holds_back_no_other(ursadb_hunt, hooks):
    """A row whose URL or address fails, or that is refused for good,
    backs off or is given up without holding other URLs back; errors
    never show a URL's path."""
    db = ursadb_hunt.db
    with db.session() as session:
        for url in (
            "http://a..b/x",
            "http://hook.test/SECRET",
            "http://ok.test/",
        ):
            webhooks.enqueue(session, url, "s", "t", [(1, "f", ["r"])])
        session.commit()
    hooks.replies = [400, 204]
    now = int(time.time())
    while webhooks.send_due(db, now):
        pass
    with db.session() as session:
        rows = session.exec(select(webhooks.WebhookOutbox)).all()
    assert [(r.sent, r.next_try, r.error) for r in rows] == [
        (None, now + 2, "A webhook URL needs a valid host and port"),
        (None, None, "HTTP 400"),
        (now, now + webhooks.LEASE, None),
    ]
    assert webhooks.prune(db, now + webhooks.KEEP + 1) == 1


def test_a_post_has_one_deadline(monkeypatch):
    """A receiver that trickles its reply gets TIMEOUT seconds in all."""
    monkeypatch.setenv("WEBHOOK_ALLOW_PRIVATE_NETWORKS", "true")
    config.app_config.webhook.clear_cache()
    monkeypatch.setattr(webhooks, "TIMEOUT", 1)
    server = socket.create_server(("127.0.0.1", 0))

    def trickle():
        conn, _ = server.accept()
        conn.recv(65536)
        try:
            for byte in b"HTTP/1.1 200 OK\r\nA: b\r\n\r\n":
                conn.send(bytes([byte]))
                time.sleep(0.1)
        except OSError:
            pass
        conn.close()

    threading.Thread(target=trickle, daemon=True).start()
    url = f"http://127.0.0.1:{server.getsockname()[1]}/"
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        webhooks.post(url, b"{}", {})
    assert time.monotonic() - started < 2
    config.app_config.webhook.clear_cache()
