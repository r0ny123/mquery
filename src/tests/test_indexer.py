"""Tests for the indexer: batch indexing, size-tiered compaction,
resumability across SIGKILL, rollback, pin-aware GC, and the inventory
invariant.

Unit tests run standalone with the real `ursadb` CLI and `ursadb` binding.
Database tests and drills run against Postgres when
`MQUERY_TEST_DATABASE_URL` is set (or a local throwaway server can start)
and skip cleanly otherwise. The Malpedia drill runs only when
`MQUERY_TEST_MALPEDIA` names a corpus directory.
"""

import errno
from collections import Counter
import hashlib
import fcntl
import gzip
import importlib
import io
import json
from functools import partial
import os
from dataclasses import replace
import random
import shutil
import signal
import subprocess
import sys
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import yara_x
from sqlalchemy import create_engine, event, text
from sqlmodel import Session, SQLModel, col, delete, select, update

_src = Path(__file__).resolve().parents[1]
if str(_src.parent) not in sys.path:
    sys.path.insert(0, str(_src.parent))
_pkg = _src.name

app = importlib.import_module(f"{_pkg}.app")
config = importlib.import_module(f"{_pkg}.config")
conftest = importlib.import_module(f"{_pkg}.tests.conftest")
dbmodule = importlib.import_module(f"{_pkg}.db")
indexbackend = importlib.import_module(f"{_pkg}.lib.indexbackend")
metadata = importlib.import_module(f"{_pkg}.metadata")
reuse = importlib.import_module(f"{_pkg}.reuse")
indexer = importlib.import_module(f"{_pkg}.indexer")
jobqueue = importlib.import_module(f"{_pkg}.jobqueue")
livehunt = importlib.import_module(f"{_pkg}.livehunt")
samples = importlib.import_module(f"{_pkg}.lib.samples")
samplestore = importlib.import_module(f"{_pkg}.samplestore")
yarax = importlib.import_module(f"{_pkg}.lib.yarax")
scanworker = importlib.import_module(f"{_pkg}.scanworker")
sweep = importlib.import_module(f"{_pkg}.sweep")
tasks = importlib.import_module(f"{_pkg}.tasks")

generation = importlib.import_module(f"{_pkg}.models.generation")
IndexGeneration = generation.IndexGeneration
CatalogFile = generation.CatalogFile
YaraxRuleset = importlib.import_module(f"{_pkg}.models.yarax").YaraxRuleset
Job = importlib.import_module(f"{_pkg}.models.job").Job
JobStatus = importlib.import_module(f"{_pkg}.models.job").JobStatus
JobAgent = importlib.import_module(f"{_pkg}.models.jobagent").JobAgent
QueryRequestSchema = importlib.import_module(
    f"{_pkg}.schema"
).QueryRequestSchema
BackendError = indexbackend.BackendError
Options = indexer.Options


def _find_ursadb() -> str:
    try:
        return indexer.resolve_ursadb_bin()
    except FileNotFoundError:
        if conftest.REQUIRE_URSADB:
            raise
        pytest.skip("ursadb CLI binary not found")
        raise


def _build(ursadb_bin, segment, manifest, *extra):
    indexer._run_ursadb(
        [ursadb_bin, "build", str(segment), str(manifest), *extra]
    )


def check_inventory(db, group="default"):
    """Check, in one snapshot, that the current generation's segments hold
    exactly the group's catalog ids up to its watermark."""
    engine = db.engine.execution_options(isolation_level="REPEATABLE READ")
    with Session(engine) as session:
        current = session.exec(
            select(IndexGeneration)
            .where(IndexGeneration.agent_group == group)
            .where(IndexGeneration.current)
        ).one_or_none()
        ids, watermark = [], 0
        if current is not None:
            watermark = current.watermark
            specs = indexbackend.parse_manifest(current.manifest)
            segments = indexbackend.open_segments(specs)
            ids, complete = indexbackend.call_ursadb(
                "select", lambda m: m.select(segments, '"all"')
            )
            assert complete
            assert len(ids) == sum(s.file_count for s in segments)
        first = db.catalog_mismatch(session, group, watermark, ids)
        assert first is None, f"inventory differs at id {first}"
        total = session.execute(
            text("SELECT count(*) FROM catalogfile WHERE agent_group = :g"),
            {"g": group},
        ).scalar_one()
    return {
        "segment_files": len(ids),
        "tail_files": total - len(ids),
        "total_files": total,
    }


def _current(db, group="default"):
    with db.session() as session:
        return session.exec(
            select(IndexGeneration)
            .where(IndexGeneration.agent_group == group)
            .where(IndexGeneration.current)
        ).one_or_none()


@pytest.fixture(scope="session")
def pg_database_url(request):
    url = os.environ.get(conftest.URL_VARIABLE)
    if url:
        return url
    if (
        os.geteuid() == 0
        or not conftest._postgres_tool("initdb")
        or not conftest._postgres_tool("pg_ctl")
    ):
        pytest.skip(f"Postgres tests require {conftest.URL_VARIABLE}")
    try:
        return request.getfixturevalue("database_url")
    except Exception as exc:
        pytest.skip(f"Postgres unavailable: {exc}")


@pytest.fixture
def ursadb_env(pg_database_url, monkeypatch, tmp_path):
    ursadb_bin = _find_ursadb()
    conftest.ursadb_or_skip()
    db = dbmodule.Database()
    db.engine = create_engine(pg_database_url, pool_size=20)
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
    monkeypatch.setenv("MQUERY_URSADB_BIN", ursadb_bin)
    monkeypatch.setattr(metadata, "FINE_SLACK_NS", 0)
    monkeypatch.setattr(tasks, "Database", lambda *args: db)

    def plugins(manager, *args):
        manager.active_plugins = []
        manager.plugin_classes = []

    monkeypatch.setattr(tasks.PluginManager, "__init__", plugins)

    def inline(job, files, records, next_file):
        state = scanworker.ProcessState(db)
        reply = scanworker.scan_batch(state, job, files, records)
        results = scanworker.ScanResults(scanworker.settle(reply))
        results.clean = reply[5]
        return results

    monkeypatch.setattr(scanworker, "run", inline)
    db.register_active_agent("default", {}, [])
    db.set_config_key("Mquery", "query_allow_slow", "true")

    data_dir = tmp_path / "ursadbdata"
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()

    def add_files(specs, group="default"):
        entries = []
        for name, content in specs:
            p = corpus_dir / name
            p.write_bytes(content)
            entries.append(str(p))
        ids = db.register_catalog_files(group, entries)
        return ids, entries

    def submit(raw_yara):
        data = QueryRequestSchema(
            method="query",
            raw_yara=raw_yara,
            force_slow_queries=True,
        )
        return app.query(data, app.User(None)).query_hash

    def drain_jobs():
        while (claim := db.lease("default")) is not None:
            try:
                tasks.run_claim(db, "default", claim)
            except (RuntimeError, OSError):
                pass

    def matched(job_id):
        found = db.get_job_matches(job_id, limit=10000).matches
        return {m["file"] for m in found}

    def opts(**kwargs):
        return Options(data_dir=data_dir, ursadb_bin=ursadb_bin, **kwargs)

    yield SimpleNamespace(
        db=db,
        opts=opts,
        db_url=pg_database_url,
        ursadb_bin=ursadb_bin,
        data_dir=data_dir,
        corpus_dir=corpus_dir,
        add_files=add_files,
        submit=submit,
        drain_jobs=drain_jobs,
        matched=matched,
    )
    config.app_config.mquery.clear_cache()
    db.engine.dispose()


# --- Unit tests (no Postgres required) ---


def test_group_dirs_and_resolve_ursadb_bin(tmp_path, monkeypatch):
    seg_dir, stg_dir = indexer.group_dirs(tmp_path, "grp/1")
    assert seg_dir.is_dir() and stg_dir.is_dir()
    assert seg_dir.parent == stg_dir.parent
    assert "grp%2F1" in str(seg_dir)
    for bad in ("", ".", ".."):
        with pytest.raises(ValueError):
            indexer.group_dirs(tmp_path, bad)
    # Any spelling of the data dir gives the same absolute paths.
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "link").symlink_to(real)
    monkeypatch.chdir(tmp_path)
    resolved = indexer.group_dirs(real.resolve(), "g")
    assert indexer.group_dirs("link", "g") == resolved
    assert indexer.group_dirs("./real/../real", "g") == resolved
    assert resolved[0].is_absolute()
    monkeypatch.setenv("MQUERY_URSADB_BIN", "/x/ursadb")
    assert indexer.resolve_ursadb_bin() == "/x/ursadb"
    assert indexer.resolve_ursadb_bin("/y/ursadb") == "/y/ursadb"


def test_write_manifest_and_rejects_bad_paths(tmp_path):
    manifest = tmp_path / "m.manifest"
    indexer._write_manifest(manifest, [(1, "/tmp/a"), (2, "/tmp/b")])
    assert manifest.read_text() == "1\t/tmp/a\n2\t/tmp/b\n"
    assert not manifest.with_suffix(".manifest.tmp").exists()
    for bad in ("/tmp/a\nb", "/tmp/a\rb", "/tmp/a\x00b", "/tmp/\udcff"):
        with pytest.raises(BackendError):
            indexer._write_manifest(manifest, [(1, bad)])


@pytest.mark.parametrize(
    "name,exists,error",
    [
        ("no-such-file.bin", False, "Cannot open"),
        ("bad\nname.bin", True, "manifest"),
        ("bad\rname.bin", True, "manifest"),
        ("bad\x00name.bin", False, "manifest"),
        ("bad\udcff.bin", True, "UTF-8"),
    ],
)
def test_add_rejects_paths_that_cannot_be_indexed(
    tmp_path, name, exists, error
):
    path = tmp_path / name
    if exists:
        path.write_bytes(b"sample")
    db = MagicMock()
    with pytest.raises(BackendError, match=error):
        indexer.add_files(db, "default", [str(path)])
    db.register_catalog_files.assert_not_called()


def test_mistyped_add_does_not_leave_searches_incomplete(ursadb_env):
    typo = ursadb_env.corpus_dir / "no-such-file.bin"
    with pytest.raises(BackendError, match="Cannot open"):
        indexer.add_files(ursadb_env.db, "default", [str(typo)])
    good = ursadb_env.corpus_dir / "good.bin"
    good.write_bytes(b"NEEDLE good sample")
    ids = indexer.add_files(ursadb_env.db, "default", [str(good)])
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    assert _current(ursadb_env.db).watermark == ids[-1]
    for literal, matches in (("NEEDLE", {str(good)}), ("other text", set())):
        job = ursadb_env.submit(
            f'rule r {{ strings: $a = "{literal}" condition: $a }}'
        )
        ursadb_env.drain_jobs()
        assert ursadb_env.db.get_job(job).status == JobStatus.done
        assert ursadb_env.matched(job) == matches


def test_a_decoding_error_does_not_block_the_rest_of_a_build(tmp_path):
    ursadb_bin = _find_ursadb()
    conftest.ursadb_or_skip()
    bad = tmp_path / "bad.zst"
    bad.write_bytes(b"invalid zstd data")
    good = tmp_path / "good"
    good.write_bytes(b"good sample")
    db = MagicMock()
    db._clock.return_value = 0
    session = db.session.return_value.__enter__.return_value
    session.exec.return_value.one_or_none.return_value = None
    session.execute.return_value = [
        (1, os.fsencode(bad), os.fsencode(tmp_path / "original"), 10, None),
        (2, os.fsencode(good), None, 11, None),
    ]
    opts = Options(data_dir=tmp_path, ursadb_bin=ursadb_bin, workers=1)
    assert indexer.step(db, "default", opts)
    args, kwargs = db.publish_generation.call_args
    assert args[:2] == ("default", 2)
    assert kwargs["not_indexed"] == [1]
    (segment,) = args[2]
    assert indexer._holds(segment, [2])


def test_deleted_build_input_stays_searchable_and_later_files_are_indexed(
    ursadb_env,
):
    ids, paths = ursadb_env.add_files(
        [("gone.bin", b"NEEDLE gone"), ("stay.bin", b"NEEDLE stay")]
    )
    os.unlink(paths[0])
    assert (
        indexer.drain(ursadb_env.db, "default", ursadb_env.opts(batch_size=1))
        == 2
    )
    gen = _current(ursadb_env.db)
    assert (gen.watermark, gen.not_indexed, gen.file_count) == (
        ids[-1],
        ids[:1],
        1,
    )
    rule = 'rule r { strings: $a = "NEEDLE" condition: $a }'
    job = ursadb_env.submit(rule)
    ursadb_env.drain_jobs()
    result = ursadb_env.db.get_job(job)
    assert (result.status, result.files_errored, result.total_files) == (
        JobStatus.incomplete,
        1,
        2,
    )
    assert ursadb_env.matched(job) == {paths[1]}
    Path(paths[0]).write_bytes(b"NEEDLE restored")
    job = ursadb_env.submit(rule)
    ursadb_env.drain_jobs()
    assert ursadb_env.db.get_job(job).status == JobStatus.done
    assert ursadb_env.matched(job) == set(paths)


def test_retire_deleted_file_from_selects_and_streams(ursadb_env, monkeypatch):
    _, paths = ursadb_env.add_files(
        [("gone.bin", b"NEEDLE gone"), ("stay.bin", b"NEEDLE stay")]
    )
    db = ursadb_env.db
    indexer.drain(db, "default", ursadb_env.opts())
    os.unlink(paths[0])
    narrowed = 'rule r { strings: $a = "NEEDLE" condition: $a }'
    before = ursadb_env.submit(narrowed)
    ursadb_env.drain_jobs()
    assert db.get_job(before).status == JobStatus.incomplete
    monkeypatch.setattr(indexer, "Database", lambda: db)
    indexer.main(["retire", paths[0]])
    for rule in (narrowed, "rule r { condition: true }"):
        job = ursadb_env.submit(rule)
        ursadb_env.drain_jobs()
        result = db.get_job(job)
        assert (result.status, result.files_retired, result.total_files) == (
            JobStatus.done,
            1,
            1,
        )
        assert ursadb_env.matched(job) == {paths[1]}


def test_retire_command_passes_missing_paths_to_the_catalog(
    tmp_path, monkeypatch, capsys
):
    db = MagicMock()
    db.retire_catalog_files.return_value = 2
    monkeypatch.setattr(indexer, "Database", lambda: db)
    monkeypatch.chdir(tmp_path)
    indexer.main(["retire", "gone.bin", "other.bin"])
    db.retire_catalog_files.assert_called_once_with(
        [str(tmp_path / "gone.bin"), str(tmp_path / "other.bin")]
    )
    assert capsys.readouterr().out == "retired=2\n"


@pytest.mark.parametrize("taints", [["anything"], [], None])
def test_query_request_refuses_taints(taints):
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="taints"):
        QueryRequestSchema.model_validate(
            {
                "method": "query",
                "raw_yara": "rule r { condition: true }",
                "taints": taints,
            }
        )


def test_compaction_inputs_use_one_size_class_and_limit_rewrites():
    def spec(size):
        return indexbackend.SegmentSpec("/s", "a" * 64, size)

    assert indexer.compaction_inputs([spec(8), spec(1)], 2) == []
    assert indexer.compaction_inputs([spec(1), spec(1)], 2) == [
        spec(1),
        spec(1),
    ]
    assert indexer.compaction_inputs([spec(1)] * 3, 4) == []
    picked = indexer.compaction_inputs(
        [spec(1), spec(9), spec(1), spec(4), spec(1), spec(1), spec(1)], 4
    )
    assert picked == [spec(1)] * 4

    opts = Options()
    assert 16 <= opts.min_merge <= 32
    assert opts.batch_size > 10_000 and opts.batch_mib is None
    # Equal full batches plus a small tail, as in a one-time bulk load.
    batches = 32 * 32 - 4
    full = 2 << 30
    sizes, written = [], batches
    for _ in range(batches):
        sizes.append(spec(full))
        while merge := indexer.compaction_inputs(sizes, opts.min_merge):
            for segment in merge:
                sizes.remove(segment)
            merged = sum(s.size for s in merge)
            written += merged // full
            sizes.append(spec(merged))
    assert written <= 2 * batches


@pytest.mark.parametrize(
    ("chunk_sizes", "picked"),
    [
        pytest.param((1024, 1024), (0, 1), id="chunked"),
        pytest.param((None, None, 1024, None), (0, 1), id="before-chunked"),
        pytest.param((None, 1024, None, None), (2, 3), id="after-chunked"),
        pytest.param((1024, 2048, 1024, 1024), (2, 3), id="different-chunks"),
    ],
)
def test_compacts_compatible_segment_runs(
    chunk_sizes, picked, tmp_path, monkeypatch
):
    ursadb_bin = _find_ursadb()
    ursadb = conftest.ursadb_or_skip()
    yx2ursa = pytest.importorskip("yx2ursa")
    fill = random.Random(1).randbytes
    left, right = fill(8192), fill(8192)
    specs, files = [], {}
    for n, chunk_size in enumerate(chunk_sizes):
        cid = n + 1
        path = tmp_path / f"sample-{cid}"
        data = (
            b"NEAR_STRI" + left + right + b"TRING_42"
            if n == 1
            else left + b"NEAR_STRING_42" + right
        )
        path.write_bytes(data)
        files[cid] = path
        manifest_path = tmp_path / f"sample-{cid}.manifest"
        indexer._write_manifest(manifest_path, [(cid, str(path))])
        segment = tmp_path / f"sample-{cid}.s2seg"
        extra = ("--chunk-bytes", str(chunk_size)) if chunk_size else ()
        _build(ursadb_bin, segment, manifest_path, "--workers", "1", *extra)
        spec, _ = indexbackend.verify_segment(segment)
        specs.append(spec)

    manifest = {
        "version": indexbackend.MANIFEST_VERSION,
        "base_segments": [spec._asdict() for spec in specs],
        "delta_segments": [],
    }
    db = MagicMock()
    session = db.session.return_value.__enter__.return_value
    current = SimpleNamespace(id=1, watermark=len(files), manifest=manifest)
    session.exec.return_value.one_or_none.return_value = current
    monkeypatch.setattr(indexer, "_index_batch", lambda *args: (0, False))
    monkeypatch.setattr(indexer, "gc_generations", MagicMock())
    compact = MagicMock(wraps=indexer._run_ursadb)
    monkeypatch.setattr(indexer, "_run_ursadb", compact)

    rule = 'rule near { strings: $a = "NEAR_STRING_42" condition: $a }'
    scanner = yara_x.compile(rule)
    expected = {
        cid
        for cid, path in files.items()
        if scanner.scan(path.read_bytes()).matching_rules
    }
    ir = json.dumps(
        yx2ursa.translate(rule, False, filesize=False, near=yx2ursa.NEAR_SPAN)[
            "combined_ir"
        ]
    )
    assert '"near"' in ir
    before, complete = ursadb.select([spec.path for spec in specs], ir)
    assert complete
    assert expected <= set(before)

    opts = Options(
        data_dir=tmp_path, ursadb_bin=ursadb_bin, min_merge=2, recheck_limit=0
    )
    assert indexer.step(db, "default", opts)
    (cmd, *_), (check, *_) = [call.args for call in compact.call_args_list]
    assert (cmd[1], check[1:]) == ("compact", ["verify", cmd[2]])
    assert cmd[3:-2] == [specs[n].path for n in picked]
    (group, watermark, published), kwargs = db.publish_generation.call_args
    assert (group, watermark, kwargs["expected"]) == ("default", len(files), 1)
    assert published[:-1] == [
        spec for n, spec in enumerate(specs) if n not in picked
    ]
    merged = str(published[-1])
    assert ursadb.select([merged], indexbackend.ALL) == (
        [n + 1 for n in picked],
        True,
    )
    paths = [spec.path for spec in published[:-1]] + [merged]
    assert ursadb.select(paths, indexbackend.ALL) == (list(files), True)
    assert ursadb.select(paths, ir) == (before, True)


def test_small_size_classes_merge_early_and_a_trickle_stays_small():
    def spec(size, n=0):
        return indexbackend.SegmentSpec(f"/s{n}", "a" * 64, size)

    mib = 1 << 20
    # Four small segments of one class merge without waiting for 32...
    four = [spec(mib, n) for n in range(4)]
    assert indexer.compaction_inputs(four, 32) == four
    assert indexer.compaction_inputs(four[:3], 32) == []
    # ...but not once they are no longer small.
    big = [spec(1 << 29, n) for n in range(4)]
    assert indexer.compaction_inputs(big, 32) == []
    # A full class still goes first.
    assert len(indexer.compaction_inputs(four + [spec(1 << 40)], 2)) == 2

    # A year of a trickle: 100 files (100 MiB) in one segment a day, or
    # 20 MiB a day in hourly segments.
    def peak_live(per_day, day_mib, early=indexer.SMALL_MERGE_BYTES):
        live, peak, written = [], 0, 0
        for n in range(365 * per_day):
            live.append(spec(day_mib * mib // per_day, n))
            while merge := indexer.compaction_inputs(live, 32, early):
                for segment in merge:
                    live.remove(segment)
                merged = sum(s.size for s in merge)
                written += merged
                live.append(spec(merged, 10**6 + len(live) + n))
            peak = max(peak, len(live))
        assert written < 12 * 365 * day_mib * mib
        return peak

    assert peak_live(1, 100) <= 36
    assert peak_live(24, 20) <= 36
    assert peak_live(100, 10) <= 36  # a segment per file
    # An indexer that is idle in between.
    assert peak_live(1, 100, indexer.IDLE_MERGE_BYTES) <= 24
    assert peak_live(100, 10, 0) > 80  # what it was before
    large = [spec(20 << 30, n) for n in range(4)]
    assert not indexer.compaction_inputs(large, 32, indexer.IDLE_MERGE_BYTES)


@pytest.fixture
def scrub_env(tmp_path, monkeypatch):
    """Two segment files listed by the one retained generation."""
    segments, _ = indexer.group_dirs(tmp_path, "g")
    specs = []
    for name in ("a", "b"):
        path = segments / f"{name}.s2seg"
        path.write_bytes(b"segment " + name.encode())
        specs.append(
            indexbackend.SegmentSpec(
                str(path), hashlib.sha256(path.read_bytes()).hexdigest(), 9
            )
        )
    listed = list(specs)
    monkeypatch.setattr(indexer, "_retained_specs", lambda db, g: listed)
    return SimpleNamespace(
        opts=Options(data_dir=tmp_path), specs=specs, listed=listed
    )


def _lock_is_free(tmp_path):
    fd = os.open(tmp_path / "g" / "lock", os.O_RDWR | os.O_CREAT)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False
    finally:
        os.close(fd)


def test_scrub_verifies_without_the_group_lock(scrub_env, monkeypatch):
    seen = []

    def launch(self, spec):
        seen.append(_lock_is_free(scrub_env.opts.data_dir))
        return _Proc()

    monkeypatch.setattr(indexer.Scrubber, "_launch", launch)
    assert indexer.scrub_all(None, "g", scrub_env.opts) == 2
    assert seen == [True, True]
    for spec in scrub_env.specs:
        assert indexbackend.scrub_state(spec.path).last > 0
        assert not indexbackend.scrub_state(spec.path).stamp
    # Nothing is due again soon.
    assert indexer.scrub_all(None, "g", scrub_env.opts) == 0
    assert indexer.scrub_all(None, "g", scrub_env.opts, force=True) == 2


def test_scrub_result_of_a_segment_that_went_away_is_dropped(
    scrub_env, monkeypatch
):
    spec = scrub_env.specs[0]

    def launch(self, spec):
        # An ingest step's gc retires the segment during the verify.
        scrub_env.listed.clear()
        return _Proc(indexer.SCRUB_FAILED, "gone")

    monkeypatch.setattr(indexer.Scrubber, "_launch", launch)
    indexer.scrub_all(None, "g", scrub_env.opts)
    assert not indexbackend.scrub_receipt(spec.path).exists()


def test_scrub_result_of_a_replaced_file_is_dropped(scrub_env, monkeypatch):
    spec = scrub_env.specs[0]

    def launch(self, spec):
        path = Path(spec.path)
        path.rename(path.with_name("old"))
        path.write_bytes(b"another file")
        return _Proc(indexer.SCRUB_FAILED, "bad")

    monkeypatch.setattr(indexer.Scrubber, "_launch", launch)
    scrubber = indexer.Scrubber(None, "g", scrub_env.opts)
    assert scrubber.start(spec)
    scrubber._finish()
    assert not indexbackend.scrub_receipt(spec.path).exists()


def test_a_failed_scrub_fails_closed_and_shows(scrub_env, monkeypatch, caplog):
    spec = scrub_env.specs[1]

    def launch(self, s):
        if s.path == spec.path:
            return _Proc(indexer.SCRUB_FAILED, "bad directory")
        return _Proc()

    monkeypatch.setattr(indexer.Scrubber, "_launch", launch)
    monkeypatch.setattr(indexbackend, "_OPEN", {})
    indexer.scrub_all(None, "g", scrub_env.opts)
    assert "bad directory" in caplog.text
    state = indexbackend.scrub_state(spec.path)
    assert state.failure.endswith("bad directory")
    with pytest.raises(BackendError, match="failed its scrub"):
        indexbackend.open_segment(spec)
    # A replaced file is not held to the failure of the old one.
    assert state.stamp == indexbackend._stamp(
        indexbackend._identity(spec.path)
    )


@pytest.mark.parametrize("code", [1, -9, 137])
def test_a_verifier_that_did_not_finish_says_nothing_of_the_segment(
    scrub_env, monkeypatch, caplog, code
):
    monkeypatch.setattr(
        indexer.Scrubber, "_launch", lambda self, s: _Proc(code, "oom\n")
    )
    assert indexer.scrub_all(None, "g", scrub_env.opts) == 0
    for spec in scrub_env.specs:
        assert not indexbackend.scrub_receipt(spec.path).exists()
    assert "did not finish" in caplog.text


def test_a_verifier_that_keeps_dying_does_not_starve_the_others(
    scrub_env, monkeypatch
):
    first, second = scrub_env.specs
    launched = []

    def launch(self, spec):
        launched.append(spec.path)
        return _Proc(-9 if spec.path == first.path else 0)

    monkeypatch.setattr(indexer.Scrubber, "_launch", launch)
    scrubber = indexer.Scrubber(None, "g", scrub_env.opts)
    now = time.time()
    for n in range(3):
        scrubber.tick(now + n * 1000)
        scrubber.tick(now + n * 1000)  # reaps it
    assert launched[:2] == [first.path, second.path]
    assert indexbackend.scrub_state(second.path).last > 0
    assert not indexbackend.scrub_receipt(first.path).exists()


@pytest.fixture
def fresh_health(monkeypatch):
    monkeypatch.setattr(app, "_scrub_health", None)


def test_health_and_scrub_status_report_a_failed_scrub(
    ursadb_env, monkeypatch, fresh_health, capsys
):
    ursadb_env.add_files([("a.bin", b"abcdef" * 50)])
    opts = ursadb_env.opts()
    indexer.drain(ursadb_env.db, "default", opts)
    assert app.health().status_code == 200
    assert app.health().body == b"ok\n"

    monkeypatch.setattr(
        indexer.Scrubber,
        "_launch",
        lambda self, s: _Proc(indexer.SCRUB_FAILED, "bad postings"),
    )
    assert indexer.scrub_all(ursadb_env.db, "default", opts, force=True) == 1
    assert app.health().status_code == 200  # cached
    monkeypatch.setattr(app, "_scrub_health", None)
    response = app.health()
    assert response.status_code == 503
    assert response.body == b"1 index segments failed their scrub\n"
    # Neither paths nor reasons for callers who are not logged in.
    assert b"bad postings" not in response.body
    assert b".s2seg" not in response.body
    report = indexbackend.scrub_report(ursadb_env.db)
    assert [f["failure"] for f in report["failed"]] == ["bad postings"]
    monkeypatch.setattr(indexer, "Database", lambda: ursadb_env.db)
    with pytest.raises(SystemExit):
        indexer.main(
            [
                "scrub",
                "default",
                "--data-dir",
                str(ursadb_env.data_dir),
                "--status",
            ]
        )
    out = capsys.readouterr().out
    assert "bad postings" in out and ".s2seg" in out


def test_health_caches_the_scrub_report(ursadb_env, monkeypatch, fresh_health):
    calls = []
    real = indexbackend.scrub_report

    def counting(*args, **kwargs):
        calls.append(args[1:])
        return real(*args, **kwargs)

    monkeypatch.setattr(indexbackend, "scrub_report", counting)
    clock = [1000.0]
    monkeypatch.setattr(app, "monotonic", lambda: clock[0])
    for _ in range(3):
        assert app.health().status_code == 200
    assert len(calls) == 1
    clock[0] += app.HEALTH_CACHE_SECONDS + 1
    app.health()
    assert len(calls) == 2
    # The same setting as the indexer's.
    assert calls[0] == (app.app_config.mquery.scrub_days,)
    assert indexer.Options().scrub_days == app.app_config.mquery.scrub_days


def test_health_warns_about_overdue_scrubs(ursadb_env):
    ursadb_env.add_files([("a.bin", b"abcdef" * 50)])
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    now = time.time() + 61 * 86400
    report = indexbackend.scrub_report(ursadb_env.db, now=now)
    assert report["overdue"] == 1 and not report["failed"]


def test_scrub_verify_command_checks_a_real_segment(ursadb_env, capsys):
    ursadb_env.add_files([("a.bin", b"abcdef" * 50)])
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    (spec,) = indexer._retained_specs(ursadb_env.db, "default")
    indexer.main(["scrub-verify", spec.path, "--sha256", spec.sha256])
    with pytest.raises(SystemExit) as stop:
        indexer.main(["scrub-verify", spec.path, "--sha256", "0" * 64])
    assert stop.value.code == indexer.SCRUB_FAILED
    assert "digest mismatch" in capsys.readouterr().err


class _Proc:
    def __init__(self, code=0, err=""):
        self.returncode, self.err, self.polls = code, err, 0

    def poll(self):
        self.polls += 1
        return None if self.polls == 1 else self.returncode

    def communicate(self):
        return "", self.err


def _real_scrub(ursadb_env, monkeypatch, tmp_path, spec, kill=False):
    """Launch the real child from another directory, and finish it."""
    monkeypatch.chdir(tmp_path)
    scrubber = indexer.Scrubber(ursadb_env.db, "default", ursadb_env.opts())
    assert scrubber.start(spec)
    proc = scrubber.running[0]
    if kill:
        proc.kill()
    proc.wait(timeout=120)
    scrubber._finish()
    return proc


def test_the_real_scrub_child_passes_fails_and_is_killed(
    ursadb_env, monkeypatch, tmp_path
):
    ursadb_env.add_files([("a.bin", b"abcdef" * 50)])
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    (spec,) = indexer._retained_specs(ursadb_env.db, "default")
    receipt = indexbackend.scrub_receipt(spec.path)

    # Killed (an OOM kill, a container stop): no receipt.
    proc = _real_scrub(ursadb_env, monkeypatch, tmp_path, spec, kill=True)
    assert proc.returncode == -signal.SIGKILL
    assert not receipt.exists()

    # Passed.
    proc = _real_scrub(ursadb_env, monkeypatch, tmp_path, spec)
    assert proc.returncode == 0
    assert receipt.exists() and not indexbackend.scrub_state(spec.path).stamp

    # Corrupt (here: not the checksum the manifest has).
    bad = spec._replace(sha256="0" * 64)
    monkeypatch.setattr(indexer, "_retained_specs", lambda db, g: [bad])
    proc = _real_scrub(ursadb_env, monkeypatch, tmp_path, bad)
    assert proc.returncode == indexer.SCRUB_FAILED
    state = indexbackend.scrub_state(spec.path)
    assert "digest mismatch" in state.failure
    assert state.stamp == indexbackend._stamp(
        indexbackend._identity(spec.path)
    )


def test_scrubber_runs_on_its_own_cadence_under_constant_ingest(
    scrub_env, monkeypatch
):
    launched = []

    def launch(self, spec):
        launched.append(spec)
        return _Proc()

    monkeypatch.setattr(indexer.Scrubber, "_launch", launch)
    opts = replace(scrub_env.opts, scrub_interval=600.0)
    clock = [time.time()]
    steps = []

    def busy_step(db, group, o, idle):
        steps.append(1)
        clock[0] += 100
        if len(steps) == 30:
            raise KeyboardInterrupt
        return True  # always more to index

    monkeypatch.setattr(indexer, "step", busy_step)
    monkeypatch.setattr(indexer, "time", lambda: clock[0])
    monkeypatch.setattr(indexer, "Database", MagicMock)
    with pytest.raises(KeyboardInterrupt):
        indexer.indexer_main("g", opts, 5.0, once=False)
    # Both segments were scrubbed though the indexer never went idle; one
    # started per interval, not one per poll.
    assert {s.path for s in launched} == {s.path for s in scrub_env.specs}
    assert len(launched) == 2
    for spec in scrub_env.specs:
        assert indexbackend.scrub_state(spec.path).last > 0


def test_scrubber_records_a_failed_child(scrub_env, monkeypatch):
    monkeypatch.setattr(
        indexer.Scrubber,
        "_launch",
        lambda self, spec: _Proc(indexer.SCRUB_FAILED, "bad CRC\n"),
    )
    scrubber = indexer.Scrubber(None, "g", scrub_env.opts)
    now = time.time()
    scrubber.tick(now)
    assert scrubber.running is not None
    scrubber.tick(now + 1)  # still running: nothing new
    scrubber.tick(now + 2)
    first = scrub_env.specs[0]
    assert indexbackend.scrub_state(first.path).failure == "bad CRC"


def test_batches_end_at_a_byte_bound():
    mib = 1 << 20
    rows = [
        (i, f"f{i}", None, size) for i, size in enumerate([mib, None, mib])
    ]
    assert indexer.bounded(rows, 3) == rows
    assert indexer.bounded(rows, 2) == rows
    assert indexer.bounded(rows, 1) == rows[:1]
    assert indexer.bounded(rows[1:2], 1) == rows[1:2]
    assert indexer.bounded([], 1) == []


@pytest.mark.parametrize("room", [True, False])
def test_files_of_the_next_batch_are_read_during_a_build(
    tmp_path, monkeypatch, room
):
    size = indexer.READ_AHEAD_BYTES
    whole, pack = tmp_path / "whole", tmp_path / "a.pack"
    whole.write_bytes(bytes(2 * size + 1))
    pack.write_bytes(bytes(300))
    rows = [
        (1, str(whole), None, 2 * size + 1, None),
        (2, str(tmp_path / "gone"), None, 5, None),
        (3, f"{pack}/100+50/name", b"source", 50, None),
    ]
    asked, last = [], threading.Event()

    def advise(fd, start, length, advice):
        assert advice == os.POSIX_FADV_WILLNEED
        name = os.path.basename(os.readlink(f"/proc/self/fd/{fd}"))
        asked.append((name, start))
        if name == "a.pack":
            last.set()

    monkeypatch.setattr(os, "posix_fadvise", advise)
    need = (1 << 20) + 2 * sum(row[3] for row in rows)
    monkeypatch.setattr(
        indexer, "_memory_limit", lambda: need if room else need - 1
    )
    with indexer._reading_ahead(rows, 1):
        assert not room or last.wait(10)
    whole_parts = [("whole", 0), ("whole", size), ("whole", 2 * size)]
    assert asked == ([*whole_parts, ("a.pack", 100)] if room else [])


def test_ursadb_build_resumes_after_sigkill(tmp_path):
    ursadb_bin = _find_ursadb()
    ursadb = conftest.ursadb_or_skip()
    payload = os.urandom(96 * 1024)
    files = []
    for idx in range(24):
        p = tmp_path / f"f{idx}"
        p.write_bytes(payload + f"TOKEN_{idx:04d}".encode())
        files.append((idx + 1, str(p)))
    staging = tmp_path / "staging"
    staging.mkdir()
    manifest = staging / "delta-0-24.manifest"
    indexer._write_manifest(manifest, files)
    staged = staging / "delta-0-24.s2seg"
    scratch = staging / "s2-build-delta-0-24.s2seg"
    args = ["--scratch", str(staging), "--memory-mib", "1", "--workers", "1"]
    proc = subprocess.Popen(
        [ursadb_bin, "build", str(staged), str(manifest), *args]
    )
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not scratch.exists():
        if proc.poll() is not None:
            break
        time.sleep(0.005)
    if proc.poll() is None:
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait()

    _build(ursadb_bin, staged, manifest, *args)
    assert not scratch.exists()
    assert indexer._holds(staged, list(range(1, 25)))
    assert not indexer._holds(staged, list(range(1, 24)))
    clean = tmp_path / "clean.s2seg"
    _build(ursadb_bin, clean, manifest, *args)
    assert staged.read_bytes() == clean.read_bytes()
    assert ursadb.select([str(staged)], '"all"') == (list(range(1, 25)), True)


def test_publish_generation_prelock_and_chmod_guards(monkeypatch, tmp_path):
    ursadb_bin = _find_ursadb()
    ursadb = conftest.ursadb_or_skip()
    sample = tmp_path / "sample"
    sample.write_bytes(b"hello world")
    manifest = tmp_path / "m.manifest"
    manifest.write_text(f"1\t{sample}\n")
    seg = tmp_path / "seg.s2seg"
    _build(ursadb_bin, seg, manifest)

    # Already read-only: os.chmod must not be invoked (read-only mounts EROFS).
    seg.chmod(0o444)
    real_chmod = os.chmod
    chmod_calls = []

    def tracking_chmod(path, mode, **kwargs):
        chmod_calls.append((path, mode))
        return real_chmod(path, mode, **kwargs)

    monkeypatch.setattr(dbmodule.os, "chmod", tracking_chmod)

    db = dbmodule.Database()
    events = []
    real_select = ursadb.select

    def tracking_select(*args, **kwargs):
        events.append("select")
        return real_select(*args, **kwargs)

    monkeypatch.setattr(ursadb, "select", tracking_select)

    class FakeSession:
        def __enter__(self):
            events.append("enter")
            raise RuntimeError("stop-before-db")

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(db, "session", lambda: FakeSession())

    with pytest.raises(RuntimeError, match="stop-before-db"):
        db.publish_generation("default", 1, [seg])
    assert chmod_calls == []
    assert events == ["select", "enter"]

    real_verify = indexbackend.verify_segment
    modes = []

    def track_verify(path, *, built=False):
        modes.append(built)
        return real_verify(path, built=built)

    monkeypatch.setattr(indexbackend, "verify_segment", track_verify)
    with pytest.raises(RuntimeError, match="stop-before-db"):
        db.publish_generation(
            "default", 1, [seg], expected=0, built_segment=seg
        )
    with pytest.raises(RuntimeError, match="stop-before-db"):
        db.publish_generation("default", 1, [seg])
    assert modes == [True, False]

    # OSError from chmod (e.g. EROFS) is wrapped as BackendError.
    real_chmod(seg, 0o600)

    def erofs_chmod(path, mode, **kwargs):
        raise OSError(errno.EROFS, "Read-only file system")

    monkeypatch.setattr(dbmodule.os, "chmod", erofs_chmod)
    with pytest.raises(BackendError, match="read-only"):
        db.publish_generation("default", 1, [seg])


def test_indexer_main_backs_off_on_errors(monkeypatch, tmp_path):
    calls, sleeps = [], []

    def step(db, group, opts, idle):
        calls.append(group)
        if len(calls) in (1, 2, 4):
            raise BackendError("boom")
        if len(calls) == 3:
            return True
        raise KeyboardInterrupt

    monkeypatch.setattr(indexer, "Database", MagicMock)
    monkeypatch.setattr(indexer, "step", step)
    monkeypatch.setattr(indexer, "sleep", sleeps.append)
    with pytest.raises(KeyboardInterrupt):
        opts = Options(data_dir=tmp_path)
        indexer.indexer_main("g", opts, 5.0, once=False)
    assert sleeps == [10.0, 20.0, 10.0]


@pytest.mark.parametrize("files, pause", [(1, 60.0), (indexer.ADD_BATCH, 0.0)])
def test_an_add_wakes_the_idle_indexer(
    ursadb_env, tmp_path, monkeypatch, files, pause
):
    """Files are looked for when an add ends, but one add at a time does
    not make a segment each: an interval starts one at most. Many files
    added at once do not wait for it."""
    db, clock, looks = ursadb_env.db, [0.0], []
    worked = [0, files, 0, 0]
    sample = tmp_path / "sample"
    sample.write_bytes(b"abcdef")

    class Waiter(jobqueue.Waiter):
        def wait(self, timeout):
            self._listen()
            if len(looks) in (1, 3):
                indexer.main(["add", "default", str(sample), "--force"])
            super().wait(timeout)

    def step(db, group, opts, idle):
        looks.append(clock[0])
        if len(looks) == len(worked):
            raise KeyboardInterrupt
        return worked[len(looks) - 1]

    def sleep(seconds):
        clock[0] += seconds

    monkeypatch.setattr(indexer, "Database", lambda: db)
    monkeypatch.setattr(indexer, "step", step)
    monkeypatch.setattr(indexer, "monotonic", lambda: clock[0])
    monkeypatch.setattr(indexer, "sleep", sleep)
    monkeypatch.setattr(jobqueue, "Waiter", Waiter)
    monkeypatch.setattr(indexer.Scrubber, "tick", lambda self: None)
    with pytest.raises(KeyboardInterrupt):
        indexer.indexer_main("default", ursadb_env.opts(), 60.0, once=False)
    assert looks == [0.0, 0.0, 0.0, pause]


# --- Postgres + real ursadb tests and drills ---


def test_publish_merge_compare_and_file_count(ursadb_env, tmp_path):
    ids, _ = ursadb_env.add_files(
        [("f1", b"alpha"), ("f2", b"beta"), ("f3", b"gamma")]
    )
    (foreign,) = ursadb_env.db.register_catalog_files(
        "other", [str(ursadb_env.corpus_dir / "f1")]
    )
    manifest = tmp_path / "m.manifest"
    manifest.write_text(
        f"{ids[0]}\t{ursadb_env.corpus_dir / 'f1'}\n"
        f"{ids[2]}\t{ursadb_env.corpus_dir / 'f3'}\n"
    )
    bad_seg = tmp_path / "gap.s2seg"
    _build(ursadb_env.ursadb_bin, bad_seg, manifest)
    with pytest.raises(BackendError, match=f"at id {ids[1]}"):
        ursadb_env.db.publish_generation("default", ids[2], [bad_seg])

    foreign_m = tmp_path / "foreign.manifest"
    foreign_m.write_text(
        f"{ids[0]}\t{ursadb_env.corpus_dir / 'f1'}\n"
        f"{ids[1]}\t{ursadb_env.corpus_dir / 'f2'}\n"
        f"{foreign}\t{ursadb_env.corpus_dir / 'f1'}\n"
    )
    foreign_seg = tmp_path / "foreign.s2seg"
    _build(ursadb_env.ursadb_bin, foreign_seg, foreign_m)
    with pytest.raises(BackendError, match=f"at id {foreign}"):
        ursadb_env.db.publish_generation("default", ids[1], [foreign_seg])

    indexer.drain(ursadb_env.db, "default", ursadb_env.opts(batch_size=3))
    assert ursadb_env.db.generation_files() == {"default:gen:1": 3}
    assert _current(ursadb_env.db).file_count == 3
    report = check_inventory(ursadb_env.db)
    assert report["total_files"] == 3 and report["tail_files"] == 0


def _segment(ursadb_env, tmp_path, name, ids):
    """A segment of catalog `ids`, all of the same tiny file."""
    manifest = tmp_path / f"{name}.manifest"
    manifest.write_text(
        "".join(f"{i}\t{ursadb_env.corpus_dir / 'a'}\n" for i in ids)
    )
    segment = tmp_path / f"{name}.s2seg"
    _build(ursadb_env.ursadb_bin, segment, manifest)
    return segment


def test_publish_checks_the_appended_ids(ursadb_env, tmp_path):
    opts = ursadb_env.opts(batch_size=2, min_merge=100)
    old, _ = ursadb_env.add_files([("a", b"ONE"), ("b", b"TWO")])
    indexer.drain(ursadb_env.db, "default", opts)
    gen = _current(ursadb_env.db)
    specs = indexbackend.parse_manifest(gen.manifest)
    new, _ = ursadb_env.add_files([("c", b"3"), ("d", b"4"), ("e", b"5")])
    (foreign,) = ursadb_env.db.register_catalog_files(
        "other", [str(ursadb_env.corpus_dir / "a")]
    )

    def publish(name, ids):
        segment = _segment(ursadb_env, tmp_path, name, ids)
        ursadb_env.db.publish_generation(
            "default", new[-1], [*specs, segment], expected=gen.id
        )

    # A gap, an id the kept segments already hold, another group's id.
    with pytest.raises(BackendError, match=f"at id {new[1]}"):
        publish("gap", [new[0], new[2]])
    with pytest.raises(BackendError, match=f"replace at id {old[0]}"):
        publish("again", [old[0], *new])
    with pytest.raises(BackendError, match=f"at id {foreign}"):
        publish("foreign", [*new, foreign])
    # Kept segments listed twice get the full check.
    with pytest.raises(BackendError, match="distinct"):
        ursadb_env.db.publish_generation(
            "default", old[-1], [*specs, *specs], expected=gen.id
        )
    assert _current(ursadb_env.db).id == gen.id

    publish("ok", new)
    assert _current(ursadb_env.db).file_count == 5
    assert check_inventory(ursadb_env.db)["tail_files"] == 0


def test_publish_checks_a_compaction_against_its_inputs(ursadb_env, tmp_path):
    opts = ursadb_env.opts(batch_size=1, min_merge=100)
    ids, _ = ursadb_env.add_files([("a", b"ONE"), ("b", b"TWO"), ("c", b"3")])
    indexer.drain(ursadb_env.db, "default", opts)
    gen = _current(ursadb_env.db)
    specs = indexbackend.parse_manifest(gen.manifest)
    assert len(specs) == 3

    def compact(name, held):
        segment = _segment(ursadb_env, tmp_path, name, held)
        ursadb_env.db.publish_generation(
            "default", gen.watermark, [specs[0], segment], expected=gen.id
        )

    # A missing input id, and an id that a kept segment holds.
    with pytest.raises(BackendError, match=f"replace at id {ids[2]}"):
        compact("short", ids[1:2])
    with pytest.raises(BackendError, match=f"replace at id {ids[0]}"):
        compact("overlap", ids)
    assert _current(ursadb_env.db).id == gen.id

    compact("ok", ids[1:])
    assert _current(ursadb_env.db).file_count == 3
    assert check_inventory(ursadb_env.db)["tail_files"] == 0


def test_compaction_and_inventory_invariant(ursadb_env, monkeypatch):
    ursadb_env.add_files(
        [(f"s{i}", f"PAYLOAD_{i:03d}".encode()) for i in range(18)]
    )
    verified = []
    real_verify = indexbackend.verify_segment

    def counting_verify(path, *, built=False):
        verified.append((Path(path).name.split("-")[0], built))
        return real_verify(path, built=built)

    monkeypatch.setattr(indexbackend, "verify_segment", counting_verify)
    run = MagicMock(wraps=indexer._run_ursadb)
    monkeypatch.setattr(indexer, "_run_ursadb", run)
    opts = ursadb_env.opts(batch_size=2, min_merge=2, keep_generations=50)
    while indexer.step(ursadb_env.db, "default", opts):
        # Publishing verifies the new segment once, never the kept ones.
        assert len(verified) == _current(ursadb_env.db).generation
        report = check_inventory(ursadb_env.db)
        assert report["segment_files"] + report["tail_files"] == 18
    with ursadb_env.db.session() as session:
        gens = session.exec(
            select(IndexGeneration).order_by(IndexGeneration.generation)
        ).all()
    # Only what a merge wrote is read through before it is published, by
    # ursadb. The others wait for the scrub.
    assert set(verified) == {("delta", True), ("compact", True)}
    ran = [call.args[0][1] for call in run.call_args_list]
    assert ran.count("verify") == ran.count("compact") > 0
    due = [
        spec
        for spec in indexer._retained_specs(ursadb_env.db, "default")
        if not indexbackend.scrub_state(spec.path).last
    ]
    assert due and all("/delta-" in spec.path for spec in due)
    newest = [Path(g.manifest["base_segments"][-1]["path"]).name for g in gens]
    assert any(name.startswith("compact-") for name in newest)
    assert len(gens[-1].manifest["base_segments"]) <= 4
    assert gens[-1].current and gens[-1].file_count == 18


def test_compaction_keeps_segments_in_other_size_classes(ursadb_env):
    ids, _ = ursadb_env.add_files(
        [
            ("small-a", b"abc"),
            ("large", random.Random(7).randbytes(200_000)),
            ("small-b", b"abc"),
        ]
    )
    opts = ursadb_env.opts(batch_size=1, min_merge=2)
    assert indexer.drain(ursadb_env.db, "default", opts) == 4
    large, merged = indexbackend.parse_manifest(
        _current(ursadb_env.db).manifest
    )
    ursadb = conftest.ursadb_or_skip()
    assert ursadb.select([large.path], '"all"') == ([ids[1]], True)
    assert ursadb.select([merged.path], '"all"') == ([ids[0], ids[2]], True)
    assert check_inventory(ursadb_env.db)["tail_files"] == 0


def test_malpedia_live_ingest_and_isolation(ursadb_env, tmp_path):
    root = os.environ.get("MQUERY_TEST_MALPEDIA")
    if not root or not Path(root).is_dir():
        pytest.skip("Set MQUERY_TEST_MALPEDIA to a Malpedia corpus to run")
    count = int(os.environ.get("MQUERY_TEST_MALPEDIA_FILES", "2000"))
    all_files = sorted(p for p in Path(root).rglob("*") if p.is_file())
    all_files = all_files[:count]
    if len(all_files) < count:
        pytest.skip(f"Need at least {count} files in {root}")
    # Segments and scratch take a few times the corpus size.
    need = 4 * sum(p.stat().st_size for p in all_files) + (1 << 30)
    if shutil.disk_usage(tmp_path).free < need:
        pytest.skip(f"Needs {need >> 20} MiB free disk")
    split, batch = count * 3 // 5, max(count // 5, 1)
    ursadb_env.db.register_catalog_files(
        "default", [str(p) for p in all_files[:split]]
    )
    opts = ursadb_env.opts(batch_size=batch, min_merge=2)

    # Index one batch, then pin a search before publishing the rest while
    # another process registers more files.
    indexer.step(ursadb_env.db, "default", opts)
    check_inventory(ursadb_env.db)
    rule = 'rule mz { strings: $a = "MZ" condition: $a }'
    pinned_job = ursadb_env.submit(rule)

    ingest_script = (
        "import sys\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "db_mod = __import__(sys.argv[2] + '.db', fromlist=['Database'])\n"
        "db = db_mod.Database()\n"
        "paths = Path(sys.argv[3]).read_text().splitlines()\n"
        "for i in range(0, len(paths), 50):\n"
        "    db.register_catalog_files("
        "'default', paths[i:i+50])\n"
    )
    list_file = tmp_path / "ingest.txt"
    list_file.write_text("\n".join(str(p) for p in all_files[split:]))
    ingestor = subprocess.Popen(
        [
            sys.executable,
            "-c",
            ingest_script,
            str(_src.parent),
            _pkg,
            str(list_file),
        ],
        env=dict(os.environ, DATABASE_URL=ursadb_env.db_url),
    )
    while (
        indexer.step(ursadb_env.db, "default", opts) or ingestor.poll() is None
    ):
        check_inventory(ursadb_env.db)
    assert ingestor.wait() == 0
    indexer.drain(ursadb_env.db, "default", opts)
    report = check_inventory(ursadb_env.db)
    assert report["total_files"] == count and report["tail_files"] == 0

    # The pinned job runs after newer generations were published and
    # still scans only the files pinned when it was submitted.
    ursadb_env.drain_jobs()
    assert ursadb_env.db.get_job(pinned_job).status == JobStatus.done
    matches_before = ursadb_env.matched(pinned_job)
    assert matches_before.issubset({str(p) for p in all_files[:split]})
    after_job = ursadb_env.submit(rule)
    ursadb_env.drain_jobs()
    assert ursadb_env.db.get_job(after_job).status == JobStatus.done
    assert matches_before.issubset(ursadb_env.matched(after_job))


_WORKER = (
    "import sys, time\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "tasks = __import__(sys.argv[2] + '.tasks', fromlist=['work_once'])\n"
    "db = tasks.Database()\n"
    "while True:\n"
    "    tasks.work_once(db, 'default') or time.sleep(0.05)\n"
)


def _kill_worker_mid_batch(ursadb_env, job_id):
    """Run a worker process until it holds a batch of the search, then
    kill -9 it, and let the lease run out."""
    db = ursadb_env.db
    worker = subprocess.Popen(
        [sys.executable, "-c", _WORKER, str(_src.parent), _pkg],
        env={**os.environ, "DATABASE_URL": ursadb_env.db_url},
        start_new_session=True,
    )
    deadline, scanning = time.monotonic() + 120, 0
    try:
        while time.monotonic() < deadline and worker.poll() is None:
            with db.session() as session:
                scanning = session.execute(
                    text(
                        "SELECT count(*) FROM jobdelivery d JOIN job j"
                        " ON j.internal_id = d.job_id WHERE j.id = :id"
                        " AND d.state = 'claimed' AND d.part >= 0"
                    ),
                    {"id": job_id},
                ).scalar_one()
            if scanning:
                break
            time.sleep(0.01)
        assert scanning, "the worker never started a batch"
    finally:
        os.killpg(worker.pid, signal.SIGKILL)
        worker.wait()
    db.watch_searches(db.now() + 3600)


def test_malpedia_rerun_reuses_results(ursadb_env, tmp_path, monkeypatch):
    """A rerun after an ingest of 5% more files scans only those, finds
    per file what a full run finds, and does so after its worker is
    killed with SIGKILL in the middle of a batch. Prints the timings."""
    root = os.environ.get("MQUERY_TEST_MALPEDIA")
    if not root or not Path(root).is_dir():
        pytest.skip("Set MQUERY_TEST_MALPEDIA to a Malpedia corpus to run")
    count = int(os.environ.get("MQUERY_TEST_MALPEDIA_FILES", "1000"))
    added = max(count // 20, 1)
    files = sorted(p for p in Path(root).rglob("*") if p.is_file())
    files = [str(p) for p in files[: count + 2 * added]]
    if len(files) < count + 2 * added:
        pytest.skip(f"Need at least {count + 2 * added} files in {root}")
    db, opts = ursadb_env.db, ursadb_env.opts(batch_size=count)
    rules = (
        'rule mz { strings: $a = "MZ" condition: $a }\n'
        'rule upx { strings: $a = "UPX!" condition: $a and filesize < 4MB }'
    )

    def ingest(paths):
        indexer.add_files(db, "default", paths, str(tmp_path / "store"))
        indexer.drain(db, "default", opts)

    def run(full_run=False):
        data = QueryRequestSchema(
            method="query",
            raw_yara=rules,
            force_slow_queries=True,
            full_run=full_run,
        )
        start = time.monotonic()
        job_id = app.query(data, app.User(None)).query_hash
        ursadb_env.drain_jobs()
        job = db.get_job(job_id)
        assert job.status == JobStatus.done
        return job, time.monotonic() - start

    def outcomes(job_id):
        found = db.get_job_matches(job_id, limit=10**6).matches
        return {m["file"]: sorted(m["matches"]) for m in found}

    ingest(files[:count])
    first, fresh = run()
    ingest(files[count : count + added])
    timings = {"reused": [], "full": []}
    for _ in range(3):
        rerun, took = run()
        assert rerun.total_files <= added
        timings["reused"].append((took, rerun.total_files))
        reused = outcomes(rerun.id)
        db.remove_query(rerun.id)
    for _ in range(3):
        full, took = run(full_run=True)
        timings["full"].append((took, full.total_files))
        assert outcomes(full.id) == reused
    print(
        f"\nfirst run {fresh:.2f} s for {first.total_files} candidates;"
        f" after {added} new files, median of 3:"
        + "".join(
            f" {kind} {sorted(t)[1][0]:.2f} s for {sorted(t)[1][1]} files;"
            for kind, t in timings.items()
        )
    )

    # Another ingest, and a rerun whose worker dies in a scan.
    ingest(files[count + added :])
    data = QueryRequestSchema(
        method="query", raw_yara=rules, force_slow_queries=True
    )
    job_id = app.query(data, app.User(None)).query_hash
    _kill_worker_mid_batch(ursadb_env, job_id)
    ursadb_env.drain_jobs()
    job = db.get_job(job_id)
    assert job.status == JobStatus.done
    full, _ = run(full_run=True)
    assert outcomes(job_id) == outcomes(full.id)


DIFFERENTIAL_RULES = {
    "narrow": 'rule n { strings: $a = "MARK" condition: $a and uint8(0) < 0x64 }',
    "pair": 'rule p1 { strings: $a = "MARK1" condition: $a }\n'
    'rule p2 { strings: $a = "OTHER" condition: $a and filesize < 120 }',
    "every": "rule e { condition: uint8(0) == 0x61 }",
    "volatile": 'import "time"\n'
    'rule v { strings: $a = "MARK" condition: $a and time.now() > 0 }',
}


def test_incremental_hunts_find_per_file_what_a_fresh_run_finds(
    ursadb_env, tmp_path, monkeypatch
):
    """Per rule and catalog file, a rerun that takes outcomes over from
    the ledger finds what a full run finds, and what YARA-X finds in the
    file alone: across staged ingests of stored and raw files, a raw
    path written over and registered again, a retired file, a worker
    killed with SIGKILL and a catalog row committed under a pin after
    the search scanned. A rule the ledger can't hold (it reads the
    clock) is scanned in full."""
    rng = random.Random(1)
    db, store = ursadb_env.db, str(tmp_path / "store")
    raw: list = []

    def ingest(start, count):
        stored, before = [], len(raw)
        for i in range(start, start + count):
            data = bytes(rng.choices(b"abcdefgh", k=rng.randint(20, 240)))
            at = rng.randint(0, len(data))
            mark = rng.choice([b"", b"MARK", b"MARK1", b"OTHER"])
            path = ursadb_env.corpus_dir / f"f{i}"
            path.write_bytes(data[:at] + mark + data[at:])
            (raw if i % 3 == 0 else stored).append(str(path))
        db.register_catalog_files("default", raw[before:])
        indexer.add_files(db, "default", stored, store)
        indexer.drain(db, "default", ursadb_env.opts())

    def run(rule, full_run=False, interrupt=lambda job_id: None):
        data = QueryRequestSchema(
            method="query",
            raw_yara=rule,
            force_slow_queries=True,
            full_run=full_run,
        )
        job_id = app.query(data, app.User(None)).query_hash
        interrupt(job_id)
        ursadb_env.drain_jobs()
        job = db.get_job(job_id)
        assert (job.status, job.files_errored) == (JobStatus.done, 0)
        with db.session() as session:
            found = session.execute(
                text(
                    "SELECT m.catalog_file_id, m.matches FROM match m"
                    " JOIN job j ON j.internal_id = m.job_id WHERE j.id = :id"
                ),
                {"id": job_id},
            ).all()
        assert len({cid for cid, _ in found}) == len(found)
        return job, {cid: sorted(rules) for cid, rules in found}

    def oracle(rule):
        rules = yara_x.compile(rule)
        with db.session() as session:
            active = session.exec(
                select(CatalogFile).where(
                    col(CatalogFile.retired_ns).is_(None)
                )
            ).all()
        found = {}
        for row in active:
            data = yarax.read_file(row.path, stored=row.source is not None)
            hits = [r.identifier for r in rules.scan(data).matching_rules]
            if hits:
                found[row.id] = sorted(hits)
        return found

    ingest(0, 60)
    for rule in DIFFERENTIAL_RULES.values():
        assert run(rule)[1] == oracle(rule)
    ingest(60, 30)
    Path(raw[0]).write_bytes(b"MARK1 written over" + b"x" * 200)
    db.register_catalog_files("default", raw[:1])
    db.retire_catalog_files(raw[1:2])
    indexer.drain(db, "default", ursadb_env.opts())

    def compare():
        for name, rule in DIFFERENTIAL_RULES.items():
            rerun, reused = run(rule)
            full, fresh = run(rule, full_run=True)
            assert reused == fresh == oracle(rule), name
            assert (
                rerun.total_files + rerun.candidates_reused == full.total_files
            )
            assert bool(rerun.candidates_reused) == (name != "volatile"), name

    compare()
    ingest(90, 30)
    with db.session() as session:
        late = session.execute(
            text("SELECT nextval('catalogfile_id_seq')")
        ).scalar_one()
        session.commit()
    path = ursadb_env.corpus_dir / "late.zst"
    path.write_bytes(samples.encode(b"aMARK1 late"))
    (ursadb_env.corpus_dir / "tail").write_bytes(b"tail")
    db.register_catalog_files("default", [str(ursadb_env.corpus_dir / "tail")])
    certify = db._certify

    def late_commit(job_ids):
        with db.session() as session:
            session.execute(
                text(
                    "INSERT INTO catalogfile (id, agent_group, path, source)"
                    " VALUES (:id, 'default', :path, 'late')"
                    " ON CONFLICT DO NOTHING"
                ),
                {"id": late, "path": os.fsencode(path)},
            )
            session.commit()
        certify(job_ids)

    monkeypatch.setattr(db, "_certify", late_commit)
    for name, rule in DIFFERENTIAL_RULES.items():
        if name == "every":
            run(rule, interrupt=partial(_kill_worker_mid_batch, ursadb_env))
        else:
            run(rule)
    indexer.drain(db, "default", ursadb_env.opts())
    compare()


_RUNNER = (
    "import os, signal, sys\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "dbm = __import__(sys.argv[2] + '.db', fromlist=['Database'])\n"
    "idx = __import__(sys.argv[2] + '.indexer', fromlist=['drain'])\n"
    "def checkpoint(stage):\n"
    "    if stage == sys.argv[5]:\n"
    "        os.killpg(0, signal.SIGKILL)\n"
    "idx.checkpoint = checkpoint\n"
    "idx.drain(dbm.Database(), 'default', idx.Options(\n"
    "    data_dir=sys.argv[3], ursadb_bin=sys.argv[4], batch_size=4,\n"
    "    min_merge=2, keep_generations=1, memory_mib=1, workers=1))\n"
)


def _start_indexer(ursadb_env, ursadb_bin, kill_at=""):
    """Run the indexer in its own process group, killing the whole group
    at checkpoint `kill_at`."""
    return subprocess.Popen(
        [
            sys.executable,
            "-c",
            _RUNNER,
            str(_src.parent),
            _pkg,
            str(ursadb_env.data_dir),
            ursadb_bin,
            kill_at,
        ],
        env=dict(os.environ, DATABASE_URL=ursadb_env.db_url),
        start_new_session=True,
    )


def _kill_when_staged(proc, staging, prefix):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and proc.poll() is None:
        if staging.is_dir() and any(
            p.name.startswith(prefix) for p in staging.iterdir()
        ):
            os.killpg(proc.pid, signal.SIGKILL)
            break
        time.sleep(0.005)
    proc.wait()


def _random_files(ursadb_env, count):
    payload = os.urandom(96 * 1024)
    return ursadb_env.add_files(
        [(f"k{i}", payload + f"UNIQUE_{i:04d}".encode()) for i in range(count)]
    )


def test_kill9_drill_across_all_stages(ursadb_env, tmp_path):
    ids, paths = _random_files(ursadb_env, 12)
    staging = ursadb_env.data_dir / "default" / "staging"
    for prefix, kill_at in [
        ("s2-build-", ""),
        ("", "before_publish"),
        ("", "after_publish"),
        ("s2-compact-", ""),
        ("", "before_gc_commit"),
        ("", "after_gc_commit"),
    ]:
        proc = _start_indexer(ursadb_env, ursadb_env.ursadb_bin, kill_at)
        if prefix:
            _kill_when_staged(proc, staging, prefix)
        else:
            assert proc.wait() == -signal.SIGKILL
        check_inventory(ursadb_env.db)

    opts = ursadb_env.opts(batch_size=4, min_merge=2, keep_generations=1)
    indexer.drain(ursadb_env.db, "default", opts)
    report = check_inventory(ursadb_env.db)
    assert report["segment_files"] == 12 and report["tail_files"] == 0
    # After a GC only the current generation's segments remain (a kill
    # after the GC commit leaves files until the next GC), and the idle
    # step emptied staging.
    segments, _ = indexer.group_dirs(ursadb_env.data_dir, "default")
    indexer.gc_generations(ursadb_env.db, "default", segments, 1)
    current = indexbackend.parse_manifest(_current(ursadb_env.db).manifest)
    assert {Path(s.path) for s in current} == set(segments.glob("*.s2seg"))
    assert not any(staging.iterdir())
    # What the drill left answers as one uninterrupted build does.
    manifest = tmp_path / "all.manifest"
    indexer._write_manifest(manifest, list(zip(ids, paths, strict=True)))
    whole = tmp_path / "whole.s2seg"
    _build(ursadb_env.ursadb_bin, whole, manifest)
    ursadb = conftest.ursadb_or_skip()
    for i, cid in enumerate(ids):
        ir = json.dumps({"lit": f"UNIQUE_{i:04d}".encode().hex()})
        assert ursadb.select([str(whole)], ir) == ([cid], True)
        assert ursadb.select([s.path for s in current], ir) == ([cid], True)


def test_pieces_of_another_build_are_dropped(ursadb_env, tmp_path):
    """As a killed build leaves them when an input has changed since."""
    ids, paths = ursadb_env.add_files([("a", b"ALPHA"), ("b", b"BETA")])
    _, staging = indexer.group_dirs(ursadb_env.data_dir, "default")
    scratch = staging / f"s2-build-delta-0-{ids[-1]}.s2seg"
    scratch.mkdir()
    manifest = tmp_path / "manifest"
    indexer._write_manifest(manifest, [(ids[0], paths[0])])
    _build(ursadb_env.ursadb_bin, tmp_path / "piece", manifest)
    shutil.copy(tmp_path / "piece", scratch / "0.piece")
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    assert check_inventory(ursadb_env.db)["tail_files"] == 0


def test_a_damaged_page_fails_the_search(ursadb_env):
    ursadb_env.add_files([("a", b"NEEDLE_1 " * 50), ("b", b"other " * 50)])
    # One worker, as several write the rows in no fixed order.
    opts = ursadb_env.opts(workers=1)
    indexer.drain(ursadb_env.db, "default", opts)
    (spec,) = indexer._retained_specs(ursadb_env.db, "default")
    data = bytearray(Path(spec.path).read_bytes())
    data[4096:8192] = bytes(byte ^ 0xFF for byte in data[4096:8192])
    os.chmod(spec.path, 0o600)
    Path(spec.path).write_bytes(data)
    job = ursadb_env.submit(
        'rule a { strings: $a = "NEEDLE_1" condition: $a }'
    )
    ursadb_env.drain_jobs()
    found = ursadb_env.db.get_job(job)
    assert found.status == JobStatus.incomplete
    assert "checksum" in found.error


def test_orphaned_ursadb_child_keeps_the_group_locked(ursadb_env, tmp_path):
    _random_files(ursadb_env, 4)
    started = tmp_path / "started"
    slow_ursadb = tmp_path / "slow-ursadb"
    slow_ursadb.write_text(
        f'#!/bin/sh\ntouch "{started}"\nsleep 3\nexec "{ursadb_env.ursadb_bin}" "$@"\n'
    )
    slow_ursadb.chmod(0o755)
    proc = _start_indexer(ursadb_env, str(slow_ursadb))
    deadline = time.monotonic() + 15
    while not started.exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert started.exists()
    # Kill only the indexer: its ursadb child lives on, holding the lock.
    os.kill(proc.pid, signal.SIGKILL)
    proc.wait()
    lock = ursadb_env.data_dir.resolve() / "default" / "lock"
    fd = os.open(lock, os.O_RDWR)
    try:
        with pytest.raises(BlockingIOError):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(fd)
    # A new run waits for the orphan, then reuses or redoes its output.
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts(batch_size=4))
    assert check_inventory(ursadb_env.db)["tail_files"] == 0


def test_staging_leftovers_and_finished_output_are_reused(
    ursadb_env, tmp_path
):
    ids, paths = ursadb_env.add_files([("a", b"ALPHA"), ("b", b"BETA")])
    segments, staging = indexer.group_dirs(ursadb_env.data_dir, "default")
    key = f"delta-0-{ids[-1]}"
    manifest = staging / f"{key}.manifest"
    indexer._write_manifest(manifest, list(zip(ids, paths, strict=True)))
    _build(ursadb_env.ursadb_bin, staging / f"{key}.s2seg", manifest)
    # ursadb was killed while removing its scratch dir after finishing.
    (staging / f"s2-build-{key}.s2seg").mkdir()
    (staging / f"s2-build-{key}.s2seg" / "run-0").write_bytes(b"x")
    # And older runs left these.
    (staging / "s2-build-delta-9-99.s2seg").mkdir()
    (staging / "compact-0-abc.s2seg").write_bytes(b"x")
    (staging / "delta-1-2.s2seg.tmp").write_bytes(b"x")
    # ursadb must not run: the staged output is complete.
    opts = Options(data_dir=ursadb_env.data_dir, ursadb_bin="/bin/false")
    assert indexer.step(ursadb_env.db, "default", opts)
    assert {p.name for p in staging.iterdir()} == {f"{key}.manifest"}
    assert check_inventory(ursadb_env.db)["tail_files"] == 0
    assert not indexer.step(ursadb_env.db, "default", opts)
    assert not any(staging.iterdir())


def test_a_compaction_whose_input_changed_is_not_published(
    ursadb_env, monkeypatch
):
    ursadb_env.add_files([(f"m{i}", f"MERGE_{i}".encode()) for i in range(2)])
    opts = ursadb_env.opts(batch_size=1, min_merge=2)
    real_make = indexer._make_segment
    placed = []

    def swap_an_input(exe, args, *rest):
        output, built = real_make(exe, args, *rest)
        placed.append(output)
        if args[0] == "compact":
            # The same bytes even, but not the file that was verified.
            copy = Path(args[1] + ".copy")
            shutil.copy(args[1], copy)
            os.replace(copy, args[1])
        return output, built

    monkeypatch.setattr(indexer, "_make_segment", swap_an_input)
    assert indexer.step(ursadb_env.db, "default", opts)
    assert indexer.step(ursadb_env.db, "default", opts)
    with pytest.raises(BackendError, match="changed while it was merged"):
        indexer.step(ursadb_env.db, "default", opts)
    assert not placed[-1].exists()
    assert _current(ursadb_env.db).generation == 2


@pytest.fixture
def merging(ursadb_env, monkeypatch, tmp_path):
    """Two segments to merge. Gives what runs a step with an ursadb that
    writes the merged one only once `during` has returned."""
    ids, _ = ursadb_env.add_files([("a", b"ALPHA"), ("b", b"BETA")])
    opts = ursadb_env.opts(batch_size=1, min_merge=100, keep_generations=9)
    indexer.drain(ursadb_env.db, "default", opts)
    monkeypatch.setattr(indexer, "MERGE_POLL", 0.05)
    slow = tmp_path / "slow-ursadb"
    slow.write_text(
        f"""#!/bin/sh
if [ "$1" = compact ]; then
    touch "{tmp_path}/merging"
    for n in $(seq 200); do [ -e "{tmp_path}/go" ] || sleep .05; done
fi
exec "{ursadb_env.ursadb_bin}" "$@"
"""
    )
    slow.chmod(0o755)

    def run(during, ursadb_bin=slow):
        def wait():
            while not (tmp_path / "merging").exists():
                time.sleep(0.01)
            try:
                return during()
            finally:
                (tmp_path / "go").touch()

        with ThreadPoolExecutor() as pool:
            waited = pool.submit(wait)
            indexer.step(
                ursadb_env.db,
                "default",
                replace(env.opts, min_merge=2, ursadb_bin=str(ursadb_bin)),
            )
            return waited.result()

    env = SimpleNamespace(ids=ids, opts=opts, run=run, slow=slow)
    return env


def _add_one_and_wait(ursadb_env, name="late"):
    """Whether a file added now is published within 5 seconds."""
    ((cid,), _) = ursadb_env.add_files([(name, name.encode() * 9)])
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if _current(ursadb_env.db).watermark >= cid:
            return True
        time.sleep(0.01)
    return False


def _published_names(ursadb_env):
    specs = indexbackend.parse_manifest(_current(ursadb_env.db).manifest)
    return [Path(spec.path).name.split("-")[0] for spec in specs]


def test_files_that_arrive_during_a_merge_do_not_wait_for_it(
    ursadb_env, merging
):
    def during():
        assert _add_one_and_wait(ursadb_env, "one")
        assert _add_one_and_wait(ursadb_env, "two")
        assert _published_names(ursadb_env) == ["delta"] * 4
        return check_inventory(ursadb_env.db)["segment_files"]

    assert merging.run(during) == 4
    assert _published_names(ursadb_env) == ["delta", "delta", "compact"]
    assert check_inventory(ursadb_env.db)["segment_files"] == 4
    assert not indexer.step(ursadb_env.db, "default", merging.opts)
    assert not any((ursadb_env.data_dir / "default" / "staging").iterdir())


@pytest.mark.parametrize("target, left", [(2, ["compact"]), (1, ["delta"])])
def test_a_merge_after_a_rollback_replaces_only_what_is_listed(
    ursadb_env, merging, monkeypatch, target, left
):
    """Rolled back during it to a generation with both inputs, or one."""
    ursadb_env.add_files([("early", b"EARLY")])
    indexer.drain(ursadb_env.db, "default", merging.opts)

    def during():
        assert _add_one_and_wait(ursadb_env)
        monkeypatch.setattr(indexer, "_index_batch", lambda *args: (0, False))
        indexer.rollback_generation(ursadb_env.db, "default", target)

    build = indexer._index_batch
    merging.run(during)
    monkeypatch.setattr(indexer, "_index_batch", build)
    assert _published_names(ursadb_env) == left
    assert _current(ursadb_env.db).watermark == merging.ids[target - 1]
    check_inventory(ursadb_env.db)
    indexer.drain(ursadb_env.db, "default", merging.opts)
    assert check_inventory(ursadb_env.db)["tail_files"] == 0


def test_a_merge_goes_first_once_too_many_segments_wait(
    ursadb_env, merging, monkeypatch
):
    monkeypatch.setattr(indexer, "MOST_WAITING", 1)
    assert not merging.run(lambda: _add_one_and_wait(ursadb_env))
    assert _published_names(ursadb_env) == ["compact"]
    indexer.drain(ursadb_env.db, "default", merging.opts)
    assert check_inventory(ursadb_env.db)["segment_files"] == 3


@pytest.mark.parametrize(
    "broken, most, names",
    [
        ("compact", 4, ["delta"] * 3),
        # The cap must not keep new files waiting for ever.
        ("compact", 1, ["delta"] * 3),
        ("build", 4, ["compact"]),
    ],
)
def test_a_merge_and_the_builds_beside_it_fail_alone(
    ursadb_env, merging, monkeypatch, tmp_path, broken, most, names
):
    monkeypatch.setattr(indexer, "MOST_WAITING", most)
    ursadb = tmp_path / "broken-ursadb"
    ursadb.write_text(
        f'#!/bin/sh\n[ "$1" = {broken} ] && exit 9\nexec "{merging.slow}" "$@"\n'
    )
    ursadb.chmod(0o755)
    (tmp_path / "go").touch()
    (tmp_path / "merging").touch()
    ursadb_env.add_files([("late", b"LATE")])
    if broken == "compact":
        with pytest.raises(BackendError, match="compact failed"):
            merging.run(lambda: None, ursadb)
    else:
        merging.run(lambda: None, ursadb)
    assert _published_names(ursadb_env) == names
    indexer.drain(ursadb_env.db, "default", merging.opts)
    assert check_inventory(ursadb_env.db)["tail_files"] == 0


def test_a_merge_whose_inputs_cannot_be_read_lets_files_through(
    ursadb_env, merging, monkeypatch
):
    def refuse(what, call):
        raise BackendError("cannot read")

    ursadb_env.add_files([("late", b"LATE")])
    real = indexer._merge

    def merge(*args):
        with monkeypatch.context() as patch:
            patch.setattr(indexbackend, "call_ursadb", refuse)
            real(*args)

    monkeypatch.setattr(indexer, "_merge", merge)
    with pytest.raises(BackendError, match="cannot read"):
        indexer.step(
            ursadb_env.db, "default", replace(merging.opts, min_merge=2)
        )
    assert _published_names(ursadb_env) == ["delta"] * 3


def test_a_publication_that_outlives_its_indexer_keeps_its_segment(
    ursadb_env, merging, monkeypatch, tmp_path
):
    """The commit of a killed indexer arrives while the next one merges the
    same segments again."""
    segments, _ = indexer.group_dirs(ursadb_env.data_dir, "default")
    specs = indexbackend.parse_manifest(_current(ursadb_env.db).manifest)
    placed = segments / f"{indexer._merge_key(specs)}-0123456789ab.s2seg"
    indexer._run_ursadb(
        [ursadb_env.ursadb_bin, "compact", str(placed)]
        + [spec.path for spec in specs]
    )
    real = indexer._make_segment

    def make(*args):
        made = real(*args)
        current = _current(ursadb_env.db)
        ursadb_env.db.publish_generation(
            "default", current.watermark, [placed], expected=current.id
        )
        return made

    monkeypatch.setattr(indexer, "_make_segment", make)
    (tmp_path / "go").touch()
    indexer.step(ursadb_env.db, "default", replace(merging.opts, min_merge=2))
    assert check_inventory(ursadb_env.db)["segment_files"] == 2
    assert {path.name for path in segments.glob("compact-*")} == {placed.name}


def test_builds_beside_a_merge_that_are_not_published_do_not_pile_up(
    ursadb_env, merging, monkeypatch
):
    monkeypatch.setattr(indexer, "MERGE_RETRY", 0.05)
    segments, _ = indexer.group_dirs(ursadb_env.data_dir, "default")
    publish, refused = ursadb_env.db.publish_generation, []

    def refuse(*args, **checks):
        if "not_indexed" not in checks:
            return publish(*args, **checks)
        refused.append(len(list(segments.glob("delta-*"))))
        raise BackendError("refused")

    def during():
        deadline = time.monotonic() + 10
        while len(refused) < 4 and time.monotonic() < deadline:
            time.sleep(0.01)

    monkeypatch.setattr(ursadb_env.db, "publish_generation", refuse)
    ursadb_env.add_files([("late", b"LATE")])
    merging.run(during)
    assert len(refused) >= 4 and set(refused) == {3}
    assert _published_names(ursadb_env) == ["compact"]


def test_files_added_one_by_one_during_a_merge_share_a_segment(
    ursadb_env, merging, monkeypatch
):
    monkeypatch.setattr(indexer, "MERGE_POLL", 2.0)
    merging.opts = replace(merging.opts, batch_size=100)

    def during():
        assert _add_one_and_wait(ursadb_env, "one")
        for i in range(5):
            ursadb_env.add_files([(f"t{i}", f"TRICKLE_{i}".encode())])
            time.sleep(0.2)
        return _published_names(ursadb_env)

    assert merging.run(during) == ["delta"] * 3


def test_batches_that_wait_during_a_merge_follow_each_other(
    ursadb_env, merging, monkeypatch
):
    monkeypatch.setattr(indexer, "MERGE_POLL", 60.0)
    ids, _ = ursadb_env.add_files([(f"w{i}", b"WAITS") for i in range(3)])

    def during():
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if _current(ursadb_env.db).watermark == ids[-1]:
                return True
            time.sleep(0.01)

    assert merging.run(during)


def test_a_merge_has_a_low_priority(tmp_path):
    """Relative to an indexer that has one itself."""
    code = (
        "import sys; sys.path.insert(0, sys.argv[1])\n"
        "idx = __import__(sys.argv[2] + '.indexer', fromlist=['step'])\n"
        "show = ['/bin/sh', '-c', 'nice > \"$0\"', sys.argv[3]]\n"
        "idx._run_ursadb(show, None, lambda: 1.0)\n"
    )
    for own in (3, 15):
        shown = tmp_path / str(own)
        subprocess.run(
            ["nice", "-n", str(own), sys.executable, "-c", code]
            + [str(_src.parent), _pkg, str(shown)],
            check=True,
        )
        base = own + os.nice(0)
        assert int(shown.read_text()) == min(base + 10, 19)


def test_a_merge_that_outlives_its_indexer_is_waited_for(
    ursadb_env, merging, tmp_path
):
    ursadb_env.add_files([("late", b"LATE")])
    proc = _start_indexer(ursadb_env, str(merging.slow))
    deadline = time.monotonic() + 15
    while _current(ursadb_env.db).generation < 3:
        assert time.monotonic() < deadline
        time.sleep(0.01)
    os.kill(proc.pid, signal.SIGKILL)
    proc.wait()
    with ThreadPoolExecutor() as pool:
        next_one = pool.submit(
            indexer.drain,
            ursadb_env.db,
            "default",
            replace(merging.opts, min_merge=2),
        )
        time.sleep(0.5)
        assert _current(ursadb_env.db).generation == 3  # Holds the lock.
        (tmp_path / "go").touch()
        next_one.result()
    assert check_inventory(ursadb_env.db)["segment_files"] == 3
    staging = ursadb_env.data_dir / "default" / "staging"
    assert not any(staging.iterdir())


def test_a_merge_that_wrote_a_bad_segment_is_not_published(
    ursadb_env, merging, tmp_path
):
    bad = tmp_path / "bad-ursadb"
    bad.write_text(
        f"""#!/bin/sh
"{ursadb_env.ursadb_bin}" "$@" || exit
[ "$1" = compact ] || exit 0
chmod u+w "$2"
printf XXXXXXXX | dd of="$2" bs=1 seek=4100 conv=notrunc 2>/dev/null
"""
    )
    bad.chmod(0o755)
    (tmp_path / "merging").touch()
    with pytest.raises(BackendError, match="verify failed"):
        merging.run(lambda: None, bad)
    assert _published_names(ursadb_env) == ["delta", "delta"]
    # The next run does not take it for a finished one.
    merging.run(lambda: None, ursadb_env.ursadb_bin)
    assert _published_names(ursadb_env) == ["compact"]
    assert check_inventory(ursadb_env.db)["segment_files"] == 2


@pytest.mark.parametrize(
    "stage",
    ["before_publish", "after_publish", "before_gc_commit", "after_gc_commit"],
)
def test_kill9_in_a_build_beside_a_merge(ursadb_env, merging, tmp_path, stage):
    ursadb_env.add_files([(f"k{i}", f"KILL_{i}".encode()) for i in range(6)])
    proc = _start_indexer(ursadb_env, str(merging.slow), stage)
    assert proc.wait() == -signal.SIGKILL
    staging = ursadb_env.data_dir / "default" / "staging"
    assert (tmp_path / "merging").exists()
    report = check_inventory(ursadb_env.db)
    assert report["segment_files"] == (2 if stage == "before_publish" else 3)
    assert "compact" not in _published_names(ursadb_env)
    indexer.drain(ursadb_env.db, "default", replace(merging.opts, min_merge=2))
    assert check_inventory(ursadb_env.db)["segment_files"] == 8
    assert not any(staging.iterdir())


def test_live_segments_keep_their_identity(ursadb_env):
    ursadb_env.add_files([(f"i{i}", f"IDENT_{i}".encode()) for i in range(3)])
    opts = ursadb_env.opts(batch_size=1, min_merge=100, keep_generations=1)
    assert indexer.step(ursadb_env.db, "default", opts)
    (first,) = indexbackend.parse_manifest(_current(ursadb_env.db).manifest)
    identity = indexbackend._identity(first.path)
    indexer.drain(ursadb_env.db, "default", opts)
    assert indexbackend._identity(first.path) == identity


def test_rollback_drill(ursadb_env):
    _, p1 = ursadb_env.add_files([("a", b"HIT_OLD"), ("b", b"MISS")])
    opts = ursadb_env.opts(batch_size=2)
    indexer.drain(ursadb_env.db, "default", opts)
    _, p2 = ursadb_env.add_files([("c", b"HIT_NEW")])
    indexer.drain(ursadb_env.db, "default", opts)

    pinned_on_n1 = ursadb_env.submit(
        'rule r1 { strings: $a = "HIT_" condition: $a }'
    )
    with ursadb_env.db.session() as session:
        gen_pin = session.exec(
            select(JobAgent.generation_id)
            .join(Job, Job.internal_id == JobAgent.job_id)
            .where(Job.id == pinned_on_n1)
        ).one()
        gens = {
            g.generation: g.id for g in session.exec(select(IndexGeneration))
        }
        assert gen_pin == gens[2]

    # Never to a segment that searches refuse.
    with ursadb_env.db.session() as session:
        old = session.get(IndexGeneration, gens[1])
        (spec,) = indexbackend.parse_manifest(old.manifest)
    stamp = indexbackend._stamp(indexbackend._identity(spec.path))
    indexbackend.write_scrub_receipt(spec.path, (stamp, "bad page"))
    with pytest.raises(BackendError, match="failed its scrub"):
        indexer.rollback_generation(ursadb_env.db, "default")
    indexbackend.write_scrub_receipt(spec.path, None)

    t0 = time.monotonic()
    rolled = indexer.rollback_generation(ursadb_env.db, "default")
    assert time.monotonic() - t0 < 15.0
    assert rolled.generation == 1 and rolled.current

    # Search submitted while rolled back pins gen 1 (+ tail c).
    on_n = ursadb_env.submit(
        'rule r2 { strings: $a = "HIT_OLD" condition: $a }'
    )
    with ursadb_env.db.session() as session:
        assert (
            session.exec(
                select(JobAgent.generation_id)
                .join(Job, Job.internal_id == JobAgent.job_id)
                .where(Job.id == on_n)
            ).one()
            == gens[1]
        )

    # Pinned job on N+1 and new search on N both finish cleanly.
    ursadb_env.drain_jobs()
    assert ursadb_env.db.get_job(pinned_on_n1).status == JobStatus.done
    assert ursadb_env.matched(pinned_on_n1) == {p1[0], p2[0]}
    assert ursadb_env.db.get_job(on_n).status == JobStatus.done
    assert ursadb_env.matched(on_n) == {p1[0]}

    # Roll forward back to N+1.
    forward = indexer.rollback_generation(ursadb_env.db, "default", 2)
    assert forward.generation == 2 and forward.current
    check_inventory(ursadb_env.db)


def test_rollback_during_a_step_is_not_undone(ursadb_env, monkeypatch):
    opts = ursadb_env.opts(batch_size=1, min_merge=100)
    ursadb_env.add_files([("a", b"ONE"), ("b", b"TWO")])
    indexer.drain(ursadb_env.db, "default", opts)
    gen2 = _current(ursadb_env.db)
    bad = indexbackend.parse_manifest(gen2.manifest)[-1].path
    ursadb_env.add_files([("c", b"THREE")])

    rolled = []

    def checkpoint(stage):
        if stage == "before_publish" and not rolled:
            # Takes effect at once, without waiting for the step.
            rolled.append(
                indexer.rollback_generation(ursadb_env.db, "default")
            )
            assert _current(ursadb_env.db).generation == 1

    monkeypatch.setattr(indexer, "checkpoint", checkpoint)
    with pytest.raises(BackendError, match="changed"):
        indexer.step(ursadb_env.db, "default", opts)
    assert rolled[0].generation == 1
    assert _current(ursadb_env.db).generation == 1
    monkeypatch.setattr(indexer, "checkpoint", lambda stage: None)

    # The next step starts over on generation 1 and does not adopt the
    # rolled-back generation's segment for the same files.
    assert indexer.step(ursadb_env.db, "default", opts)
    gen3 = _current(ursadb_env.db)
    assert gen3.generation == 3 and gen3.previous == 1
    assert bad not in {
        s.path for s in indexbackend.parse_manifest(gen3.manifest)
    }
    with pytest.raises(BackendError, match="changed"):
        ursadb_env.db.publish_generation(
            "default",
            gen3.watermark,
            indexbackend.parse_manifest(gen3.manifest),
            expected=gen2.id,
        )

    # The default target is the generation current before the latest
    # publish, not the one numbered just below it.
    back = indexer.rollback_generation(ursadb_env.db, "default")
    assert back.generation == 1


def test_rollback_while_a_publish_lands_during_its_check(
    ursadb_env, monkeypatch
):
    opts = ursadb_env.opts(batch_size=1, min_merge=100)
    ursadb_env.add_files([("a", b"ONE"), ("b", b"TWO")])
    indexer.drain(ursadb_env.db, "default", opts)
    real_verify = indexer.verify_for_scrub
    armed, checked = [], []
    target = 1

    def verify_while_publishing(spec):
        failure = real_verify(spec)
        # Generation n here has n segments, checked in order.
        checked.append(spec)
        if armed and len(checked) == target:
            # The indexer publishes the next generation during the check.
            ursadb_env.add_files([(f"n{len(armed)}", b"NEW")])
            assert indexer.step(ursadb_env.db, "default", armed.pop())
        return failure

    monkeypatch.setattr(indexer, "verify_for_scrub", verify_while_publishing)
    armed.append(opts)
    back = indexer.rollback_generation(ursadb_env.db, "default", 1)
    assert not armed
    assert back.generation == 1 and _current(ursadb_env.db).generation == 1
    check_inventory(ursadb_env.db)

    # If that step's GC deleted the target, rollback says so.
    target = 2
    checked.clear()
    armed.append(
        ursadb_env.opts(batch_size=1, min_merge=100, keep_generations=1)
    )
    with pytest.raises(BackendError, match="deleted meanwhile"):
        indexer.rollback_generation(ursadb_env.db, "default", 2)
    assert not armed


def test_gc_waits_for_a_publication_that_is_being_committed(ursadb_env):
    """As one does that a killed indexer left to the database."""
    ursadb_env.add_files([("a", b"ALPHA")])
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    segments, _ = indexer.group_dirs(ursadb_env.data_dir, "default")
    (old,) = segments.glob("*.s2seg")
    new = segments / "compact-new.s2seg"
    shutil.copy(old, new)
    spec, _ = indexbackend.verify_segment(new)
    with ThreadPoolExecutor() as pool, ursadb_env.db.session() as session:
        session.execute(
            text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": indexbackend.CATALOG_LOCK},
        )
        session.execute(update(IndexGeneration).values(current=False))
        session.add(
            IndexGeneration(
                agent_group="default",
                generation=2,
                watermark=1,
                manifest={
                    "version": indexbackend.MANIFEST_VERSION,
                    "base_segments": [spec._asdict()],
                    "delta_segments": [],
                },
                current=True,
            )
        )
        session.flush()
        gc = pool.submit(
            indexer.gc_generations, ursadb_env.db, "default", segments, 1
        )
        time.sleep(0.5)
        session.commit()
        gc.result()
    assert new.exists()
    check_inventory(ursadb_env.db)


def test_the_indexer_deletes_what_a_killed_or_failed_step_left(
    ursadb_env, monkeypatch
):
    """It would else fill the disk until something is published."""
    ursadb_env.add_files([("a", b"ALPHA")])
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    segments, _ = indexer.group_dirs(ursadb_env.data_dir, "default")
    left = segments / "compact-left.s2seg"
    left.write_bytes(b"x")
    monkeypatch.setattr(indexer, "Database", lambda: ursadb_env.db)
    monkeypatch.setattr(indexer, "sleep", lambda seconds: None)

    found = []

    def full(*args):
        found.append(left.exists())
        if len(found) == 2:
            raise KeyboardInterrupt
        left.write_bytes(b"x")
        raise OSError("no space left")

    monkeypatch.setattr(indexer, "step", full)
    with pytest.raises(KeyboardInterrupt):
        indexer.indexer_main("default", ursadb_env.opts(), 5.0, once=False)
    assert found == [False, False]


@pytest.mark.parametrize("once", [True, False])
def test_the_indexer_works_though_its_first_collection_fails(
    monkeypatch, tmp_path, once
):
    monkeypatch.setattr(indexer, "Database", MagicMock)
    monkeypatch.setattr(
        indexer, "gc_generations", MagicMock(side_effect=OSError("no"))
    )
    step = MagicMock(side_effect=KeyboardInterrupt)
    monkeypatch.setattr(indexer, "step", step)
    with pytest.raises(KeyboardInterrupt):
        indexer.indexer_main("g", Options(data_dir=tmp_path), 5.0, once)


def test_gc_that_waits_for_a_search_does_not_stop_other_groups(
    ursadb_env, tmp_path
):
    ursadb_env.add_files([("a", b"ALPHA")])
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    segments, _ = indexer.group_dirs(ursadb_env.data_dir, "default")
    db = ursadb_env.db
    with ThreadPoolExecutor() as pool, db.session() as session:
        indexbackend.pin(session, "default", retain=True)
        gc = pool.submit(indexer.gc_generations, db, "default", segments, 1)
        time.sleep(0.3)
        add = pool.submit(ursadb_env.add_files, [("b", b"BETA")], "other")
        try:
            add.result(timeout=5)
            assert not gc.done()
        finally:
            session.rollback()


def test_gc_without_generations_sweeps_nothing(ursadb_env):
    segments, _ = indexer.group_dirs(ursadb_env.data_dir, "default")
    (segments / "delta-0-1-abc.s2seg").write_bytes(b"x")
    assert indexer.gc_generations(ursadb_env.db, "default", segments, 1) == []
    assert (segments / "delta-0-1-abc.s2seg").exists()


def test_pin_does_not_wait_for_a_publish(ursadb_env):
    ursadb_env.add_files([("a", b"PIN")])
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    gen1 = _current(ursadb_env.db)
    with ursadb_env.db.engine.connect() as publisher:
        trans = publisher.begin()
        publisher.execute(
            text("UPDATE indexgeneration SET current = false WHERE current")
        )
        publisher.execute(
            text(
                "INSERT INTO indexgeneration (agent_group, generation,"
                " watermark, manifest, file_count, current) VALUES"
                " ('default', 2, :w, :m, 1, true)"
            ),
            {"w": gen1.watermark, "m": '{"version": 2}'},
        )
        with ursadb_env.db.session() as session:
            session.execute(text("SET LOCAL lock_timeout = '2s'"))
            scope = indexbackend.pin(session, "default")
        assert scope.generation_id == gen1.id
        trans.commit()
    with ursadb_env.db.session() as session:
        scope = indexbackend.pin(session, "default")
    assert scope.generation_id not in (None, gen1.id)


def test_when_an_indexer_merges_early_and_expires_generations(
    monkeypatch, tmp_path
):
    """After an interval without work, an hour after a merge that failed,
    and it never expires what a broken index may be rolled back to."""
    clock, idles, expired = [0.0], [], []
    results = iter([0, 1, 0, 0, "fail", 0, 0, 0, 0, None])

    def step(db, group, opts, idle):
        idles.append(idle)
        result = next(results)
        if result is None:
            raise KeyboardInterrupt
        if result == "fail":
            raise BackendError("boom")
        return result

    def wait(self, seconds):
        clock[0] += 1500

    def gc(db, group, segments, keep, expire):
        expired.append((len(idles), expire))

    monkeypatch.setattr(indexer, "Database", MagicMock())
    monkeypatch.setattr(indexer, "step", step)
    monkeypatch.setattr(indexer, "gc_generations", gc)
    monkeypatch.setattr(indexer, "monotonic", lambda: clock[0])
    monkeypatch.setattr(indexer, "sleep", lambda seconds: None)
    monkeypatch.setattr(jobqueue.Waiter, "wait", wait)
    monkeypatch.setattr(indexer.Scrubber, "tick", lambda self: None)
    opts = indexer.Options(data_dir=str(tmp_path))
    with pytest.raises(KeyboardInterrupt):
        indexer.indexer_main("g", opts, 5.0, once=False)
    assert idles == [False, True, False, True, True] + [False] * 4 + [True]
    assert expired == [(0, False), (5, False), (6, True), (9, True)]


def test_an_idle_indexer_merges_early(ursadb_env, monkeypatch):
    """Segments too large to merge early wait while files are added. Once
    none are, they are merged if the disk has room, and new files still go
    first."""
    monkeypatch.setattr(indexer, "SMALL_MERGE_BYTES", 0)
    db = ursadb_env.db
    ursadb_env.add_files([(f"g{i}", f"VAL_{i}".encode()) for i in range(4)])
    opts = ursadb_env.opts(batch_size=1)
    assert indexer.drain(db, "default", opts) == 4

    def segments():
        manifest = _current(db).manifest
        return len(indexbackend.parse_manifest(manifest))

    total = sum(
        spec.size
        for spec in indexbackend.parse_manifest(_current(db).manifest)
    )
    usage = shutil.disk_usage(ursadb_env.data_dir)
    with monkeypatch.context() as full:
        full.setattr(
            shutil, "disk_usage", lambda _: usage._replace(free=2 * total)
        )
        assert not indexer.step(db, "default", opts, idle=True)
    ursadb_env.add_files([("g4", b"VAL_4")])
    assert indexer.step(db, "default", opts, idle=True)
    assert segments() == 5
    assert not indexer.step(db, "default", opts)
    assert indexer.step(db, "default", opts, idle=True)
    assert segments() == 1
    assert not indexer.step(db, "default", opts, idle=True)
    job = ursadb_env.submit('rule r { strings: $a = "VAL_" condition: $a }')
    ursadb_env.drain_jobs()
    assert len(ursadb_env.matched(job)) == 5


def test_a_replaced_generation_expires_after_a_day(ursadb_env, monkeypatch):
    monkeypatch.setattr(indexer, "SMALL_MERGE_BYTES", 0)
    db = ursadb_env.db
    ursadb_env.add_files([(f"g{i}", f"VAL_{i}".encode()) for i in range(2)])
    opts = ursadb_env.opts(batch_size=1)
    indexer.drain(db, "default", opts)
    segments, _ = indexer.group_dirs(opts.data_dir, "default")

    def kept(hours, expire=True):
        """When all generations were published `hours` ago."""
        with db.session() as session:
            session.execute(
                update(IndexGeneration).values(
                    published_ns=time.time_ns() - hours * 3600 * 10**9
                )
            )
            session.commit()
        indexer.gc_generations(db, "default", segments, 3, expire)
        with db.session() as session:
            return sorted(session.exec(select(IndexGeneration.generation)))

    assert kept(25, expire=False) == [1, 2]
    assert kept(23) == [1, 2]
    assert kept(25) == [2]
    ursadb_env.add_files([("g2", b"VAL_2"), ("g3", b"VAL_3")])
    # The generation that replaced the pinned one is deleted first.
    ursadb_env.submit('rule r { strings: $a = "VAL_" condition: $a }')
    assert indexer.step(db, "default", opts) == 1
    assert indexer.step(db, "default", opts) == 1
    assert kept(25) == [2, 4]
    ursadb_env.drain_jobs()
    with db.session() as session:
        session.execute(delete(JobAgent))
        session.commit()
    assert kept(25) == [4]
    # The one current until now stays, whatever was published over it once.
    ursadb_env.add_files([("g4", b"VAL_4")])
    indexer.drain(db, "default", opts)
    indexer.rollback_generation(db, "default", 4)
    assert kept(25) == [4, 5]
    ursadb_env.add_files([("g5", b"VAL_5")])
    assert indexer.step(db, "default", opts) == 1
    indexer.gc_generations(db, "default", segments, 3, expire=True)
    assert indexer.rollback_generation(db, "default").generation == 4


def test_pin_aware_gc_keeps_pinned_and_deletes_when_finished(ursadb_env):
    ursadb_env.add_files([(f"g{i}", f"VAL_{i}".encode()) for i in range(5)])
    opts = ursadb_env.opts(batch_size=1, min_merge=2, keep_generations=2)
    indexer.step(ursadb_env.db, "default", opts)
    pinned_job = ursadb_env.submit(
        'rule r { strings: $a = "VAL_0" condition: $a }'
    )
    indexer.drain(ursadb_env.db, "default", opts)
    with ursadb_env.db.session() as session:
        gens = {
            g.generation: g
            for g in session.exec(
                select(IndexGeneration).where(
                    IndexGeneration.agent_group == "default"
                )
            ).all()
        }
    assert 1 in gens  # Kept because pinned_job is unfinished.
    gen1_paths = [
        Path(spec.path)
        for spec in indexbackend.parse_manifest(gens[1].manifest)
    ]
    assert all(p.is_file() for p in gen1_paths)
    # Compaction replaced gen 1's segment in the current generation.
    current = indexbackend.parse_manifest(_current(ursadb_env.db).manifest)
    assert not set(gen1_paths) & {Path(s.path) for s in current}

    ursadb_env.drain_jobs()
    assert ursadb_env.db.get_job(pinned_job).status == JobStatus.done
    segments, _ = indexer.group_dirs(ursadb_env.data_dir, "default")
    deleted = indexer.gc_generations(ursadb_env.db, "default", segments, 2)
    assert 1 in deleted
    assert all(not p.exists() for p in gen1_paths)


def test_gc_with_the_data_dir_spelled_differently(ursadb_env, tmp_path):
    real = ursadb_env.data_dir
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    ursadb_env.add_files([(f"l{i}", f"LINK_{i}".encode()) for i in range(3)])
    opts = Options(
        data_dir=link,
        ursadb_bin=ursadb_env.ursadb_bin,
        batch_size=1,
        min_merge=100,
    )
    indexer.drain(ursadb_env.db, "default", opts)
    specs = indexbackend.parse_manifest(_current(ursadb_env.db).manifest)
    assert len(specs) == 3
    assert all(s.path.startswith(str(real.resolve())) for s in specs)

    # GC through either spelling keeps every live segment.
    for spelling in (real, link, Path(os.path.relpath(real))):
        with indexer.group_lock(spelling, "default") as (segs, _, _):
            indexer.gc_generations(ursadb_env.db, "default", segs, 1)
        assert all(Path(s.path).is_file() for s in specs)
        check_inventory(ursadb_env.db)

    # A directory that lacks the live segments is not swept at all.
    stray_dir = tmp_path / "elsewhere"
    stray_dir.mkdir()
    (stray_dir / "x.s2seg").write_bytes(b"x")
    indexer.gc_generations(ursadb_env.db, "default", stray_dir, 1)
    assert (stray_dir / "x.s2seg").exists()


def _fast_dir(monkeypatch, path):
    monkeypatch.setenv("MQUERY_URSADB_FAST_DIR", str(path))
    config.app_config.mquery.clear_cache()
    return path / "default"


def test_fast_copies_are_made_used_and_swept(
    ursadb_env, monkeypatch, tmp_path
):
    fast = _fast_dir(monkeypatch, tmp_path / "fast")
    _, paths = ursadb_env.add_files(
        [(f"f{i}", f"FAST_{i} common".encode()) for i in range(4)]
    )
    opts = ursadb_env.opts(batch_size=1, min_merge=2, keep_generations=1)

    def copies():
        return {p.name for p in fast.iterdir()}

    def names():
        specs = indexbackend.parse_manifest(_current(ursadb_env.db).manifest)
        return {f"{Path(s.path).name}.fast" for s in specs}

    assert indexer.step(ursadb_env.db, "default", opts)
    assert copies() == names() and len(names()) == 1
    stale = fast / "gone.s2seg.fast.1-0-0.tmp"
    stale.write_bytes(b"left by a killed copier")
    indexer.drain(ursadb_env.db, "default", opts)
    # Compactions made their copies too; GC removed the others.
    assert any(name.startswith("compact-") for name in names())
    assert copies() == names()

    specs = indexbackend.parse_manifest(_current(ursadb_env.db).manifest)
    for spec in specs:
        info = subprocess.run(
            [ursadb_env.ursadb_bin, "info", spec.path, "--fast-dir", fast],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert "fast copy\tin use" in info
    ursadb = conftest.ursadb_or_skip()
    plain = [ursadb.open(s.path) for s in specs]
    copied = [indexbackend.open_segment_file(ursadb, s.path) for s in specs]
    for word in ("FAST_2", "common", "absent"):
        query = json.dumps({"lit": word.encode().hex()})
        assert ursadb.select(copied, query) == ursadb.select(plain, query)
    assert ursadb.select(copied, '"all"') == ursadb.select(plain, '"all"')
    job = ursadb_env.submit('rule r { strings: $a = "FAST_2" condition: $a }')
    ursadb_env.drain_jobs()
    assert ursadb_env.matched(job) == {paths[2]}


def test_a_failed_fast_copy_does_not_fail_the_build(
    ursadb_env, monkeypatch, tmp_path, caplog
):
    # The fast dir is a regular file: no copy can be made, even as root.
    (tmp_path / "fast").write_bytes(b"")
    _fast_dir(monkeypatch, tmp_path / "fast")
    _, paths = ursadb_env.add_files([("a", b"NO_COPY here")])
    opts = ursadb_env.opts()
    assert indexer.step(ursadb_env.db, "default", opts)
    assert "No fast copy of" in caplog.text
    assert check_inventory(ursadb_env.db)["tail_files"] == 0
    job = ursadb_env.submit('rule r { strings: $a = "NO_COPY" condition: $a }')
    ursadb_env.drain_jobs()
    assert ursadb_env.matched(job) == {paths[0]}


def test_a_bad_fast_copy_is_dropped_and_the_segment_stays_healthy(
    ursadb_env, monkeypatch, tmp_path
):
    _fast_dir(monkeypatch, tmp_path / "fast")
    _, paths = ursadb_env.add_files(
        [("a", b"ROT_ME " * 50), ("b", b"other " * 50)]
    )
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    (spec,) = indexer._retained_specs(ursadb_env.db, "default")
    copy = indexbackend.fast_copy(spec.path)
    job = ursadb_env.submit('rule a { strings: $a = "ROT_ME" condition: $a }')
    ursadb_env.drain_jobs()
    assert ursadb_env.matched(job) == {paths[0]}
    # Rot the page after the header. The header and the checksums at the
    # end stay good, so that the copy is still used.
    data = bytearray(copy.read_bytes())
    data[4096:8192] = bytes(byte ^ 0xFF for byte in data[4096:8192])
    copy.write_bytes(data)

    proc = _real_scrub(ursadb_env, monkeypatch, tmp_path, spec)
    assert proc.returncode == 0
    assert not copy.exists()
    assert not indexbackend.scrub_state(spec.path).stamp
    job = ursadb_env.submit('rule b { strings: $b = "ROT_ME " condition: $b }')
    ursadb_env.drain_jobs()
    assert ursadb_env.matched(job) == {paths[0]}


def test_smoke_web_queue_daemon_on_ursadb(ursadb_env):
    _, indexed_paths = ursadb_env.add_files(
        [("idx1", b"MATCH_ME one"), ("idx2", b"decoy")]
    )
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts(batch_size=2))
    _, tail_paths = ursadb_env.add_files([("tail1", b"MATCH_ME tail")])
    job_id = ursadb_env.submit(
        'rule smoke { strings: $a = "MATCH_ME" condition: $a }'
    )
    ursadb_env.drain_jobs()
    job = ursadb_env.db.get_job(job_id)
    assert job.status == JobStatus.done
    assert ursadb_env.matched(job_id) == {indexed_paths[0], tail_paths[0]}


def test_near_on_chunked_segments(ursadb_env, monkeypatch):
    """A near node selects only the file whose string is in one piece,
    before and after compaction."""
    pytest.importorskip("yx2ursa")
    fill = random.Random(1).randbytes
    _, paths = ursadb_env.add_files(
        [
            ("hit", fill(50_000) + b"NEAR_STRING_42" + fill(50_000)),
            ("decoy", b"NEAR_STRI" + fill(100_000) + b"TRING_42"),
        ]
    )
    opts = ursadb_env.opts(batch_size=1, min_merge=3, chunk_bytes=1024)
    assert indexer.drain(ursadb_env.db, "default", opts) == 2
    rule = 'rule near { strings: $a = "NEAR_STRING_42" condition: $a }'
    monkeypatch.setenv("YARAX_TRANSLATOR_NEAR", "true")
    config.app_config.yarax.clear_cache()
    try:
        for count in (2, 1):
            specs = indexbackend.parse_manifest(
                _current(ursadb_env.db).manifest
            )
            segments = indexbackend.open_segments(specs)
            assert len(segments) == count
            assert all(
                s.capabilities & indexbackend.CAP_UNITS for s in segments
            )
            job_id = ursadb_env.submit(rule)
            ursadb_env.drain_jobs()
            job = ursadb_env.db.get_job(job_id)
            assert (job.status, job.total_files) == (JobStatus.done, 1)
            assert ursadb_env.matched(job_id) == {paths[0]}
            ursadb_env.db.remove_query(job_id)
            if count == 2:
                assert indexer.step(
                    ursadb_env.db, "default", replace(opts, min_merge=2)
                )
        check_inventory(ursadb_env.db)
    finally:
        config.app_config.yarax.clear_cache()


def test_near_over_mixed_chunked_history(ursadb_env, monkeypatch):
    """Unchunked, chunked, unchunked (merged into the tail), chunked,
    unchunked: every hit is found, decoys in chunked segments are left
    out, and nothing is dropped or indexed twice."""
    pytest.importorskip("yx2ursa")
    fill = random.Random(2).randbytes
    hits = set()

    def phase(name, chunked):
        # Two same-size unchunked segments merge. The middle file of a
        # three-segment chunked phase is a decoy.
        sizes = (2_000, 100_000, 300_000) if chunked else (10_000, 10_000)
        files = [
            (f"{name}-{i}", fill(n) + b"NEAR_STRING_42" + fill(n))
            for i, n in enumerate(sizes)
        ]
        if chunked:
            files[1] = (
                f"{name}-decoy",
                b"NEAR_STRI" + fill(200_000) + b"TRING_42",
            )
        _, paths = ursadb_env.add_files(files)
        hits.update(p for n, p in enumerate(paths) if not chunked or n != 1)
        opts = ursadb_env.opts(
            batch_size=1, min_merge=2, chunk_bytes=1024 if chunked else None
        )
        assert indexer.drain(ursadb_env.db, "default", opts) >= 3

    def kinds():
        specs = indexbackend.parse_manifest(_current(ursadb_env.db).manifest)
        segments = indexbackend.open_segments(specs)
        return [
            bool(s.capabilities & indexbackend.CAP_UNITS) for s in segments
        ]

    phase("u1", False)
    phase("c1", True)
    phase("u2", False)
    phase("c2", True)
    phase("u3", False)
    # Each unchunked phase fits one size class, while the chunked
    # segments within each phase are all different sizes.
    assert kinds() == [False] + [True] * 3 + [False] + [True] * 3 + [False]
    check_inventory(ursadb_env.db)

    monkeypatch.setenv("YARAX_TRANSLATOR_NEAR", "true")
    config.app_config.yarax.clear_cache()
    job_id = ursadb_env.submit(
        'rule near { strings: $a = "NEAR_STRING_42" condition: $a }'
    )
    ursadb_env.drain_jobs()
    config.app_config.yarax.clear_cache()
    job = ursadb_env.db.get_job(job_id)
    assert job.status == JobStatus.done
    assert ursadb_env.matched(job_id) == hits
    # The decoys in the chunked segments are not even candidates.
    assert job.total_files == len(hits)


def test_chunk_bytes_below_what_ursadb_accepts_is_refused(capsys):
    with pytest.raises(SystemExit):
        indexer.main(["run", "--chunk-bytes", "500"])
    assert "at least 1020" in capsys.readouterr().err


def test_an_unpacking_filter_finds_what_the_index_cannot(
    ursadb_env, monkeypatch
):
    """ursadb indexes a .gz file as it is on disk, the gzip filter makes the
    scanner see it unpacked: a search with that filter selects every
    file, or it would miss this match."""
    _, paths = ursadb_env.add_files(
        [("packed.gz", gzip.compress(b"MATCH_ME " * 64)), ("decoy", b"no")]
    )
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts(batch_size=2))
    rule = 'rule packed { strings: $a = "MATCH_ME" condition: $a }'
    narrowed = ursadb_env.submit(rule)
    ursadb_env.drain_jobs()
    assert ursadb_env.db.get_job(narrowed).total_files == 0

    archive = importlib.import_module(f"{_pkg}.plugins.archive")

    def gzip_only(manager, *args):
        manager.plugin_classes = [archive.GzipPlugin]
        manager.active_plugins = [archive.GzipPlugin(MagicMock(), {})]

    monkeypatch.setattr(tasks.PluginManager, "__init__", gzip_only)
    job_id = ursadb_env.submit(rule)
    ursadb_env.drain_jobs()
    job = ursadb_env.db.get_job(job_id)
    assert (job.status, job.total_files) == (JobStatus.done, 2)
    assert ursadb_env.matched(job_id) == {paths[0]}


def test_stored_samples_go_to_packs_once(ursadb_env, tmp_path):
    db, store = ursadb_env.db, tmp_path / "store"
    raw = tmp_path / "raw"
    raw.write_bytes(b"MATCH_ME " * 1000)
    (cid,) = indexer.add_files(db, "default", [str(raw)], str(store))
    (path,) = _catalog_paths(db, [cid])
    digest = hashlib.sha256(raw.read_bytes()).hexdigest()
    pack, offset, length = samples.locate(path)
    assert pack == str(store / "packs" / "00000001.pack")
    assert Path(path).name == samples.store_filename(digest, str(raw))
    data = Path(pack).read_bytes()
    assert samples.decode(data[offset : offset + length]) == raw.read_bytes()
    assert indexer.add_files(db, "default", [str(raw)], str(store)) == []
    assert Path(pack).read_bytes() == data
    # The same content under another name is a sample of its own.
    other = tmp_path / "other"
    other.write_bytes(raw.read_bytes())
    (second,) = _catalog_paths(
        db, indexer.add_files(db, "default", [str(other)], str(store))
    )
    assert samples.locate(second)[1] > offset + length
    assert Path(second).name != Path(path).name


def _read_stored(path):
    return yarax.read_file(path, stored=True)


def test_packs_keep_catalog_order_and_exact_ranges(
    ursadb_env, tmp_path, monkeypatch
):
    db, store = ursadb_env.db, str(tmp_path / "store")
    monkeypatch.setattr(samples, "PACK_BYTES", 300)
    contents = [os.urandom(100 + 50 * i) for i in range(6)]
    raw = []
    for i, data in enumerate(contents):
        raw.append(str(tmp_path / f"s{i}"))
        Path(raw[-1]).write_bytes(data)
    ids = indexer.add_files(db, "default", raw[:4], store)
    ids += indexer.add_files(db, "default", raw[4:], store)
    paths = _catalog_paths(db, ids)
    # Catalog id order is pack order; a pack is closed once it is full.
    located = [samples.locate(path) for path in paths]
    assert located == sorted(located)
    assert len({pack for pack, _, _ in located}) > 1
    assert [_read_stored(path) for path in paths] == contents
    assert [samples.scan_size(path, True) for path in paths] == [
        len(data) for data in contents
    ]
    # A range off by a byte reads as damaged, never as other bytes: past
    # its end is the next sample's record.
    pack, offset, length = located[0]
    name = Path(paths[0]).name
    for at, size in [
        (offset, length - 1),
        (offset, length + 1),
        (offset + 1, length),
    ]:
        with pytest.raises(yarax.ReadFailed) as failed:
            _read_stored(f"{pack}/{at}+{size}/{name}")
        assert failed.value.outcome.reason == "damaged_sample"
    assert samplestore.verify_store(db, store) == []


def _legacy_sample(store, source):
    """A sample as stores kept them before packs: a file of its own."""
    data = Path(source).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    path = Path(store) / digest[:2] / samples.store_filename(digest, source)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(samples.encode(data))
    return str(path)


def test_migrate_store_resumes_and_scans_the_same(
    ursadb_env, tmp_path, monkeypatch
):
    db, store = ursadb_env.db, str(tmp_path / "store")
    data_dir = str(ursadb_env.data_dir)
    raw = []
    for i in range(7):
        raw.append(str(ursadb_env.corpus_dir / f"s{i}"))
        Path(raw[-1]).write_bytes(
            b"MATCH_ME %d" % i if i % 2 else b"no %d" % i
        )
    legacy = {_legacy_sample(store, source): source for source in raw}
    ids = db.register_catalog_files("default", list(legacy), legacy)
    db.retire_catalog_files([raw[6]])
    indexer.drain(db, "default", ursadb_env.opts(batch_size=10))
    rule = 'rule m { strings: $a = "MATCH_ME" condition: $a }'
    before = ursadb_env.submit(rule)
    ursadb_env.drain_jobs()
    assert len(ursadb_env.matched(before)) == 3
    # Stopped once before a commit, once after one: the files of the
    # batch that committed are deleted when it runs again.
    real_commit, real_unlink = samplestore._commit_moves, samplestore._unlink
    calls = []

    def commit(*args):
        calls.append("commit")
        if len(calls) == 2:
            raise RuntimeError("stopped")
        real_commit(*args)

    def unlink(paths):
        raise RuntimeError("stopped")

    monkeypatch.setattr(samplestore, "_commit_moves", commit)
    monkeypatch.setattr(samplestore, "_unlink", unlink)
    with pytest.raises(RuntimeError):
        samplestore.migrate_store(db, store, data_dir, batch=2)
    monkeypatch.setattr(samplestore, "_unlink", real_unlink)
    with pytest.raises(RuntimeError):
        samplestore.migrate_store(db, store, data_dir, batch=2)
    monkeypatch.setattr(samplestore, "_commit_moves", real_commit)
    assert samplestore.migrate_store(db, store, data_dir, batch=2) == 5
    assert samplestore.migrate_store(db, store, data_dir) == 0
    paths = _catalog_paths(db, ids)
    assert all(samples.locate(path) for path in paths)
    assert [Path(path).name for path in paths] == [
        Path(path).name for path in legacy
    ]
    assert [_read_stored(path) for path in paths] == [
        Path(source).read_bytes() for source in raw
    ]
    # Nothing but the packs is left of the old layout.
    assert os.listdir(store) == ["packs"]
    assert samplestore.verify_store(db, store) == []
    # Matches follow their samples, and a search finds the same files.
    assert ursadb_env.matched(before) == {paths[i] for i in range(6) if i % 2}
    after = ursadb_env.submit(rule.replace("rule m", "rule n"))
    ursadb_env.drain_jobs()
    assert ursadb_env.matched(after) == ursadb_env.matched(before)


def test_refused_migration_batches_leave_no_unnamed_pack(
    ursadb_env, tmp_path, monkeypatch
):
    db, store = ursadb_env.db, tmp_path / "store"
    data_dir = str(ursadb_env.data_dir)
    indexer.group_dirs(data_dir, "default")
    monkeypatch.setattr(samples, "PACK_BYTES", 300)
    raw = []
    for i in range(6):
        raw.append(str(ursadb_env.corpus_dir / f"s{i}"))
        Path(raw[-1]).write_bytes(os.urandom(200))
    legacy = {_legacy_sample(str(store), source): source for source in raw}
    db.register_catalog_files("default", list(legacy), legacy)
    real_commit, calls = samplestore._commit_moves, []

    def commit(*args):
        calls.append(1)
        if len(calls) != 1:
            raise RuntimeError("stopped")
        real_commit(*args)

    monkeypatch.setattr(samplestore, "_commit_moves", commit)
    calls.append(1)  # Refused at the first commit: no pack is left.
    with pytest.raises(RuntimeError):
        samplestore.migrate_store(db, str(store), data_dir, batch=2)
    assert list(samples.pack_numbers(store / "packs")) == []
    # Refused in the second batch: its packs are dropped too, and a rerun
    # moves the rest.
    calls.clear()
    with pytest.raises(RuntimeError):
        samplestore.migrate_store(db, str(store), data_dir, batch=2)
    assert samplestore.verify_store(db, str(store)) == []
    monkeypatch.setattr(samplestore, "_commit_moves", real_commit)
    assert samplestore.migrate_store(db, str(store), data_dir, batch=2) == 4
    assert samplestore.verify_store(db, str(store)) == []


def test_rewind_on_a_store_without_a_pack_is_a_noop(tmp_path):
    with samples.PackWriter(str(tmp_path / "store")) as writer:
        writer.rewind(writer.number, writer.size)


def test_compact_store_drops_retired_samples(
    ursadb_env, tmp_path, monkeypatch, capsys
):
    db, store = ursadb_env.db, str(tmp_path / "store")
    raw = []
    for i in range(6):
        raw.append(str(ursadb_env.corpus_dir / f"s{i}"))
        Path(raw[-1]).write_bytes(b"MATCH_ME %d " % i * 100)
    ids = indexer.add_files(db, "default", raw, store)
    paths = _catalog_paths(db, ids)
    rule = 'rule m { strings: $a = "MATCH_ME" condition: $a }'
    job = ursadb_env.submit(rule)
    ursadb_env.drain_jobs()
    assert ursadb_env.matched(job) == set(paths)
    # Not while a search could still hold the old paths.
    running = ursadb_env.submit(rule.replace("rule m", "rule n"))
    data_dir = str(ursadb_env.data_dir)
    indexer.group_dirs(data_dir, "default")
    with pytest.raises(BackendError, match="search is running"):
        samplestore.compact_store(db, store, data_dir)
    db.cancel_job(running)
    # Too little is retired: the pack stays, and adds still go to it.
    db.retire_catalog_files([raw[0]])
    assert samplestore.compact_store(db, store, data_dir) == (0, 0)
    assert _catalog_paths(db, ids) == paths
    assert list(samples.pack_numbers(Path(store) / "packs")) == [1]
    db.retire_catalog_files(raw[1:3])
    old_pack = samples.locate(paths[0])[0]
    deleted, freed = samplestore.compact_store(db, store, data_dir)
    assert deleted == 1 and freed > 0 and not os.path.exists(old_pack)
    moved = _catalog_paths(db, ids)
    assert moved[:3] == paths[:3]  # Retired: left naming the old pack.
    assert all(samples.locate(p)[0] != old_pack for p in moved[3:])
    assert [samples.locate(p)[1] for p in moved[3:]] == sorted(
        samples.locate(p)[1] for p in moved[3:]
    )
    assert [_read_stored(p) for p in moved[3:]] == [
        Path(source).read_bytes() for source in raw[3:]
    ]
    assert ursadb_env.matched(job) == set(paths[:3] + moved[3:])
    # A zip of the matches leaves out the retired samples it can't read.
    targets = db.get_job_download_targets(job)
    zipped = zipfile.ZipFile(io.BytesIO(b"".join(app.zip_files(targets))))
    assert len(zipped.namelist()) == 4
    assert len(zipped.read("MISSING.txt").splitlines()) == 3
    monkeypatch.setattr(indexer, "Database", lambda: db)
    indexer.main(["verify-store", store])
    assert capsys.readouterr().out == ""
    # The scrub finds a damaged sample.
    _overwrite(moved[4], -2, b"!!")
    with pytest.raises(SystemExit) as exited:
        indexer.main(["verify-store", store])
    assert exited.value.code == 1
    assert capsys.readouterr().out.startswith(f"{moved[4]}\tunreadable")


def test_store_commands_keep_packs_the_catalog_does_not_name(
    ursadb_env, tmp_path, monkeypatch
):
    db, store = ursadb_env.db, tmp_path / "store"
    data_dir = str(ursadb_env.data_dir)
    monkeypatch.setattr(samples, "PACK_BYTES", 300)
    raw = []
    for i in range(4):
        raw.append(str(tmp_path / f"s{i}"))
        Path(raw[-1]).write_bytes(os.urandom(200))
    ids = indexer.add_files(db, "default", raw, str(store))
    paths = _catalog_paths(db, ids)
    packs = [samples.locate(path)[0] for path in paths]
    first, last = packs[0], packs[-1]
    assert first != last
    with pytest.raises(BackendError, match="No index group"):
        samplestore.compact_store(db, str(store), data_dir)
    indexer.group_dirs(data_dir, "default")
    # The store by another path than the catalog's: no row names a pack.
    copy = tmp_path / "copy"
    shutil.copytree(store, copy)
    with pytest.raises(BackendError, match="No catalog row names a pack"):
        samplestore.compact_store(db, str(copy), data_dir)
    assert sorted(os.listdir(copy / "packs")) == sorted(
        os.listdir(store / "packs")
    )
    # A pack the database has no row for is kept, and verify names it,
    # as it names the active samples of a pack that is gone.
    gone = [cid for cid, pack in zip(ids, packs, strict=True) if pack == first]
    with db.session() as session:
        session.exec(  # type: ignore[call-overload]
            delete(CatalogFile).where(col(CatalogFile.id).in_(gone))
        )
        session.commit()
    os.unlink(last)
    assert samplestore.compact_store(db, str(store), data_dir) == (0, 0)
    assert os.path.exists(first)
    missing = [p for p, pack in zip(paths, packs, strict=True) if pack == last]
    assert sorted(samplestore.verify_store(db, str(store))) == sorted(
        [(first, samplestore.UNNAMED)]
        + [(path, "pack missing") for path in missing]
    )


def test_store_commands_wait_for_index_builds_and_livehunt(
    ursadb_env, tmp_path, monkeypatch
):
    db, store = ursadb_env.db, str(tmp_path / "store")
    data_dir = str(ursadb_env.data_dir)
    indexer.group_dirs(data_dir, "default")
    rule = 'rule r { strings: $a = "MATCH_ME" condition: $a }'
    livehunt.save_rule(db, name="r", raw_yara=rule, actor="a")
    with db.session() as session:
        livehunt.ensure(session, "default")
        session.commit()
    raw = []
    for i in range(3):
        raw.append(str(ursadb_env.corpus_dir / f"s{i}"))
        Path(raw[-1]).write_bytes(b"MATCH_ME %d" % i)
    legacy = {_legacy_sample(store, source): source for source in raw}
    ids = db.register_catalog_files("default", list(legacy), legacy)
    # Not while a livehunt step holds the samples.
    claim = db.lease("default")
    assert claim.job.livehunt and claim.ids == ids
    with pytest.raises(BackendError, match="livehunt step holds"):
        samplestore.migrate_store(db, store, data_dir)
    tasks.run_claim(db, "default", claim)
    # An index build that read the old paths is done before they move.
    real_build, fenced = indexer._build_batch, threading.Event()
    real_fence = samplestore._fence

    def fence(*args):
        fenced.set()
        return real_fence(*args)

    def build(*args):
        mover.start()
        assert fenced.wait(30)
        return real_build(*args)

    moved = []
    mover = threading.Thread(
        target=lambda: moved.append(
            samplestore.migrate_store(db, store, data_dir)
        )
    )
    monkeypatch.setattr(samplestore, "_fence", fence)
    monkeypatch.setattr(indexer, "_build_batch", build)
    indexer.drain(db, "default", ursadb_env.opts(batch_size=10))
    mover.join(30)
    assert moved == [3]
    with Session(db.engine) as session:
        gen = session.exec(
            select(IndexGeneration).where(col(IndexGeneration.current))
        ).one()
    assert gen.not_indexed == [] and gen.file_count == 3
    paths = _catalog_paths(db, ids)
    assert all(samples.locate(path) for path in paths)
    found = livehunt.get_matches(db)["matches"]
    assert {match["file"] for match in found} == set(paths)
    # A compaction refused by a held step, or that fails at its commit,
    # leaves no copy behind; it locks no job but the standing ones.
    extra = str(ursadb_env.corpus_dir / "s3")
    Path(extra).write_bytes(b"MATCH_ME 3")
    indexer.add_files(db, "default", [extra], store)
    db.retire_catalog_files(raw[:2])
    claim = db.lease("default")
    with pytest.raises(BackendError, match="livehunt step holds"):
        samplestore.compact_store(db, store, data_dir)
    tasks.run_claim(db, "default", claim)
    real_repath = samplestore._repath

    def failing(session, moved):
        with db.engine.connect() as other:
            other.execute(
                text(
                    "SELECT 1 FROM job WHERE livehunt AND status = 'done' "
                    "FOR UPDATE NOWAIT"
                )
            )
        raise BackendError("stopped")

    monkeypatch.setattr(samplestore, "_repath", failing)
    with pytest.raises(BackendError, match="stopped"):
        samplestore.compact_store(db, store, data_dir)
    monkeypatch.setattr(samplestore, "_repath", real_repath)
    assert samplestore.verify_store(db, store) == []
    assert samplestore.compact_store(db, store, data_dir)[0] == 1
    assert samplestore.verify_store(db, store) == []


def test_packs_copied_after_a_database_backup_still_read(ursadb_env, tmp_path):
    """The database backup comes first and the packs are copied after
    it: they are only appended to, so every path the backup holds reads
    the same bytes from the copy."""
    db, store = ursadb_env.db, tmp_path / "store"
    raw = []
    for i in range(4):
        raw.append(str(tmp_path / f"s{i}"))
        Path(raw[-1]).write_bytes(os.urandom(1000))
    backed_up = _catalog_paths(
        db, indexer.add_files(db, "default", raw[:2], str(store))
    )
    indexer.add_files(db, "default", raw[2:], str(store))
    copy = tmp_path / "copy"
    shutil.copytree(store / "packs", copy / "packs")
    for path, source in zip(backed_up, raw, strict=False):
        restored = str(copy) + path.removeprefix(str(store))
        assert _read_stored(restored) == Path(source).read_bytes()


def test_add_command_skips_a_registered_raw_file(
    ursadb_env, tmp_path, monkeypatch, capsys
):
    raw = tmp_path / "raw"
    raw.write_bytes(b"first")
    monkeypatch.setattr(indexer, "Database", lambda: ursadb_env.db)
    args = ["add", "default", str(raw)]
    for extra, added in ([], 1), ([], 0), (["--force"], 1):
        indexer.main([*args, *extra])
        assert capsys.readouterr().out == f"group=default added={added}\n"


def test_add_walks_folders(ursadb_env, tmp_path, monkeypatch, capsys):
    db = ursadb_env.db
    monkeypatch.setattr(indexer, "Database", lambda: db)
    monkeypatch.setattr(indexer, "ADD_BATCH", 2)
    folder = tmp_path / "folder"
    (folder / "sub").mkdir(parents=True)
    names = ["b", "a", "sub/c", "sub/d", "sub/za\u017c"]
    for name in names:
        (folder / name).write_bytes(name.encode())
    outside = tmp_path / "outside"
    outside.write_bytes(b"outside")
    (folder / "link").symlink_to(outside)
    (folder / "folder link").symlink_to(tmp_path)
    # A folder in one that is given as well adds nothing.
    args = ["add", "default", str(folder), str(folder / "sub"), str(outside)]
    indexer.main(args)
    assert capsys.readouterr().out == "group=default added=6\n"
    with db.session() as session:
        added = session.exec(
            select(CatalogFile.path).order_by(CatalogFile.id)
        ).all()
    order = ["a", "b", "sub/c", "sub/d", "sub/za\u017c"]
    assert added == [*(str(folder / name) for name in order), str(outside)]

    # What cannot be added is named, and the rest is added.
    (folder / "sub" / "bad\nname").write_bytes(b"bad")
    os.mkfifo(folder / "pipe")
    (folder / "sub" / "new").write_bytes(b"new")
    with pytest.raises(SystemExit) as stopped:
        indexer.main(args)
    assert stopped.value.code == 1
    said = capsys.readouterr()
    assert said.out == "group=default added=1\n"
    assert "bad\\nname" in said.err and "pipe" in said.err

    # A bad path given by name, or behind a link that is, stops the command
    # before anything is added.
    (folder / "newer").write_bytes(b"newer")
    (folder / "link to bad").symlink_to(folder / "sub" / "bad\nname")
    for bad in ("pipe", "link to bad"):
        with pytest.raises(SystemExit) as stopped:
            indexer.main(["add", "default", str(folder), str(folder / bad)])
        assert stopped.value.code == 2
    indexer.main(["add", "default", str(folder / "newer")])
    assert "added=1\n" in capsys.readouterr().out


def test_a_long_add_keeps_up_with_what_changes(
    ursadb_env, tmp_path, monkeypatch, capsys
):
    """What the store wrote is not added, a file given by name is looked at
    when its turn comes, and a failed add still names what it left out."""
    db = ursadb_env.db
    monkeypatch.setattr(indexer, "Database", lambda: db)
    monkeypatch.setattr(indexer, "ADD_BATCH", 1)
    folder, store = tmp_path / "folder", tmp_path / "folder" / "store"
    (folder / "sub").mkdir(parents=True)
    for name in ("a", "sub/b"):
        (folder / name).write_bytes(name.encode())
    indexer.main(["add", "default", str(folder), "--store", str(store)])
    assert capsys.readouterr().out == "group=default added=2\n"

    named, raw = tmp_path / "named", tmp_path / "raw"
    named.write_bytes(b"old")
    indexer.main(["add", "default", str(named)])
    raw.mkdir()
    (raw / "bad\nname").write_bytes(b"bad")
    (raw / "c").write_bytes(b"c")
    capsys.readouterr()
    for change, code, said in (
        (lambda: named.write_bytes(b"new!"), 1, "added=2"),
        (lambda: named.unlink(missing_ok=True), 2, "(added 0 files"),
    ):
        monkeypatch.setattr(db, "wake_indexers", change)
        with pytest.raises(SystemExit) as stopped:
            indexer.main(["add", "default", str(raw), str(named)])
        assert stopped.value.code == code
        out, err = capsys.readouterr()
        assert said in out + err and "bad\\nname" in err


def test_inputs_that_are_gone_cost_one_more_build(
    ursadb_env, tmp_path, monkeypatch
):
    """Also after a kill, and with a path that starts like another line."""
    db, store = ursadb_env.db, tmp_path / "store"
    names = ["a", "a: b", "c", "d", "stay"]
    ids, paths = ursadb_env.add_files([(name, b"NEEDLE") for name in names])
    ids += indexer.add_files(db, "default", paths[4:], str(store))
    for path in paths[1:4]:
        os.unlink(path)
    shutil.rmtree(store)
    builds, real, kill = [], indexer._run_ursadb, [True]

    def run(cmd, *args):
        builds.append(cmd[1])
        real(cmd, *args)
        if kill.pop():
            raise KeyboardInterrupt

    monkeypatch.setattr(indexer, "_run_ursadb", run)
    with pytest.raises(KeyboardInterrupt):
        indexer.step(db, "default", ursadb_env.opts())
    assert builds == ["build", "build"]
    indexer.step(db, "default", ursadb_env.opts())
    assert builds == ["build"] * 3
    assert _current(db).not_indexed == [*ids[1:4], ids[5]]


def test_a_step_reads_ahead(ursadb_env, monkeypatch):
    ids, _ = ursadb_env.add_files(
        [(f"f{i}", bytes(600 << 10)) for i in range(5)]
    )
    asked, real = [], indexer._reading_ahead

    def reading(rows, memory_mib):
        asked.append([row[0] for row in rows])
        return real(rows, memory_mib)

    monkeypatch.setattr(indexer, "_reading_ahead", reading)
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts(batch_mib=1))
    assert asked == [ids[:4], ids[2:], ids[4:]]


def test_raw_add_registers_changes_per_group(ursadb_env, tmp_path):
    db = ursadb_env.db
    raw = tmp_path / "raw"
    raw.write_bytes(b"first")
    path = str(raw)
    first = indexer.add_files(db, "default", [path, path])
    assert len(first) == 1
    assert indexer.add_files(db, "default", [path]) == []
    assert len(indexer.add_files(db, "other", [path])) == 1

    # A replacement can have the same size and mtime.
    info = raw.stat()
    replacement = tmp_path / "replacement"
    replacement.write_bytes(b"other")
    os.utime(replacement, ns=(info.st_atime_ns, info.st_mtime_ns))
    replacement.replace(raw)
    second = indexer.add_files(db, "default", [path])
    assert len(second) == 1 and second > first
    assert indexer.add_files(db, "default", [path]) == []

    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + 1_000_000_000))
    assert len(indexer.add_files(db, "default", [path])) == 1
    assert len(indexer.add_files(db, "default", [path], force=True)) == 1
    assert db.retire_catalog_files([path]) == 2
    assert len(indexer.add_files(db, "default", [path])) == 1

    raw.write_bytes(b"changed size")
    assert len(indexer.add_files(db, "default", [path])) == 1


def test_sample_placement_uses_available_bytes(monkeypatch):
    stats = {
        "/many-blocks": (50, 512, 1_000),
        "/more-bytes": (10, 4096, 10),
    }

    def statvfs(root):
        available, fragment_size, free = stats[root]
        return SimpleNamespace(
            f_bavail=available, f_frsize=fragment_size, f_bfree=free
        )

    monkeypatch.setattr(indexer.os, "statvfs", statvfs)
    assert (
        indexer.pick_sample_group(
            {"first": "/many-blocks", "second": "/more-bytes"}
        )
        == "second"
    )


def test_samples_from_the_store_index_and_scan_as_raw_files(
    ursadb_env, tmp_path
):
    db, store = ursadb_env.db, str(tmp_path / "store")
    raw = []
    for name, content in [("a", b"MATCH_ME 1"), ("b", b"no"), ("c", b"x")]:
        raw.append(str(ursadb_env.corpus_dir / name))
        Path(raw[-1]).write_bytes(content)
    ids = indexer.add_files(db, "default", raw[:2], store)
    # The same file again in the group gets no second row.
    assert indexer.add_files(db, "default", raw[:1], store) == []
    stored = _catalog_paths(db, ids)
    assert db.stored_sources(stored) == dict(zip(stored, raw, strict=False))
    assert db.stored_sources(stored, "other") == {}
    # A stored sample can't be added as a raw file too: its path names
    # a range of a pack.
    with pytest.raises(BackendError, match="Not a directory"):
        indexer.add_files(db, "other", stored[:1])
    # A raw zstd archive stays a raw file.
    archive = str(ursadb_env.corpus_dir / "archive.zst")
    Path(archive).write_bytes(samples.encode(b"MATCH_ME"))
    ids += indexer.add_files(db, "default", [archive])
    indexer.drain(db, "default", ursadb_env.opts(batch_size=10))
    # The segment answers as one of the raw files under the same ids.
    manifest = tmp_path / "raw.manifest"
    manifest.write_text(
        "".join(
            f"{i}\t{p}\n"
            for i, p in zip(ids, [*raw[:2], archive], strict=True)
        )
    )
    _build(ursadb_env.ursadb_bin, tmp_path / "raw.s2seg", manifest)
    (segment,) = indexbackend.parse_manifest(_current(db).manifest)
    ursadb = conftest.ursadb_or_skip()
    for data in (b"MATCH_ME", b"MATCH_ME 1", b"no", b"\x28\xb5\x2f\xfd"):
        ir = json.dumps({"lit": data.hex()})
        assert ursadb.select([segment.path], ir) == ursadb.select(
            [str(tmp_path / "raw.s2seg")], ir
        )
    # The same content under another name, in the tail: a sample of its
    # own, under its own name.
    twin = str(ursadb_env.corpus_dir / "twin")
    Path(twin).write_bytes(Path(raw[0]).read_bytes())
    (twin_path,) = _catalog_paths(
        db, indexer.add_files(db, "default", [twin], store)
    )
    assert db.stored_sources([twin_path], "default") == {twin_path: twin}
    # A damaged sample in the tail is an error, never "no match".
    (bad,) = _catalog_paths(
        db, indexer.add_files(db, "default", raw[2:], store)
    )
    _overwrite(bad, -3, b"xyz")
    job_id = ursadb_env.submit(
        'rule m { strings: $a = "MATCH_ME" condition: $a }\n'
        "rule zstd { condition: uint32(0) == 0xFD2FB528 }"
    )
    ursadb_env.drain_jobs()
    job = db.get_job(job_id)
    assert ursadb_env.matched(job_id) == {stored[0], twin_path, archive}
    assert (job.status, job.files_errored) == (JobStatus.incomplete, 1)
    # Downloads give the bytes it holds, under its name, or say why not.
    plugins = SimpleNamespace(filter=lambda path: path)
    got = app.download(job_id, file_path=twin_path, plugins=plugins)
    assert got.body == Path(twin).read_bytes()
    assert got.headers["content-disposition"].endswith("twin_")
    _overwrite(twin_path, 0, b"damaged")
    got = app.download(job_id, file_path=twin_path, plugins=plugins)
    assert got.status_code == 422 and b"damaged_sample" in got.body


def _overwrite(path, at, data):
    """Write `data` over a packed sample's bytes from `at` (from its end
    when negative)."""
    pack, offset, length = samples.locate(path)
    with open(pack, "r+b") as handle:
        handle.seek(offset + (at if at >= 0 else length + at))
        handle.write(data)


def _catalog_paths(db, ids):
    with Session(db.engine) as session:
        query = select(CatalogFile).where(col(CatalogFile.id).in_(ids))
        rows = session.exec(query.order_by(CatalogFile.id)).all()
    return [row.path for row in rows]


def test_place_keeps_a_source_in_its_original_shard(ursadb_env, monkeypatch):
    roots = {g: str(ursadb_env.data_dir / g) for g in ("default", "other")}
    free = {"default": 1, "other": 2}
    monkeypatch.setattr(
        indexer.os,
        "statvfs",
        lambda root: SimpleNamespace(
            f_bavail=free[Path(root).name], f_frsize=1
        ),
    )
    db = ursadb_env.db
    first, second = (
        ursadb_env.corpus_dir / name for name in ("first", "second")
    )
    for path in (first, second):
        path.write_bytes(b"ALPHA")
    indexer.place_files(db, roots, [str(first)])
    free["default"] = 3
    indexer.place_files(db, roots, [str(first), str(second)])
    with db.session() as session:
        rows = session.exec(select(generation.CatalogFile)).all()
    assert sorted((row.source, row.agent_group) for row in rows) == [
        (str(first), "other"),
        (str(second), "default"),
    ]
    assert all(
        Path(row.path).is_relative_to(roots[row.agent_group]) for row in rows
    )


@pytest.fixture
def shards(ursadb_env):
    files = {}
    for i, group in enumerate(("default", "east", "west", "south")):
        (ursadb_env.corpus_dir / group).mkdir()
        ursadb_env.db.register_active_agent(group, {}, [])
        ids, paths = ursadb_env.add_files(
            [
                (f"{group}/a", b"ALPHA BETA" if i % 2 else b"ALPHA"),
                (f"{group}/b", b"clean"),
            ],
            group,
        )
        indexer.drain(ursadb_env.db, group, ursadb_env.opts())
        tail_ids, tail_paths = ursadb_env.add_files(
            [(f"{group}/tail", b"ALPHA TAIL")], group
        )
        files[group] = dict(
            zip(paths + tail_paths, ids + tail_ids, strict=True)
        )
    return files


def _drain_group(db, group):
    while (claim := db.lease(group)) is not None:
        tasks.run_claim(db, group, claim)


def test_four_shards_match_one_by_catalog_id(ursadb_env, shards):
    db = ursadb_env.db
    files = {
        path: cid for shard in shards.values() for path, cid in shard.items()
    }
    rules = [
        'rule a { strings: $a = "ALPHA" condition: $a }',
        'rule b { strings: $a = "BETA" $b = "TAIL" condition: any of them }',
        'rule c { strings: $a = "ALPHA" $b = "BETA" condition: all of them }',
        "rule d { condition: filesize == 5 }",
    ]

    def run(rule, groups):
        job_id = ursadb_env.submit(rule)
        for group in groups:
            _drain_group(db, group)
        job = db.get_job(job_id)
        assert job.status == JobStatus.done
        assert job.total_datasets == len(groups)
        matches = {files[path] for path in ursadb_env.matched(job_id)}
        db.remove_query(job_id)
        return matches

    sharded = [run(rule, shards) for rule in rules]
    # Rebuild the same catalog ids under one group.
    with db.session() as session:
        session.exec(delete(dbmodule.AgentGroup))
        session.exec(
            update(generation.CatalogFile).values(agent_group="single")
        )
        session.commit()
    db.register_active_agent("single", {}, [])
    indexer.drain(db, "single", ursadb_env.opts())
    for rule, matches in zip(rules, sharded, strict=True):
        scanner = yara_x.compile(rule)
        expected = {
            cid
            for path, cid in files.items()
            if scanner.scan(Path(path).read_bytes()).matching_rules
        }
        assert matches == run(rule, ["single"]) == expected


def test_search_waits_for_a_shard_worker_to_return(
    ursadb_env, shards, monkeypatch
):
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 1)
    db = ursadb_env.db
    job_id = ursadb_env.submit(
        'rule a { strings: $a = "ALPHA" condition: $a }'
    )
    group = "south"
    assert tasks.work_once(db, group)  # select
    assert tasks.work_once(db, group)  # commit the first match
    dead = subprocess.run(
        [
            sys.executable,
            "-c",
            f"import os, signal; from {_pkg}.db import Database; "
            f"claim = Database().lease({group!r}); assert claim.files; "
            "print(claim.token, flush=True); os.kill(os.getpid(), signal.SIGKILL)",
        ],
        cwd=_src.parent,
        env=dict(os.environ, DATABASE_URL=ursadb_env.db_url),
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert dead.returncode == -signal.SIGKILL, dead.stderr
    for other in shards.keys() - {group}:
        _drain_group(db, other)
    db.watch_searches(db.now() + dbmodule.lease_seconds() + 1)
    pending = db.get_job(job_id)
    assert pending.status == JobStatus.processing and pending.agents_left == 1
    assert pending.finished is None and pending.files_matched == 7

    resumed = db.lease(group)
    assert resumed is not None and resumed.token != dead.stdout.strip()
    assert not db.acknowledge_batch(job_id, dead.stdout.strip(), [], 0)
    tasks.run_claim(db, group, resumed)
    _drain_group(db, group)
    job = db.get_job(job_id)
    assert job.status == JobStatus.done and job.attempt_no == 1
    paths = [m["file"] for m in db.get_job_matches(job_id).matches]
    expected = {
        p for shard in shards.values() for p in shard if not p.endswith("/b")
    }
    assert len(paths) == job.files_matched == len(expected)
    assert set(paths) == expected


@pytest.fixture
def sweep_lane(monkeypatch):
    """Every search waits for the sweep, which starts at once, on a
    sweep engine of this test. Gives the files read per (group, name)."""
    monkeypatch.setenv("LANES_ENABLED", "true")
    monkeypatch.setenv("LANES_SWEEP_INTERVAL", "0")
    config.app_config.lanes.clear_cache()
    engine = sweep.Engine()
    monkeypatch.setattr(sweep, "_engine", engine)
    reads = Counter()
    scan_files = sweep.scan_files

    def record(agent, job, scanner, names, *rest):
        for name in names:
            reads[agent.group_id, name] += 1
        return scan_files(agent, job, scanner, names, *rest)

    monkeypatch.setattr(sweep, "scan_files", record)
    yield reads
    engine.stop()
    config.app_config.lanes.clear_cache()


def test_shared_sweep_only_scans_each_workers_shard(
    ursadb_env, shards, sweep_lane
):
    db = ursadb_env.db
    jobs = [
        ursadb_env.submit(f"rule {name} {{ condition: true }}")
        for name in ("a", "b")
    ]
    db.watch_searches(db.now())
    for group in shards:
        _drain_group(db, group)
    assert sweep_lane == Counter(
        (group, path) for group, files in shards.items() for path in files
    )
    first, second = (db.get_job(job_id) for job_id in jobs)
    assert first.sweep_id == second.sweep_id and first.sweep_id is not None
    for job in (first, second):
        assert job.status == JobStatus.done
        assert ursadb_env.matched(job.id) == {path for _, path in sweep_lane}


UNION_RULES = {
    "a": 'rule a { strings: $a = "NEEDLE_UNION_AAAA" condition: $a }',
    "b": 'rule b { strings: $b = "NEEDLE_UNION_BBBB" condition: $b }',
    "ab": (
        'rule ab { strings: $a = "NEEDLE_UNION_AAAA" '
        '$b = "NEEDLE_UNION_BBBB" condition: $a and $b }'
    ),
    # No index query: every file is its candidate.
    "every": "rule n { condition: uint8(0) == 0x4E }",
}


def _union_corpus(ursadb_env, tmp_path):
    """Raw and stored files with either needle, both or none, a retired
    one, and a tail above the generation's watermark."""
    db, store = ursadb_env.db, tmp_path / "store"
    a, b = b"NEEDLE_UNION_AAAA", b"NEEDLE_UNION_BBBB"
    raw = [("ra", b"r" * 900 + a), ("rb", b"s" * 900 + b)]
    raw += [("rab", b"t" * 900 + a + b), ("rgone", b"u" * 900 + a)]
    raw += [(f"plain{i}", f"plain {i} ".encode() * 90) for i in range(4)]
    raw += [("N-plain", b"N" + b"v" * 900)]
    _, paths = ursadb_env.add_files(raw)
    for name, content in [("sa", a + b"w" * 900), ("sx", b"x" * 901)]:
        src = ursadb_env.corpus_dir / name
        src.write_bytes(content)
        indexer.add_files(db, "default", [str(src)], str(store))
    indexer.drain(db, "default", ursadb_env.opts())
    db.retire_catalog_files([paths[3]])
    ursadb_env.add_files([("tail-a", b"y" * 900 + a), ("tail", b"z" * 900)])


def _union_result(ursadb_env, job_id):
    verify = importlib.import_module(f"{_pkg}.huntcertificate").verify

    db = ursadb_env.db
    job = db.get_job(job_id)
    cert = db.get_job_detail(job_id).certificate
    with db.session() as session:
        assert verify(session, job_id)
    counts = cert["outcome_counts"]
    return (
        job.status,
        job.files_errored,
        frozenset(
            (m["file"], tuple(m["matches"]))
            for m in db.get_job_matches(job_id, limit=1000).matches
        ),
        cert["candidate_count"],
        {kind: counts.get(kind, 0) for kind in ("match", "no_match")},
        counts["index_excluded"] + counts["reused"],
    )


def _alone(ursadb_env, monkeypatch, keys):
    monkeypatch.setenv("LANES_ENABLED", "false")
    config.app_config.lanes.clear_cache()
    results = {}
    for key in keys:
        job_id = ursadb_env.submit(UNION_RULES[key])
        ursadb_env.drain_jobs()
        results[key] = _union_result(ursadb_env, job_id)
        assert results[key][0] == JobStatus.done
    return results


def _together(ursadb_env, monkeypatch, keys):
    """The searches of `keys` in one sweep, by key."""
    db = ursadb_env.db
    monkeypatch.setenv("LANES_ENABLED", "true")
    monkeypatch.setenv("LANES_INTERACTIVE", "0")
    monkeypatch.setenv("LANES_BATCH", "0")
    config.app_config.lanes.clear_cache()
    jobs = {key: ursadb_env.submit(UNION_RULES[key]) for key in keys}
    db.watch_searches(db.now())
    assert len({db.get_job(j).sweep_id for j in jobs.values()}) == 1
    ursadb_env.drain_jobs()
    assert all(db.get_job(j).sweep_id for j in jobs.values())
    return jobs


@pytest.mark.parametrize(
    "together", [("a", "b", "ab"), ("a", "b", "ab", "every")]
)
def test_shared_sweep_reads_the_union_and_matches_each_search_alone(
    ursadb_env, monkeypatch, tmp_path, together, sweep_lane
):
    _union_corpus(ursadb_env, tmp_path)
    alone = _alone(ursadb_env, monkeypatch, together)
    # Run alone, the stored samples' ranges closed: the next run of a
    # plan reuses them.
    rerun = ursadb_env.submit(UNION_RULES["a"])
    ursadb_env.drain_jobs()
    assert ursadb_env.db.get_job(rerun).candidates_reused > 0
    assert _union_result(ursadb_env, rerun)[2] == alone["a"][2]

    # Alone, the sweep lane is off; it is on from here.
    jobs = _together(ursadb_env, monkeypatch, together)
    for key, job_id in jobs.items():
        assert _union_result(ursadb_env, job_id) == alone[key]
    # Each file read once, and only if a member's own select holds it.
    read = Counter({Path(name).name: n for (_, name), n in sweep_lane.items()})
    assert set(read.values()) == {1}
    union = {"ra", "rb", "rab", "sa", "tail-a", "tail"}
    if "every" in together:
        union |= {f"plain{i}" for i in range(4)} | {"N-plain", "sx"}
    stored = {"sa", "sx"} & union
    assert len(read) == len(union)
    assert {name for name in read if name in union - stored} == union - stored


@pytest.mark.parametrize("fallback", ["select fails", "over the bytes kept"])
def test_a_member_without_its_select_takes_every_file(
    ursadb_env, monkeypatch, tmp_path, sweep_lane, fallback
):
    _union_corpus(ursadb_env, tmp_path)
    alone = _alone(ursadb_env, monkeypatch, ("a", "b"))
    admits = indexbackend.admits

    def failing(session, group, generation, ir, *rest):
        if b"AAAA".hex() in ir:  # rule a's needle
            raise indexbackend.BackendError("ursadb select ran out of time")
        return admits(session, group, generation, ir, *rest)

    if fallback == "select fails":
        monkeypatch.setattr(indexbackend, "admits", failing)
    else:
        monkeypatch.setattr(sweep, "ADMITS_BYTES", 0)
    jobs = _together(ursadb_env, monkeypatch, ("a", "b"))
    for key, job_id in jobs.items():
        status, errored, matches, count, outcomes, _ = alone[key]
        result = _union_result(ursadb_env, job_id)
        assert result[:3] == (status, errored, matches)
        assert result[4]["match"] == outcomes["match"]
    # Rule a took every active file, so all 12 were read.
    assert len(sweep_lane) == 12


def test_a_member_that_leaves_out_unindexed_files_is_not_covered(
    ursadb_env, monkeypatch, tmp_path, sweep_lane
):
    _union_corpus(ursadb_env, tmp_path)
    monkeypatch.setattr(
        indexbackend, "admits", lambda *args: ((lambda id: False), 0)
    )
    job_id = _together(ursadb_env, monkeypatch, ("a",))["a"]
    certificate = ursadb_env.db.get_job_detail(job_id).certificate
    assert not certificate["coverage_ok"]
    assert certificate["candidate_digest"] is None


def test_a_sweep_members_non_match_is_its_own(
    ursadb_env, monkeypatch, tmp_path, sweep_lane
):
    """Why a member did not match a file the sweep read for another
    member: its own index query, not that member's scan errors."""
    explain = importlib.import_module(f"{_pkg}.explain")
    JobDelivery = importlib.import_module(
        f"{_pkg}.models.jobdataset"
    ).JobDelivery

    _union_corpus(ursadb_env, tmp_path)
    jobs = _together(ursadb_env, monkeypatch, ("a", "b"))
    db = ursadb_env.db
    (match,) = [
        m
        for m in db.get_job_matches(jobs["a"], limit=100).matches
        if Path(m["file"]).name == "ra"
    ]
    file = str(match["catalog_file_id"])
    plugins = tasks.PluginManager("", db)
    assert explain.explain(db, jobs["b"], file, plugins)["stage"] == "index"
    with db.session() as session:
        session.execute(
            update(JobDelivery)
            .where(col(JobDelivery.job_id) == db.get_job(jobs["a"]).sweep_id)
            .values(exceptions=[[match["file"], "timeout:scan", jobs["a"]]])
        )
        session.commit()
    assert explain.explain(db, jobs["b"], file, plugins)["stage"] == "index"


@pytest.mark.parametrize("with_id", [False, True])
def test_a_plain_searchs_scan_errors_explain_its_non_match(
    ursadb_env, monkeypatch, tmp_path, with_id
):
    """A batch of a search alone names the file's catalog id after the
    reason, not a member: the reason is the search's own."""
    explain = importlib.import_module(f"{_pkg}.explain")
    JobDelivery = importlib.import_module(
        f"{_pkg}.models.jobdataset"
    ).JobDelivery

    _union_corpus(ursadb_env, tmp_path)
    monkeypatch.setenv("LANES_ENABLED", "false")
    config.app_config.lanes.clear_cache()
    db = ursadb_env.db
    job_id = ursadb_env.submit(UNION_RULES["a"])
    ursadb_env.drain_jobs()
    with db.session() as session:
        rb_id, rb_path = session.exec(
            select(CatalogFile.id, CatalogFile.path).where(
                col(CatalogFile.path).endswith("/rb")
            )
        ).one()
        of = [rb_id] if with_id else []
        session.execute(
            update(JobDelivery)
            .where(col(JobDelivery.job_id) == db.get_job(job_id).internal_id)
            .values(exceptions=[[rb_path, "timeout:scan", *of]])
        )
        session.commit()
    plugins = tasks.PluginManager("", db)
    found = explain.explain(db, job_id, str(rb_id), plugins)
    assert found["stage"] == "no_verdict"


def test_raw_file_changed_after_indexing_is_not_missed(ursadb_env):
    rule = 'rule r { strings: $a = "NEEDLE_RAW_REFRESH_0001" condition: $a }'
    ids, paths = ursadb_env.add_files(
        [("a.bin", b"A" * 4096 + b"plain old content"), ("b.bin", b"B" * 4096)]
    )
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    assert _current(ursadb_env.db).watermark == ids[-1]

    Path(paths[0]).write_bytes(b"A" * 4096 + b"NEEDLE_RAW_REFRESH_0001")
    # The indexer's next step finds the change and registers the path again;
    # until then the old index row decides.
    assert indexer.drain(ursadb_env.db, "default", ursadb_env.opts()) >= 1
    assert _current(ursadb_env.db).watermark > ids[-1]
    job_id = ursadb_env.submit(rule)
    ursadb_env.drain_jobs()
    job = ursadb_env.db.get_job(job_id)
    assert job.status == JobStatus.done and ursadb_env.matched(job_id) == {
        paths[0]
    }


def test_indexer_recheck_raw_is_bounded_per_step(ursadb_env):
    ids, paths = ursadb_env.add_files(
        [(f"raw-{i}.bin", b"X" * 100) for i in range(5)]
    )
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts(recheck_limit=10))
    watermark = _current(ursadb_env.db).watermark
    assert watermark == ids[-1]

    # Modify the last file; with recheck_limit=2, it takes 3 steps to reach it.
    Path(paths[-1]).write_bytes(b"Y" * 100)
    opts = ursadb_env.opts(recheck_limit=2)
    assert not indexer.step(ursadb_env.db, "default", opts)
    # The cursor is kept in the database, so a restart goes on from it.
    assert _current(ursadb_env.db).recheck_cursor == ids[1]
    assert not indexer.step(ursadb_env.db, "default", opts)
    assert indexer.step(ursadb_env.db, "default", opts)
    assert _current(ursadb_env.db).watermark > watermark


def test_recheck_supersedes_old_row_and_skips_unreadable(ursadb_env):
    ids, paths = ursadb_env.add_files(
        [("a.bin", b"A" * 100), ("b.bin", b"B" * 100)]
    )
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    watermark = _current(ursadb_env.db).watermark
    Path(paths[0]).write_bytes(b"C" * 200)
    Path(paths[1]).unlink()  # missing files are not this check's job
    assert indexer.recheck_raw(ursadb_env.db, "default", watermark, 1000) == 1
    assert _catalog_rows(ursadb_env.db) == [
        (ids[0], True, ids[1] + 1),
        (ids[1], False, None),
        (ids[1] + 1, False, None),
    ]
    # Nothing moved since: the next pass registers nothing.
    assert indexer.recheck_raw(ursadb_env.db, "default", watermark, 1000) == 0


def test_raw_file_added_right_before_search_finishes_done(
    ursadb_env, monkeypatch
):
    monkeypatch.setattr(metadata, "FINE_SLACK_NS", 20 * 10**6)
    rule = 'rule r { strings: $a = "NEEDLE_FRESH_RAW" condition: $a }'
    _, paths = ursadb_env.add_files(
        [("r.bin", b"A" * 2048 + b"NEEDLE_FRESH_RAW")]
    )
    job_id = ursadb_env.submit(rule)
    ursadb_env.drain_jobs()
    job = ursadb_env.db.get_job(job_id)
    assert (job.status, job.files_errored) == (JobStatus.done, 0)
    assert ursadb_env.matched(job_id) == {paths[0]}


def test_search_during_ingest_finishes_done(ursadb_env, monkeypatch, tmp_path):
    monkeypatch.setattr(metadata, "FINE_SLACK_NS", 20 * 10**6)
    store = tmp_path / "store"
    rule = 'rule r { strings: $a = "NEEDLE_INGEST_SEARCH" condition: $a }'
    src0 = ursadb_env.corpus_dir / "s0"
    src0.write_bytes(b"s" * 3000 + b"NEEDLE_INGEST_SEARCH")
    indexer.add_files(ursadb_env.db, "default", [str(src0)], str(store))
    time.sleep(0.1)
    warm = ursadb_env.submit(rule)
    ursadb_env.drain_jobs()
    assert ursadb_env.db.get_job(warm).status == JobStatus.done

    stop = threading.Event()
    errors: list[BaseException] = []

    def ingest():
        n = 0
        try:
            while not stop.is_set():
                n += 1
                src = ursadb_env.corpus_dir / f"in{n}"
                src.write_bytes(os.urandom(2000) + b"NEEDLE_INGEST_SEARCH")
                indexer.add_files(
                    ursadb_env.db, "default", [str(src)], str(store)
                )
                time.sleep(0.004)
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=ingest)
    thread.start()
    try:
        time.sleep(0.2)
        results = []
        for _ in range(5):
            data = QueryRequestSchema(
                method="query",
                raw_yara=rule,
                force_slow_queries=True,
                full_run=True,
            )
            results.append(app.query(data, app.User(None)).query_hash)
            time.sleep(0.05)
    finally:
        stop.set()
        thread.join()
    assert not errors
    ursadb_env.drain_jobs()
    for job_id in results:
        job = ursadb_env.db.get_job(job_id)
        assert (job.status, job.files_errored, job.error) == (
            JobStatus.done,
            0,
            None,
        )


def test_sweep_during_ingest_finishes_done_for_every_member(
    ursadb_env, monkeypatch, tmp_path
):
    monkeypatch.setattr(metadata, "FINE_SLACK_NS", 20 * 10**6)
    monkeypatch.setenv("LANES_ENABLED", "true")
    monkeypatch.setenv("LANES_SWEEP_INTERVAL", "0")
    config.app_config.lanes.clear_cache()
    stop = threading.Event()
    store = tmp_path / "store"
    errors: list[BaseException] = []

    def ingest():
        n = 0
        try:
            while not stop.is_set():
                n += 1
                src = ursadb_env.corpus_dir / f"in{n}"
                src.write_bytes(os.urandom(2000) + b"NEEDLE_SWEEP_INGEST")
                indexer.add_files(
                    ursadb_env.db, "default", [str(src)], str(store)
                )
                time.sleep(0.004)
        except BaseException as exc:
            errors.append(exc)

    try:
        for n in range(5):
            src = ursadb_env.corpus_dir / f"old{n}"
            src.write_bytes(os.urandom(3000) + b"NEEDLE_SWEEP_INGEST")
            indexer.add_files(ursadb_env.db, "default", [str(src)], str(store))
        thread = threading.Thread(target=ingest)
        thread.start()
        try:
            time.sleep(0.2)
            rules = [
                "rule a { condition: uint8(0) >= 0 }",
                "rule b { condition: uint8(1) >= 0 }",
            ]
            jobs = [ursadb_env.submit(rule) for rule in rules]
            ursadb_env.db.watch_searches(ursadb_env.db.now())
        finally:
            stop.set()
            thread.join()
        assert not errors
        sweeps = {ursadb_env.db.get_job(j).sweep_id for j in jobs}
        assert len(sweeps) == 1 and None not in sweeps
        ursadb_env.drain_jobs()
        for j in jobs:
            job = ursadb_env.db.get_job(j)
            assert (job.status, job.files_errored, job.error) == (
                JobStatus.done,
                0,
                None,
            )
    finally:
        config.app_config.lanes.clear_cache()


def test_reuse_skips_time_dependent_rules(ursadb_env, tmp_path):
    store = tmp_path / "store"
    src = ursadb_env.corpus_dir / "t0"
    src.write_bytes(b"x" * 3000 + b"NEEDLE_TIME_DEPENDENCY")
    indexer.add_files(ursadb_env.db, "default", [str(src)], str(store))
    when = int(time.time()) + 3
    rule = (
        'import "time"\nrule r { strings: $a = "NEEDLE_TIME_DEPENDENCY" '
        f"condition: $a and time.now() > {when} }}"
    )
    first = ursadb_env.submit(rule)
    ursadb_env.drain_jobs()
    j1 = ursadb_env.db.get_job(first)
    assert j1.status == JobStatus.done and ursadb_env.matched(first) == set()
    assert j1.reuse_key is None

    time.sleep(max(0.0, when + 1.5 - time.time()))
    second = ursadb_env.submit(rule)
    ursadb_env.drain_jobs()
    j2 = ursadb_env.db.get_job(second)
    assert j2.status == JobStatus.done
    assert len(ursadb_env.matched(second)) == 1


def test_reuse_key_follows_compiled_imports(ursadb_env):
    ursadb_env.add_files([("k.bin", b"K" * 100)])
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())

    def reuse_key(source):
        job_id = ursadb_env.submit(source)
        ursadb_env.drain_jobs()
        return ursadb_env.db.get_job(job_id).reuse_key

    assert reuse_key("rule plain { condition: true }") is not None
    assert reuse_key('import "time"\nrule t { condition: true }') is None
    console = 'import "console"\nrule c { condition: true }'
    assert reuse_key(console) is None
    with ursadb_env.db.session() as session:
        rows = session.exec(select(YaraxRuleset.imports)).all()
    assert sorted(map(tuple, rows)) == [(), ("console",), ("time",)]


def _catalog_rows(db):
    with db.session() as session:
        return [
            tuple(row)
            for row in session.exec(
                select(
                    CatalogFile.id,
                    col(CatalogFile.retired_ns).is_not(None),
                    CatalogFile.superseded_by,
                ).order_by(col(CatalogFile.id))
            )
        ]


def test_recheck_stamps_a_raw_row_registered_without_one(ursadb_env):
    path = ursadb_env.corpus_dir / "late.bin"
    (first,) = ursadb_env.db.register_catalog_files("default", [str(path)])
    ursadb_env.add_files([("other.bin", b"O" * 100)])
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    watermark = _current(ursadb_env.db).watermark
    path.write_bytes(b"L" * 100)
    assert indexer.recheck_raw(ursadb_env.db, "default", watermark, 1000) == 1
    assert _catalog_rows(ursadb_env.db)[0] == (first, True, watermark + 1)
    assert ursadb_env.db.sources_and_stamps([str(path)], "default")[1]


def test_superseding_a_raw_row_is_one_commit(ursadb_env, monkeypatch):
    """A crash where the old row used to be retired after the new one
    committed leaves neither change: never two live rows for one path."""
    ids, paths = ursadb_env.add_files([("a.bin", b"A" * 100)])
    Path(paths[0]).write_bytes(b"B" * 100)

    def crash():
        raise SystemExit("killed")

    monkeypatch.setattr(dbmodule, "time_ns", crash)
    with pytest.raises(SystemExit):
        ursadb_env.db.register_catalog_files(
            "default", paths, skip_unchanged=True
        )
    assert _catalog_rows(ursadb_env.db) == [(ids[0], False, None)]
    monkeypatch.undo()
    (new,) = ursadb_env.db.register_catalog_files(
        "default", paths, skip_unchanged=True
    )
    assert _catalog_rows(ursadb_env.db) == [
        (ids[0], True, new),
        (new, False, None),
    ]


def test_concurrent_registrations_of_a_path_keep_the_newest(ursadb_env):
    rule = 'rule r { strings: $a = "NEEDLE_CONCURRENT_ADD" condition: $a }'
    ids, paths = ursadb_env.add_files(
        [("c.bin", b"C" * 4096), ("d.bin", b"D" * 4096)]
    )
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    Path(paths[0]).write_bytes(b"C" * 4096 + b"NEEDLE_CONCURRENT_ADD")
    start = threading.Barrier(4)
    errors: list[BaseException] = []

    def register(force):
        try:
            start.wait()
            ursadb_env.db.register_catalog_files(
                "default", [paths[0]], skip_unchanged=not force
            )
        except BaseException as exc:
            errors.append(exc)

    threads = [
        threading.Thread(target=register, args=(n % 2 == 0,)) for n in range(4)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    rows = [row for row in _catalog_rows(ursadb_env.db) if row[0] != ids[1]]
    live = [row[0] for row in rows if not row[1]]
    assert live == [rows[-1][0]] and len(rows) >= 3
    # Every older row names a newer one in its place.
    assert all(row[2] is not None and row[2] > row[0] for row in rows[:-1])
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    job_id = ursadb_env.submit(rule)
    ursadb_env.drain_jobs()
    job = ursadb_env.db.get_job(job_id)
    # The path is a candidate once, under its newest row.
    assert (job.status, job.total_files, job.files_retired) == (
        JobStatus.done,
        1,
        0,
    )
    assert ursadb_env.matched(job_id) == {paths[0]}


def test_a_superseded_raw_row_is_no_retirement(ursadb_env):
    rule = 'rule r { strings: $a = "NEEDLE_SUPERSEDE_REUSE" condition: $a }'
    _, paths = ursadb_env.add_files(
        [
            ("e.bin", b"E" * 4096),
            ("f.bin", b"F" * 4096 + b"NEEDLE_SUPERSEDE_REUSE"),
        ]
    )
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    first = ursadb_env.submit(rule)
    ursadb_env.drain_jobs()
    assert ursadb_env.matched(first) == {paths[1]}
    Path(paths[0]).write_bytes(b"E" * 4096 + b"NEEDLE_SUPERSEDE_REUSE")
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    second = ursadb_env.submit(rule)
    ursadb_env.drain_jobs()
    job = ursadb_env.db.get_job(second)
    assert (job.status, job.files_retired) == (JobStatus.done, 0)
    assert ursadb_env.matched(second) == set(paths)


@pytest.mark.parametrize(
    "options, jit, toast",
    [
        ("", "off", "lz4"),
        ("-c jit=on", "on", "lz4"),
        ("-c default_toast_compression=pglz", "off", "pglz"),
    ],
)
def test_postgres_is_tuned_unless_asked_not_to(
    pg_database_url, options, jit, toast
):
    engine = dbmodule.Database().engine
    assert event.contains(engine, "connect", dbmodule._tune)
    engine = create_engine(pg_database_url, connect_args={"options": options})
    event.listen(engine, "connect", dbmodule._tune)
    with engine.connect() as connection:
        connection.rollback()
        assert connection.scalar(text("SHOW jit")) == jit
        setting = connection.execute(
            text(
                "SELECT setting, enumvals FROM pg_settings"
                " WHERE name = 'default_toast_compression'"
            )
        ).first()
    engine.dispose()
    if setting is not None:  # None before Postgres 14.
        assert setting[0] == (toast if "lz4" in setting[1] else "pglz")


def test_adding_files_stays_fast_before_postgres_has_statistics(ursadb_env):
    """A new table has none until autovacuum looks at it. The check for
    older rows then compared each row with each file added."""
    db = ursadb_env.db
    with db.session() as session:
        session.execute(
            text(
                "INSERT INTO catalogfile (agent_group, path) SELECT 'default',"
                " convert_to('/gone/' || n, 'UTF8')"
                " FROM generate_series(1, 50000) n"
            )
        )
        session.commit()
    started = time.monotonic()
    db.register_catalog_files("default", [f"/new/{n}" for n in range(3000)])
    old = [f"/gone/{n}" for n in range(1, 11)]
    ids = db.register_catalog_files("default", old)
    assert time.monotonic() - started < 20
    rows = {id: newer for id, retired, newer in _catalog_rows(db) if retired}
    assert list(rows.values()) == ids


def test_searches_while_a_raw_path_is_superseded(ursadb_env, monkeypatch):
    """Supersedes take the retire lock while searches pin: neither waits
    for ever, every search counts the path once (and finds it, or ends
    incomplete because it changed under it), and a search after the
    churn finds it."""
    monkeypatch.setattr(metadata, "FINE_SLACK_NS", 20 * 10**6)
    rule = 'rule r { strings: $a = "NEEDLE_SUPERSEDE_RACE" condition: $a }'
    _, paths = ursadb_env.add_files(
        [("h.bin", b"H" * 2048 + b"NEEDLE_SUPERSEDE_RACE")]
    )
    indexer.drain(ursadb_env.db, "default", ursadb_env.opts())
    stop = threading.Event()
    errors: list[BaseException] = []

    def churn():
        try:
            while not stop.is_set():
                Path(paths[0]).write_bytes(
                    os.urandom(64) + b"NEEDLE_SUPERSEDE_RACE"
                )
                ursadb_env.db.register_catalog_files(
                    "default", paths, skip_unchanged=True
                )
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=churn)
    thread.start()
    try:
        jobs = [ursadb_env.submit(rule) for _ in range(5)]
    finally:
        stop.set()
        thread.join()
    assert not errors
    jobs.append(ursadb_env.submit(rule))
    ursadb_env.drain_jobs()
    for job_id in jobs:
        job = ursadb_env.db.get_job(job_id)
        assert (job.total_files, job.files_retired) == (1, 0)
        assert job.status in (JobStatus.done, JobStatus.incomplete)
    assert job.status == JobStatus.done and ursadb_env.matched(job_id) == {
        paths[0]
    }


def test_the_ursadb_bin_flag_reaches_the_indexer(monkeypatch):
    seen = []
    monkeypatch.setattr(
        indexer, "indexer_main", lambda group, opts, *rest: seen.append(opts)
    )
    indexer.main(["run", "--ursadb-bin", "/new/ursadb"])
    assert [o.ursadb_bin for o in seen] == ["/new/ursadb"]


def test_corpus_report_matches_the_catalog_and_the_disk(
    ursadb_env, monkeypatch, tmp_path
):
    corpus = importlib.import_module(f"{_pkg}.corpus")
    fast = _fast_dir(monkeypatch, tmp_path / "fast")
    db = ursadb_env.db
    _, paths = ursadb_env.add_files(
        [(f"r{i}", f"RAW_{i} ".encode() * 40) for i in range(3)]
    )
    indexer.drain(db, "default", ursadb_env.opts())
    sources = [ursadb_env.corpus_dir / f"s{i}" for i in range(2)]
    for i, source in enumerate(sources):
        source.write_bytes(b"STORED" * (i + 7))
    store, other = tmp_path / "store", tmp_path / "other"
    samplestore.store_samples(db, "default", [str(sources[0])], store)
    samplestore.store_samples(db, "default", [str(sources[1])], other)
    legacy = _legacy_sample(tmp_path / "legacy", sources[0])
    db.register_catalog_files("old", [legacy], {legacy: str(sources[0])})
    db.retire_catalog_files([paths[0]])
    os.unlink(paths[0])
    report = corpus.build(db)
    (gen,) = report["groups"]["default"]["generations"]
    current = _current(db)
    specs = indexbackend.parse_manifest(current.manifest)
    segments = Path(specs[0].path).parent
    assert gen["watermark"] == current.watermark == 3
    assert (gen["files"], gen["segments"]) == (3, len(specs))
    assert gen["bytes"] == sum(os.path.getsize(s.path) for s in specs)
    assert 0 <= gen["age_seconds"] < 60 and gen["current"]
    group = report["groups"]["default"]
    assert group["health"] == {
        "last_scrub": None,
        "never_scrubbed": len(specs),
        "fast_copies": len(specs),
    }
    assert group["tail"] == {"files": 2, "bytes": 6 * 7 + 6 * 8}
    assert group["retired"] == 1
    assert group["added"] == {"files": 5, "bytes": 3 * 240 + 6 * 7 + 6 * 8}
    assert 0 <= report["added_seconds"] < 60

    def du(*dirs):
        out = subprocess.run(
            ["du", "-cb", "--apparent-size", *map(str, dirs)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        return int(out.splitlines()[-1].split()[0])

    with db.session() as session:
        pg = session.execute(
            text("SELECT pg_database_size(current_database())")
        ).scalar_one()
    disk = report["disk"]
    assert disk["index"] == du(*segments.iterdir())
    assert disk["fast_copies"] == du(*fast.iterdir())
    packs = [
        *(store / "packs").glob("*.pack"),
        *(other / "packs").glob("*.pack"),
    ]
    assert len(packs) == 2 and disk["sample_store"] == du(*packs)
    assert disk["stores_not_counted"] == [str(tmp_path / "legacy")]
    assert abs(disk["postgres"] - pg) < 1 << 20
    assert report["overdue_segments"] == 0


def test_corpus_finds_every_store_and_ends_on_odd_paths(ursadb_env):
    corpus = importlib.import_module(f"{_pkg}.corpus")
    name = "0" * 64 + "-0123456789abcdef.zst"
    paths = [
        # Half migrated: <xx> directories sort before the packs.
        f"/s/ab/{name}",
        f"/s/cd/{name}",
        f"/s/packs/00000001.pack/0+10/{name}",
        f"/t/packs/00000001.pack/0+10/{name}",
        # Not <store>/<xx>/<name>.
        f"/ab/{name}",
        f"/{name}",
    ]
    with Session(ursadb_env.db.engine) as session:
        for path in paths:
            session.add(
                CatalogFile(agent_group="default", path=path, source="/in/x")
            )
        session.commit()
        packs, legacy = corpus._stores(session)
    assert packs == {Path("/s/packs"), Path("/t/packs")}
    assert legacy == {Path("/s"), Path("/")}
