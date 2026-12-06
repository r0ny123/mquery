"""Tests for IndexBackend (`ursadb_v6` and `s2`), generations, pins,
delta segments, tail scan, and soundness rules.

Unit tests in the first half run without Postgres. The Postgres-backed
tests in the second half use the throwaway Postgres fixture in
conftest.py (or MQUERY_TEST_DATABASE_URL).
"""

import base64
import importlib
import json
import sys
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlmodel import SQLModel, select

_src = Path(__file__).resolve().parents[1]
if str(_src.parent) not in sys.path:
    sys.path.insert(0, str(_src.parent))
_pkg = _src.name

app = importlib.import_module(f"{_pkg}.app")
config = importlib.import_module(f"{_pkg}.config")
dbmodule = importlib.import_module(f"{_pkg}.db")
indexbackend = importlib.import_module(f"{_pkg}.lib.indexbackend")
metadata = importlib.import_module(f"{_pkg}.metadata")
scanworker = importlib.import_module(f"{_pkg}.scanworker")
tasks = importlib.import_module(f"{_pkg}.tasks")
yarax = importlib.import_module(f"{_pkg}.lib.yarax")

JobStatus = importlib.import_module(f"{_pkg}.models.job").JobStatus
YaraxJob = importlib.import_module(f"{_pkg}.models.yarax").YaraxJob
CatalogFile = importlib.import_module(f"{_pkg}.models.generation").CatalogFile
IndexGeneration = importlib.import_module(
    f"{_pkg}.models.generation"
).IndexGeneration
QueryRequestSchema = importlib.import_module(
    f"{_pkg}.schema"
).QueryRequestSchema

# Golden stage-2 v1 segment from s2core: catalog ids 1000..1003 hold
# "hello stage two", UTF-16LE "wide text", "abc", and an empty file.
GOLDEN_V1_ZLIB_B64 = (
    "eNrNWFtME0EUndltoQUClWCLglABFQsiYAWMr6KiIZpoxH6pJPURMJoQQyOIPxgf/Gnim6"
    "qJSdXgG1+Jjxg1+qEJSAwa9Ydo5INH+ECRH0Fc2LO204Xy2K3lbiZnd/bO7pk7M3fuXPvG"
    "ouyigjWEEh2JIoRoiCh9RvJPHM5VuW24zwFSoaQm5dVto+LzswgROaH0XN1WloB6VBNeKF"
    "ktFSWJkeLzJvxoELpP3DpggX4e9LVCyT7Vv688Wnx+yYsYIhTT9riFH8DPDP1QocxfwrVY"
    "UX/JQ59cat5SxVGfiwxd3vfE5476vQa1uFG+MPSWeFmMEiehlCgUxR8gnrHyMNspMNN4va"
    "HE/ILn9TpGaYegFCZrFqF6Fz1dpX47PdJbF/Am8DnwPfA7MJJhTjSUVpPgykV0xcAwcwjM"
    "opmaslD1rOxfqslINsnFDCoExjAMzVq1GdrG3aITzIzsOAvMbEEe5yNwaLEsM2HtTGdrdJ"
    "TGMzUVwlw4rHhMlUkiPEUWcCUwgZ2jEYGbo2Mdvy4Nu1Go76M8m+b4pEYrYhLDbI+qNpvY"
    "LJ8ZImKKzDsGe9U8BbPZrKeJojSVqSkngZ55o4+5PVTEEqCFnYG8coZKV7G0uaczzEro/9"
    "pZRp6fbjDLmHR+e6lexEw2ClJlN1bWt09gls3aTB98m+1FyGiddNFWeLjneOIt/CjtzCTL"
    "HE04AzHzBjUWixTb/QLewUc3I37pB54FMTvczwCwFnvJAvjHRuB++J44rKeHwPWYK+3AQx"
    "ihGbDHlXB5nE1JpTb4nmH4w8tk2M9dPq3hGTTB9/NW6jk8ByY+n6iHeQcG7CnTqVNzNCdm"
    "vVJMsDDVR1Op9Tje/4rw52XEKJgzExV9lnTGXg3LfAVWSadC8L3AD+dTBk88nJfXHazRGI"
    "yFOiYVISwqrV6eZohklJxPk3n9a4W9OqjSmErWkSLVRcC1Pu9F6tsti3m9UZZYiZXnY+Jl"
    "RkiQnR/MsnXuc8YQalJkeZ3ZzM/KNItC9BZZUJ0uS0tkyFhnysLJbFnqgg0FdgmtcgLg0G"
    "34YsHQvQ1pIjaAryYvfVJNkoSgYhowDbgMuAEo5UCdwKPAc8AbUo4U2AT8BvwJ1GIdmLix"
    "BSGBlmLgXPCZC0JtwMS7H1/VWBuL9r+tu+aeQpJbLQ1uU3dG9/0il2nW9eJj7dD7Y/1s3a"
    "1N0365VzzPVd/bxy/viylx93aVNlDHgi1nmjug96TS+Pw4berIz7e1bL2dlFzPO9xnTFUX"
    "HhgGHD/I1Fud0Pte/3rFub74GNfvnje1ZY9T5tzOb91x/uS6y6dr4yo3PrJH+SwxXzvakf"
    "P+C8vRrFk="
)
GOLDEN_FILES = {
    1000: b"hello stage two",
    1001: "wide text".encode("utf-16-le"),
    1002: b"abc",
    1003: b"",
}


def write_golden_segment(path: Path) -> Path:
    path.write_bytes(zlib.decompress(base64.b64decode(GOLDEN_V1_ZLIB_B64)))
    return path


def _reset_pg(engine) -> None:
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
        conn.execute(
            text(
                "CREATE TYPE jobstatus AS ENUM ('done', 'new', "
                "'cancelled', 'processing', 'incomplete')"
            )
        )


# ---- Non-Postgres unit tests ------------------------------------------------


def test_index_backend_config_selector(monkeypatch):
    config.app_config.mquery.clear_cache()
    try:
        monkeypatch.delenv("MQUERY_INDEX_BACKEND", raising=False)
        assert config.app_config.mquery.index_backend == "ursadb_v6"

        config.app_config.mquery.clear_cache()
        monkeypatch.setenv("MQUERY_INDEX_BACKEND", "s2")
        assert config.app_config.mquery.index_backend == "s2"

        config.app_config.mquery.clear_cache()
        monkeypatch.setenv("MQUERY_INDEX_BACKEND", "invalid_backend")
        with pytest.raises(ValueError, match="Unknown index backend"):
            _ = config.app_config.mquery.index_backend
    finally:
        config.app_config.mquery.clear_cache()


def test_get_backend_dispatch(monkeypatch):
    config.app_config.mquery.clear_cache()
    try:
        monkeypatch.delenv("MQUERY_INDEX_BACKEND", raising=False)
        assert isinstance(
            indexbackend.get_backend(), indexbackend.UrsaDbV6Backend
        )

        config.app_config.mquery.clear_cache()
        monkeypatch.setenv("MQUERY_INDEX_BACKEND", "s2")
        assert isinstance(indexbackend.get_backend(), indexbackend.S2Backend)
    finally:
        config.app_config.mquery.clear_cache()


def test_manifest_v1_roundtrip_and_validation():
    base = [indexbackend.SegmentSpec("/tmp/base.s2seg", "a" * 64)]
    delta = [indexbackend.SegmentSpec("/tmp/delta.s2seg", "b" * 64)]
    raw = indexbackend.make_manifest(42, base, delta)
    parsed = indexbackend.parse_manifest(raw, expected_watermark=42)
    assert parsed.version == 1
    assert parsed.watermark == 42
    assert parsed.base_segments == tuple(base)
    assert parsed.delta_segments == tuple(delta)
    assert parsed.all_segments == tuple(base + delta)

    alias = indexbackend.parse_manifest(
        {
            "version": 1,
            "watermark": 5,
            "segments": [{"path": "/tmp/s.s2seg", "sha256": "c" * 64}],
        }
    )
    assert alias.base_segments[0].path == "/tmp/s.s2seg"
    assert alias.delta_segments == ()

    bad_manifests = [
        "not-a-dict",
        {"version": 2, "watermark": 0, "base_segments": []},
        {"version": True, "watermark": 0, "base_segments": []},
        {"version": 1, "watermark": -1, "base_segments": []},
        {"version": 1, "watermark": True, "base_segments": []},
        {"version": 1, "watermark": 0},
        {
            "version": 1,
            "watermark": 0,
            "base_segments": [{"path": "", "sha256": "a" * 64}],
        },
        {
            "version": 1,
            "watermark": 0,
            "base_segments": [{"path": "/x", "sha256": "bad"}],
        },
    ]
    for bad in bad_manifests:
        with pytest.raises(indexbackend.BackendError):
            indexbackend.parse_manifest(bad)

    with pytest.raises(indexbackend.BackendError, match="disagrees"):
        indexbackend.parse_manifest(raw, expected_watermark=99)


def test_resolve_s2_ir():
    Job = importlib.import_module(f"{_pkg}.models.job").Job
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
        taints=[],
        datasets_left=0,
        total_datasets=0,
        agents_left=0,
        ursadb_query="{616263}",
    )
    yx = YaraxJob(job_id=1, translation={"combined_ir": {"lit": "616263"}})
    assert json.loads(indexbackend.resolve_s2_ir(job, yx)) == {"lit": "616263"}

    # Missing or None IR falls back to full scan ("all"), never short.
    assert indexbackend.resolve_s2_ir(job, None) == '"all"'
    assert (
        indexbackend.resolve_s2_ir(job, YaraxJob(job_id=1, translation={}))
        == '"all"'
    )

    job_all = Job(
        **{
            **job.dict(),
            "ursadb_query": "{}",
        }
    )
    assert indexbackend.resolve_s2_ir(job_all, yx) == '"all"'


def test_open_verified_segment_errors(tmp_path):
    missing = indexbackend.SegmentSpec(
        str(tmp_path / "missing.s2seg"), "0" * 64
    )
    with pytest.raises(indexbackend.BackendError, match="Cannot stat segment"):
        indexbackend.open_verified_segment(missing)

    bad = tmp_path / "bad.s2seg"
    bad.write_bytes(b"not a segment")
    with pytest.raises(indexbackend.BackendError, match="sha256 mismatch"):
        indexbackend.open_verified_segment(
            indexbackend.SegmentSpec(str(bad), "f" * 64)
        )


def test_open_verified_segment_real_s2py(tmp_path):
    s2py = pytest.importorskip("s2py")
    seg_path = write_golden_segment(tmp_path / "v1.s2seg")
    digest = indexbackend.file_sha256(seg_path)
    spec = indexbackend.SegmentSpec(str(seg_path), digest)

    seg = indexbackend.open_verified_segment(spec)
    assert seg.file_count == 4
    assert s2py.select([seg], '{"lit":"68656c6c"}') == ([1000], True)

    # Corrupting a byte on disk invalidates the stat cache & fails sha256.
    data = bytearray(seg_path.read_bytes())
    data[64] ^= 0xFF
    seg_path.write_bytes(bytes(data))
    with pytest.raises(indexbackend.BackendError, match="sha256 mismatch"):
        indexbackend.open_verified_segment(spec)

    # Even if manifest sha256 matches the corrupted file, s2py verification fails.
    corrupt_spec = indexbackend.SegmentSpec(
        str(seg_path), indexbackend.file_sha256(seg_path)
    )
    with pytest.raises(indexbackend.BackendError, match="failed verification"):
        indexbackend.open_verified_segment(corrupt_spec)


# ---- Postgres-backed tests --------------------------------------------------


@pytest.fixture
def s2_hunt(database_url, monkeypatch, tmp_path):
    db = dbmodule.Database()
    db.engine = create_engine(database_url, pool_size=20)
    _reset_pg(db.engine)
    SQLModel.metadata.create_all(db.engine)
    monkeypatch.setattr(app, "db", db)
    config.app_config.mquery.clear_cache()
    monkeypatch.setenv("MQUERY_INDEX_BACKEND", "s2")
    monkeypatch.setenv("MQUERY_BACKEND", "s2://local")
    monkeypatch.setattr(metadata, "FINE_SLACK_NS", 0)
    monkeypatch.setattr(tasks, "Database", lambda *args: db)

    def plugins(manager, *args):
        manager.active_plugins = []
        manager.plugin_classes = []

    monkeypatch.setattr(tasks.PluginManager, "__init__", plugins)

    def inline(job, files, records, next_file):
        state = scanworker.ProcessState(db)
        return scanworker.settle(
            scanworker.scan_batch(state, job, files, records)
        )

    monkeypatch.setattr(scanworker, "run", inline)

    db.register_active_agent("default", "s2://local", {}, [])
    db.set_config_key("Mquery", "query_allow_slow", "true")

    state = SimpleNamespace(db=db, tmp_path=tmp_path)

    def add_files(specs):
        entries = []
        for name, content, taints in specs:
            p = tmp_path / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
            entries.append((str(p), taints, None, len(content)))
        return db.register_catalog_files("default", entries), [
            e[0] for e in entries
        ]

    def submit(raw_yara, taints=None, force_slow=True):
        data = QueryRequestSchema(
            method="query",
            raw_yara=raw_yara,
            taints=taints,
            force_slow_queries=force_slow,
        )
        return app.query(data, app.User(None)).query_hash

    def drain():
        while True:
            claim = db.lease("default")
            if claim is None:
                break
            try:
                tasks.run_claim(db, "default", claim)
            except (RuntimeError, OSError):
                pass

    def matched_files(job_id):
        return {
            m["file"] for m in db.get_job_matches(job_id, limit=1000).matches
        }

    state.add_files = add_files
    state.submit = submit
    state.drain = drain
    state.matched_files = matched_files
    yield state
    config.app_config.mquery.clear_cache()
    db.engine.dispose()


def _install_fake_s2py(monkeypatch, selector):
    fake = SimpleNamespace(
        open=lambda path: SimpleNamespace(path=str(path), verify=lambda: None),
        select=selector,
    )
    monkeypatch.setattr(indexbackend, "_load_s2py", lambda: fake)
    monkeypatch.setattr(
        indexbackend,
        "open_verified_segment",
        lambda spec: SimpleNamespace(
            path=spec.path, sha256=spec.sha256, verify=lambda: None
        ),
    )


def test_s2_job_pinned_to_N_finishes_on_N_after_N_plus_1_published(
    s2_hunt, monkeypatch, tmp_path
):
    ids_n, paths_n = s2_hunt.add_files(
        [
            ("n_base_hit.bin", b"MARKER_ONE base", []),
            ("n_delta_hit.bin", b"MARKER_ONE delta", []),
            ("n_tail_hit.bin", b"MARKER_ONE tail", []),
            ("n_decoy.bin", b"nothing here", []),
        ]
    )
    seg_base = tmp_path / "gen1_base.s2seg"
    seg_delta = tmp_path / "gen1_delta.s2seg"
    seg_base.write_bytes(b"seg-base")
    seg_delta.write_bytes(b"seg-delta")
    gen1 = s2_hunt.db.publish_generation(
        "default", ids_n[1], [seg_base], [seg_delta]
    )

    seen_segments = []

    def fake_select(segments, ir, deadline_ms=None):
        seen_segments.append(([s.path for s in segments], json.loads(ir)))
        if str(seg_base) in [s.path for s in segments]:
            if len(segments) == 2:
                return ([ids_n[0], ids_n[1]], True)
        # Generation 2 includes the new base/delta segments.
        return ([ids_n[0], ids_n[1], ids_n[2], ids_n2[0]], True)

    _install_fake_s2py(monkeypatch, fake_select)

    rule = 'rule r { strings: $a = "MARKER_ONE" condition: $a }'
    job_n = s2_hunt.submit(rule)

    # Publish generation N+1 with new files AFTER job_n was submitted/pinned.
    ids_n2, paths_n2 = s2_hunt.add_files(
        [("n2_hit.bin", b"MARKER_ONE gen2", [])]
    )
    seg_n2 = tmp_path / "gen2.s2seg"
    seg_n2.write_bytes(b"seg-gen2")
    gen2 = s2_hunt.db.publish_generation(
        "default", ids_n2[0], [seg_base, seg_delta, seg_n2]
    )
    assert gen2.generation == gen1.generation + 1

    job_n2 = s2_hunt.submit(rule)

    s2_hunt.drain()

    j1 = s2_hunt.db.get_job(job_n)
    j2 = s2_hunt.db.get_job(job_n2)
    assert j1.status == JobStatus.done
    assert j2.status == JobStatus.done
    # Pinned job N scanned N's base + delta + tail (<= ids_n[3]), never gen2!
    assert s2_hunt.matched_files(job_n) == set(paths_n[:3])
    assert s2_hunt.matched_files(job_n2) == set(paths_n[:3] + paths_n2)
    assert seen_segments[0][0] == [str(seg_base), str(seg_delta)]
    assert seen_segments[1][0] == [str(seg_base), str(seg_delta), str(seg_n2)]


def test_s2_pinned_job_retry_stays_on_N_after_N_plus_1(
    s2_hunt, monkeypatch, tmp_path
):
    ids_1, paths_1 = s2_hunt.add_files([("a.bin", b"RETRY_HIT", [])])
    seg1 = tmp_path / "g1.s2seg"
    seg1.write_bytes(b"g1")
    s2_hunt.db.publish_generation("default", ids_1[0], [seg1])

    calls = [0]

    def flaky_select(segments, ir, deadline_ms=None):
        calls[0] += 1
        if calls[0] == 1:
            return ([], False)  # Attempt 1 fails with deadline incomplete.
        assert [s.path for s in segments] == [str(seg1)]
        return ([ids_1[0]], True)

    _install_fake_s2py(monkeypatch, flaky_select)
    job_id = s2_hunt.submit(
        'rule r { strings: $a = "RETRY_HIT" condition: $a }'
    )
    s2_hunt.drain()

    mid = s2_hunt.db.get_job(job_id)
    assert mid.status == JobStatus.incomplete
    assert mid.retry_at is not None

    # Publish N+1 with an additional matching file before the retry fires.
    ids_2, _ = s2_hunt.add_files([("b.bin", b"RETRY_HIT", [])])
    seg2 = tmp_path / "g2.s2seg"
    seg2.write_bytes(b"g2")
    s2_hunt.db.publish_generation("default", ids_2[0], [seg1, seg2])

    s2_hunt.db.watch_searches(mid.retry_at)
    s2_hunt.drain()

    done = s2_hunt.db.get_job(job_id)
    assert done.status == JobStatus.done
    assert done.attempt_no == 2
    assert s2_hunt.matched_files(job_id) == {paths_1[0]}


def test_s2_delta_segments_and_tail_scan_direct(
    s2_hunt, monkeypatch, tmp_path
):
    ids, paths = s2_hunt.add_files(
        [
            ("base.bin", b"ALPHA_HIT 1", []),
            ("delta.bin", b"ALPHA_HIT 2", []),
            ("tail_hit.bin", b"ALPHA_HIT 3", []),
            ("tail_miss.bin", b"decoy", []),
        ]
    )
    seg_base = tmp_path / "base.s2seg"
    seg_delta = tmp_path / "delta.s2seg"
    seg_base.write_bytes(b"b")
    seg_delta.write_bytes(b"d")
    # Watermark covers ids[0] (base) and ids[1] (delta). ids[2..] are tail.
    s2_hunt.db.publish_generation("default", ids[1], [seg_base], [seg_delta])

    _install_fake_s2py(
        monkeypatch,
        lambda segments, ir, deadline_ms=None: ([ids[0], ids[1]], True),
    )
    job_id = s2_hunt.submit(
        'rule r { strings: $a = "ALPHA_HIT" condition: $a }'
    )
    s2_hunt.drain()

    job = s2_hunt.db.get_job(job_id)
    assert job.status == JobStatus.done
    # Tail files (ids[2], ids[3]) were scanned directly: tail_hit matched,
    # tail_miss did not match, total_files == 4.
    assert job.total_files == 4
    assert s2_hunt.matched_files(job_id) == set(paths[:3])


@pytest.mark.parametrize(
    "mode",
    ["deadline", "error", "missing_catalog", "bad_sha256"],
)
def test_s2_soundness_failures_mark_incomplete(
    s2_hunt, monkeypatch, tmp_path, mode
):
    ids, _ = s2_hunt.add_files([("sample.bin", b"SOUND_HIT", [])])
    seg = tmp_path / "seg.s2seg"
    seg.write_bytes(b"valid")
    s2_hunt.db.publish_generation("default", ids[0], [seg])

    if mode == "bad_sha256":
        seg.write_bytes(b"tampered")
    elif mode == "deadline":
        _install_fake_s2py(monkeypatch, lambda *a: ([], False))
    elif mode == "error":

        def boom(*a):
            raise ValueError("unsupported IR")

        _install_fake_s2py(monkeypatch, boom)
    elif mode == "missing_catalog":
        _install_fake_s2py(monkeypatch, lambda *a: ([999999], True))

    job_id = s2_hunt.submit(
        'rule r { strings: $a = "SOUND_HIT" condition: $a }'
    )
    s2_hunt.drain()
    job = s2_hunt.db.get_job(job_id)
    assert job.status == JobStatus.incomplete
    assert job.finished is None or job.error


def test_s2_soundness_missing_ir_falls_back_to_full_scan(
    s2_hunt, monkeypatch, tmp_path
):
    ids, paths = s2_hunt.add_files(
        [("a.bin", b"FALLBACK_HIT", []), ("b.bin", b"nope", [])]
    )
    seg = tmp_path / "seg.s2seg"
    seg.write_bytes(b"s")
    s2_hunt.db.publish_generation("default", ids[-1], [seg])

    seen_ir = []

    def check_ir(segments, ir, deadline_ms=None):
        seen_ir.append(json.loads(ir))
        return (ids, True)

    _install_fake_s2py(monkeypatch, check_ir)
    job_id = s2_hunt.submit(
        'rule r { strings: $a = "FALLBACK_HIT" condition: $a }'
    )
    with s2_hunt.db.session() as session:
        job = s2_hunt.db.get_job(job_id)
        yx = session.exec(
            select(YaraxJob).where(YaraxJob.job_id == job.internal_id)
        ).one()
        yx.translation = {"combined": "{46414c4c}", "rules": []}
        session.add(yx)
        session.commit()

    s2_hunt.drain()
    assert seen_ir == ["all"]
    assert s2_hunt.db.get_job(job_id).status == JobStatus.done
    assert s2_hunt.matched_files(job_id) == {paths[0]}


def test_s2_taints_filtering(s2_hunt, monkeypatch, tmp_path):
    ids, paths = s2_hunt.add_files(
        [
            ("t1.bin", b"TAINT_HIT", ["t1"]),
            ("t2.bin", b"TAINT_HIT", ["t2"]),
            ("t12.bin", b"TAINT_HIT", ["t1", "t2"]),
            ("pilot.bin", b"TAINT_HIT", ["t1", "mquery-pilot"]),
            ("tail_t1.bin", b"TAINT_HIT", ["t1"]),
            ("tail_t2.bin", b"TAINT_HIT", ["t2"]),
        ]
    )
    seg = tmp_path / "seg.s2seg"
    seg.write_bytes(b"t")
    s2_hunt.db.publish_generation("default", ids[3], [seg])
    _install_fake_s2py(monkeypatch, lambda *a: (ids[:4], True))

    job_id = s2_hunt.submit(
        'rule r { strings: $a = "TAINT_HIT" condition: $a }',
        taints=["t1"],
    )
    s2_hunt.drain()
    assert s2_hunt.db.get_job(job_id).status == JobStatus.done
    assert s2_hunt.matched_files(job_id) == {paths[0], paths[2], paths[4]}


def test_s2_real_s2py_end_to_end(s2_hunt, tmp_path):
    pytest.importorskip("s2py")
    seg_path = write_golden_segment(tmp_path / "golden.s2seg")
    # Insert catalog rows matching golden catalog ids 1000..1003, plus tail 1004.
    now = 1
    with s2_hunt.db.session() as session:
        for cid, data in GOLDEN_FILES.items():
            p = tmp_path / f"f{cid}.bin"
            p.write_bytes(data)
            session.add(
                CatalogFile(
                    id=cid,
                    agent_group="default",
                    path=str(p),
                    taints=[],
                    created_at=now,
                )
            )
        tail = tmp_path / "f1004.bin"
        tail.write_bytes(b"hello from tail")
        session.add(
            CatalogFile(
                id=1004,
                agent_group="default",
                path=str(tail),
                taints=[],
                created_at=now,
            )
        )
        session.commit()
    s2_hunt.db.publish_generation("default", 1003, [seg_path])

    job_n = s2_hunt.submit('rule r { strings: $a = "hello" condition: $a }')

    # Publish generation N+1 before running the pinned job.
    with s2_hunt.db.session() as session:
        after = tmp_path / "f1005.bin"
        after.write_bytes(b"hello from gen2")
        session.add(
            CatalogFile(
                id=1005,
                agent_group="default",
                path=str(after),
                taints=[],
                created_at=now,
            )
        )
        session.commit()
    s2_hunt.db.publish_generation("default", 1005, [seg_path])

    s2_hunt.drain()
    job = s2_hunt.db.get_job(job_n)
    assert job.status == JobStatus.done
    # Golden id 1000 ("hello stage two") from segment + tail id 1004
    # ("hello from tail"), excluding id 1005 from N+1.
    assert s2_hunt.matched_files(job_n) == {
        str(tmp_path / "f1000.bin"),
        str(tail),
    }
