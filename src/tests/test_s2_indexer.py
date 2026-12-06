"""Tests for the stage-2 indexer: batch indexing, tiered compaction,
resumability across SIGKILL, rollback, pin-aware GC, and the inventory
invariant.

Unit tests run standalone with the real `s2` CLI and `s2py` binding.
Database tests and drills run against Postgres when
`MQUERY_TEST_DATABASE_URL` is set (or a local throwaway server can start)
and skip cleanly otherwise.
"""

import errno
import importlib
import os
import signal
import subprocess
import sys
import time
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
conftest = importlib.import_module(f"{_pkg}.tests.conftest")
dbmodule = importlib.import_module(f"{_pkg}.db")
indexbackend = importlib.import_module(f"{_pkg}.lib.indexbackend")
metadata = importlib.import_module(f"{_pkg}.metadata")
s2indexer = importlib.import_module(f"{_pkg}.s2indexer")
scanworker = importlib.import_module(f"{_pkg}.scanworker")
tasks = importlib.import_module(f"{_pkg}.tasks")

IndexGeneration = importlib.import_module(
    f"{_pkg}.models.generation"
).IndexGeneration
Job = importlib.import_module(f"{_pkg}.models.job").Job
JobStatus = importlib.import_module(f"{_pkg}.models.job").JobStatus
JobAgent = importlib.import_module(f"{_pkg}.models.jobagent").JobAgent
QueryRequestSchema = importlib.import_module(
    f"{_pkg}.schema"
).QueryRequestSchema
BackendError = indexbackend.BackendError


def _find_s2() -> str:
    try:
        return s2indexer.resolve_s2_bin()
    except FileNotFoundError:
        pytest.skip("s2 CLI binary not found")
        raise


def _find_malpedia() -> Path:
    candidates = []
    if os.environ.get("MQUERY_MALPEDIA_DIR"):
        candidates.append(Path(os.environ["MQUERY_MALPEDIA_DIR"]))
    candidates.extend(
        [Path("/data/malpedia"), Path("/home/user/equiv/malpedia")]
    )
    for root in candidates:
        if root.is_dir():
            return root
    pytest.skip("Malpedia corpus directory not present")
    raise AssertionError("unreachable")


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
def s2_env(pg_database_url, monkeypatch, tmp_path):
    s2_bin = _find_s2()
    pytest.importorskip("s2py")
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
    monkeypatch.setenv("MQUERY_INDEX_BACKEND", "s2")
    monkeypatch.setenv("MQUERY_BACKEND", "s2://local")
    monkeypatch.setenv("MQUERY_S2_BIN", s2_bin)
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

    data_dir = tmp_path / "s2data"
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()

    def add_files(specs, group="default"):
        entries = []
        for name, content in specs:
            p = corpus_dir / name
            p.write_bytes(content)
            entries.append((str(p), []))
        ids = db.register_catalog_files(group, entries)
        return ids, [path for path, _ in entries]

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

    yield SimpleNamespace(
        db=db,
        db_url=pg_database_url,
        s2_bin=s2_bin,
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


def test_group_dirs_and_resolve_s2_bin(tmp_path, monkeypatch):
    s2_bin = _find_s2()
    assert Path(s2_bin).is_file()
    seg_dir, stg_dir = s2indexer.group_dirs(tmp_path, "grp/1")
    assert seg_dir.is_dir() and stg_dir.is_dir()
    assert seg_dir.parent == stg_dir.parent
    assert "grp%2F1" in str(seg_dir)
    with pytest.raises(ValueError):
        s2indexer.group_dirs(tmp_path, "")
    monkeypatch.setenv("MQUERY_S2_BIN", s2_bin)
    assert s2indexer.resolve_s2_bin() == s2_bin


def test_write_manifest_and_rejects_bad_paths(tmp_path):
    manifest = tmp_path / "m.manifest"
    s2indexer._write_manifest(manifest, [(1, "/tmp/a"), (2, "/tmp/b")])
    assert manifest.read_text() == "1\t/tmp/a\n2\t/tmp/b\n"
    assert not manifest.with_suffix(".manifest.tmp").exists()
    for bad in ("/tmp/a\nb", "/tmp/a\rb", "/tmp/a\x00b", "/tmp/\udcff"):
        with pytest.raises(BackendError):
            s2indexer._write_manifest(manifest, [(1, bad)])


def test_s2_build_and_compact_resumable_after_sigkill(tmp_path):
    s2_bin = _find_s2()
    s2py = pytest.importorskip("s2py")
    files = []
    # Write enough unique 4-grams so `--run-mib 1` spills runs during shingle.
    payload = os.urandom(96 * 1024)
    for idx in range(24):
        p = tmp_path / f"f{idx}"
        p.write_bytes(payload + f"TOKEN_{idx:04d}".encode())
        files.append((idx + 1, str(p)))

    staging = tmp_path / "staging"
    staging.mkdir()
    manifest = staging / "delta-0-24.manifest"
    s2indexer._write_manifest(manifest, files)

    staged = staging / "delta-0-24.s2seg"
    scratch = staging / "s2-build-delta-0-24.s2seg"
    proc = subprocess.Popen(
        [
            s2_bin,
            "build",
            str(staged),
            str(manifest),
            "--scratch",
            str(staging),
            "--run-mib",
            "1",
            "--workers",
            "1",
        ]
    )
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not scratch.exists():
        if proc.poll() is not None:
            break
        time.sleep(0.005)
    if proc.poll() is None:
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait()

    # Resume (or finish) via s2 build; staged segment matches an
    # uninterrupted build.
    s2indexer._run_s2(
        [
            s2_bin,
            "build",
            str(staged),
            str(manifest),
            "--scratch",
            str(staging),
            "--run-mib",
            "1",
            "--workers",
            "1",
        ]
    )
    assert not scratch.exists()
    assert staged.is_file()
    # A second check after s2 finished reuses the staged segment without
    # re-running s2 build (which would return EEXIST).
    assert s2indexer._staged_matches(staged, scratch, list(range(1, 25)))

    clean_seg = tmp_path / "clean.s2seg"
    s2indexer._run_s2(
        [
            s2_bin,
            "build",
            str(clean_seg),
            str(manifest),
            "--scratch",
            str(staging),
            "--run-mib",
            "1",
            "--workers",
            "1",
        ]
    )
    assert staged.read_bytes() == clean_seg.read_bytes()

    # Also check compaction resumption after interrupted scratch dir.
    seg_a = tmp_path / "a.s2seg"
    seg_b = tmp_path / "b.s2seg"
    ma = staging / "a.manifest"
    mb = staging / "b.manifest"
    s2indexer._write_manifest(ma, files[:12])
    s2indexer._write_manifest(mb, files[12:])
    s2indexer._run_s2([s2_bin, "build", str(seg_a), str(ma)])
    s2indexer._run_s2([s2_bin, "build", str(seg_b), str(mb)])

    compacted = staging / "compact.s2seg"
    compact_scratch = staging / "s2-compact-compact.s2seg"
    compact_scratch.mkdir()
    s2indexer._run_s2(
        [
            s2_bin,
            "compact",
            str(compacted),
            str(seg_a),
            str(seg_b),
            "--scratch",
            str(staging),
        ]
    )
    assert not compact_scratch.exists()
    assert s2py.select([str(compacted)], '"all"') == (list(range(1, 25)), True)


def test_publish_generation_prelock_and_chmod_guards(monkeypatch, tmp_path):
    s2_bin = _find_s2()
    s2py = pytest.importorskip("s2py")
    sample = tmp_path / "sample"
    sample.write_bytes(b"hello world")
    manifest = tmp_path / "m.manifest"
    manifest.write_text(f"1\t{sample}\n")
    seg = tmp_path / "seg.s2seg"
    s2indexer._run_s2([s2_bin, "build", str(seg), str(manifest)])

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
    real_select = s2py.select

    def tracking_select(*args, **kwargs):
        events.append("select")
        return real_select(*args, **kwargs)

    monkeypatch.setattr(s2py, "select", tracking_select)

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

    # OSError from chmod (e.g. EROFS) is wrapped as BackendError.
    real_chmod(seg, 0o600)

    def erofs_chmod(path, mode, **kwargs):
        raise OSError(errno.EROFS, "Read-only file system")

    monkeypatch.setattr(dbmodule.os, "chmod", erofs_chmod)
    with pytest.raises(BackendError, match="read-only"):
        db.publish_generation("default", 1, [seg])


# --- Postgres + real s2/s2py tests and drills ---


def test_publish_merge_compare_and_file_count(s2_env, tmp_path):
    ids, _ = s2_env.add_files(
        [("f1", b"alpha"), ("f2", b"beta"), ("f3", b"gamma")]
    )
    (foreign,) = s2_env.db.register_catalog_files(
        "other", [(str(s2_env.corpus_dir / "f1"), [])]
    )
    manifest = tmp_path / "m.manifest"
    manifest.write_text(
        f"{ids[0]}\t{s2_env.corpus_dir / 'f1'}\n"
        f"{ids[2]}\t{s2_env.corpus_dir / 'f3'}\n"
    )
    bad_seg = tmp_path / "gap.s2seg"
    s2indexer._run_s2([s2_env.s2_bin, "build", str(bad_seg), str(manifest)])
    with pytest.raises(BackendError, match=f"at id {ids[1]}"):
        s2_env.db.publish_generation("default", ids[2], [bad_seg])

    foreign_m = tmp_path / "foreign.manifest"
    foreign_m.write_text(
        f"{ids[0]}\t{s2_env.corpus_dir / 'f1'}\n"
        f"{ids[1]}\t{s2_env.corpus_dir / 'f2'}\n"
        f"{foreign}\t{s2_env.corpus_dir / 'f1'}\n"
    )
    foreign_seg = tmp_path / "foreign.s2seg"
    s2indexer._run_s2(
        [s2_env.s2_bin, "build", str(foreign_seg), str(foreign_m)]
    )
    with pytest.raises(BackendError, match=f"at id {foreign}"):
        s2_env.db.publish_generation("default", ids[1], [foreign_seg])

    s2indexer.drain(
        s2_env.db,
        "default",
        data_dir=s2_env.data_dir,
        s2_bin=s2_env.s2_bin,
        batch_size=3,
    )
    assert s2_env.db.generation_files() == {"default:gen:1": 3}
    with s2_env.db.session() as session:
        gen = session.exec(
            select(IndexGeneration).where(IndexGeneration.current)
        ).one()
        assert gen.file_count == 3
    report = s2indexer.check_inventory(s2_env.db, "default")
    assert report["total_files"] == 3 and report["tail_files"] == 0


def test_tiered_compaction_and_inventory_invariant(s2_env):
    s2_env.add_files(
        [(f"s{i}", f"PAYLOAD_{i:03d}".encode()) for i in range(18)]
    )
    # batch_size=2, max_deltas=2 -> 9 batches trigger both Tier 1 and Tier 2.
    while s2indexer.step(
        s2_env.db,
        "default",
        data_dir=s2_env.data_dir,
        s2_bin=s2_env.s2_bin,
        batch_size=2,
        max_deltas=2,
        keep_generations=20,
    ):
        report = s2indexer.check_inventory(s2_env.db, "default")
        assert (
            report["segment_files"] + report["tail_files"]
            == report["total_files"]
        )

    with s2_env.db.session() as session:
        gens = session.exec(
            select(IndexGeneration)
            .where(IndexGeneration.agent_group == "default")
            .order_by(IndexGeneration.generation)
        ).all()
    assert any(
        len(g.manifest["base_segments"]) >= 2 for g in gens
    )  # Tier 1 ran
    current = gens[-1]
    assert current.current
    assert len(current.manifest["base_segments"]) == 1
    assert len(current.manifest["delta_segments"]) == 0
    assert current.file_count == 18


def test_malpedia_2000_live_ingest_and_isolation(s2_env, tmp_path):
    malpedia_root = _find_malpedia()
    all_files = sorted(p for p in malpedia_root.rglob("*") if p.is_file())[
        :2000
    ]
    if len(all_files) < 2000:
        pytest.skip(f"Need at least 2000 files in {malpedia_root}")

    first_batch = [(str(p), []) for p in all_files[:1200]]
    second_batch = [(str(p), []) for p in all_files[1200:]]
    s2_env.db.register_catalog_files("default", first_batch)

    # Index one batch so a current generation exists, then pin a search
    # before publishing the remaining batches + concurrent live ingest.
    s2indexer.step(
        s2_env.db,
        "default",
        data_dir=s2_env.data_dir,
        s2_bin=s2_env.s2_bin,
        batch_size=400,
        max_deltas=2,
    )
    s2indexer.check_inventory(s2_env.db, "default")

    rule = 'rule mz { strings: $a = "MZ" condition: $a }'
    pinned_job = s2_env.submit(rule)

    # Second process registers the remaining 800 files concurrently while
    # the indexer finishes indexing.
    ingest_script = (
        "import os, sys\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "db_mod = __import__(sys.argv[2] + '.db', fromlist=['Database'])\n"
        "db = db_mod.Database()\n"
        "paths = Path(sys.argv[3]).read_text().splitlines()\n"
        "for i in range(0, len(paths), 200):\n"
        "    db.register_catalog_files('default', [(p, []) for p in paths[i:i+200]])\n"
    )
    list_file = tmp_path / "ingest.txt"
    list_file.write_text("\n".join(p for p, _ in second_batch))
    env = dict(os.environ, DATABASE_URL=s2_env.db_url)
    ingestor = subprocess.Popen(
        [
            sys.executable,
            "-c",
            ingest_script,
            str(_src.parent),
            _pkg,
            str(list_file),
        ],
        env=env,
    )

    while (
        s2indexer.step(
            s2_env.db,
            "default",
            data_dir=s2_env.data_dir,
            s2_bin=s2_env.s2_bin,
            batch_size=400,
            max_deltas=2,
        )
        or ingestor.poll() is None
    ):
        s2indexer.check_inventory(s2_env.db, "default")

    assert ingestor.wait() == 0
    s2indexer.drain(
        s2_env.db,
        "default",
        data_dir=s2_env.data_dir,
        s2_bin=s2_env.s2_bin,
        batch_size=400,
        max_deltas=2,
    )
    report = s2indexer.check_inventory(s2_env.db, "default")
    assert report["total_files"] == 2000 and report["tail_files"] == 0

    # Pinned job runs AFTER newer generations published; it must still
    # scan only the 1200 files pinned when it was submitted.
    s2_env.drain_jobs()
    job_before = s2_env.db.get_job(pinned_job)
    assert job_before.status == JobStatus.done
    matches_before = s2_env.matched(pinned_job)
    assert matches_before.issubset({str(p) for p in all_files[:1200]})

    after_job = s2_env.submit(rule)
    s2_env.drain_jobs()
    job_after = s2_env.db.get_job(after_job)
    assert job_after.status == JobStatus.done
    assert matches_before.issubset(s2_env.matched(after_job))


def _run_indexer_subprocess_until_kill(
    db_url: str,
    data_dir: Path,
    s2_bin: str,
    *,
    batch_size: int,
    max_deltas: int,
    keep: int,
    kill_hook: str | None = None,
    watch_staging_prefix: str | None = None,
    run_mib: int | None = None,
) -> None:
    """Run one indexer step in a separate OS process group and SIGKILL it
    at the requested hook or as soon as `watch_staging_prefix` appears."""
    runner = (
        "import os, signal, sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "pkg = sys.argv[2]\n"
        "dbm = __import__(pkg + '.db', fromlist=['Database'])\n"
        "idx = __import__(pkg + '.s2indexer', fromlist=['drain'])\n"
        "kill_at = sys.argv[8] or None\n"
        "run_mib = int(sys.argv[9]) if sys.argv[9] else None\n"
        "def hook(stage):\n"
        "    if stage == kill_at:\n"
        "        os.killpg(0, signal.SIGKILL)\n"
        "idx.drain(\n"
        "    dbm.Database(),\n"
        "    'default',\n"
        "    data_dir=sys.argv[3],\n"
        "    s2_bin=sys.argv[4],\n"
        "    batch_size=int(sys.argv[5]),\n"
        "    max_deltas=int(sys.argv[6]),\n"
        "    keep_generations=int(sys.argv[7]),\n"
        "    run_mib=run_mib,\n"
        "    workers=1,\n"
        "    hook=hook,\n"
        ")\n"
    )
    env = dict(os.environ, DATABASE_URL=db_url)
    proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            runner,
            str(_src.parent),
            _pkg,
            str(data_dir),
            s2_bin,
            str(batch_size),
            str(max_deltas),
            str(keep),
            kill_hook or "",
            str(run_mib) if run_mib is not None else "",
        ],
        env=env,
        start_new_session=True,
    )
    if watch_staging_prefix is not None:
        staging = data_dir / "default" / "staging"
        deadline = time.monotonic() + 15
        killed = False
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            if staging.is_dir() and any(
                p.name.startswith(watch_staging_prefix)
                for p in staging.iterdir()
            ):
                os.killpg(proc.pid, signal.SIGKILL)
                killed = True
                break
            time.sleep(0.005)
        proc.wait()
        assert killed or proc.returncode != 0
    else:
        rc = proc.wait()
        assert rc == -signal.SIGKILL


def test_kill9_drill_across_all_stages(s2_env, tmp_path):
    # Create 12 files with enough random data so `--run-mib 1` spills
    # runs during shingle/merge and triggers compaction at max_deltas=2.
    payload = os.urandom(96 * 1024)
    specs = [
        (f"k{i}", payload + f"UNIQUE_{i:04d}".encode()) for i in range(12)
    ]
    ids, _ = s2_env.add_files(specs)

    # Build an uninterrupted one-shot segment over the exact same (id, path)
    # pairs so we can verify byte-identical compaction output.
    uninterrupted_manifest = tmp_path / "uninterrupted.manifest"
    s2indexer._write_manifest(
        uninterrupted_manifest,
        [(cid, str(s2_env.corpus_dir / f"k{i}")) for i, cid in enumerate(ids)],
    )
    uninterrupted_seg = tmp_path / "uninterrupted.s2seg"
    s2indexer._run_s2(
        [
            s2_env.s2_bin,
            "build",
            str(uninterrupted_seg),
            str(uninterrupted_manifest),
            "--run-mib",
            "1",
            "--workers",
            "1",
        ]
    )

    # Kill points: shingle (s2-build-*), before_publish, after_publish,
    # compaction (s2-compact-*), before_gc_commit, after_gc_commit.
    for watch_prefix, hook_name in [
        ("s2-build-", None),
        (None, "before_publish"),
        (None, "after_publish"),
        ("s2-compact-", None),
        (None, "before_gc_commit"),
        (None, "after_gc_commit"),
    ]:
        _run_indexer_subprocess_until_kill(
            s2_env.db_url,
            s2_env.data_dir,
            s2_env.s2_bin,
            batch_size=4,
            max_deltas=2,
            keep=1,
            kill_hook=hook_name,
            watch_staging_prefix=watch_prefix,
            run_mib=1,
        )
        s2indexer.check_inventory(s2_env.db, "default")

    # Resume to completion and verify invariant + byte-identical segment.
    s2indexer.drain(
        s2_env.db,
        "default",
        data_dir=s2_env.data_dir,
        s2_bin=s2_env.s2_bin,
        batch_size=4,
        max_deltas=2,
        keep_generations=1,
        run_mib=1,
        workers=1,
    )
    report = s2indexer.check_inventory(s2_env.db, "default")
    assert report["segment_files"] == 12 and report["tail_files"] == 0

    with s2_env.db.session() as session:
        cur_default = session.exec(
            select(IndexGeneration)
            .where(IndexGeneration.agent_group == "default")
            .where(IndexGeneration.current)
        ).one()
    specs = indexbackend.parse_manifest(cur_default.manifest)
    assert len(specs) == 1
    assert Path(specs[0].path).read_bytes() == uninterrupted_seg.read_bytes()
    assert (
        len(list((s2_env.data_dir / "default" / "segments").glob("*.s2seg")))
        == 1
    )


def test_rollback_drill_and_v6_fallback(s2_env, monkeypatch):
    _, p1 = s2_env.add_files([("a", b"HIT_OLD"), ("b", b"MISS")])
    s2indexer.drain(
        s2_env.db,
        "default",
        data_dir=s2_env.data_dir,
        s2_bin=s2_env.s2_bin,
        batch_size=2,
    )
    _, p2 = s2_env.add_files([("c", b"HIT_NEW")])
    s2indexer.drain(
        s2_env.db,
        "default",
        data_dir=s2_env.data_dir,
        s2_bin=s2_env.s2_bin,
        batch_size=2,
    )

    pinned_on_n1 = s2_env.submit(
        'rule r1 { strings: $a = "HIT_" condition: $a }'
    )
    with s2_env.db.session() as session:
        gen_pin = session.exec(
            select(JobAgent.generation_id)
            .join(Job, Job.internal_id == JobAgent.job_id)
            .where(Job.id == pinned_on_n1)
        ).one()
        gen1 = session.exec(
            select(IndexGeneration)
            .where(IndexGeneration.agent_group == "default")
            .where(IndexGeneration.generation == 1)
        ).one()
        gen2 = session.exec(
            select(IndexGeneration)
            .where(IndexGeneration.agent_group == "default")
            .where(IndexGeneration.generation == 2)
        ).one()
        assert gen_pin == gen2.id

    t0 = time.monotonic()
    rolled = s2indexer.rollback_generation(s2_env.db, "default")
    rollback_wall = time.monotonic() - t0
    assert rollback_wall < 15.0
    assert rolled.generation == 1 and rolled.current

    # Search submitted while rolled back pins gen 1 (+ tail c).
    on_n = s2_env.submit('rule r2 { strings: $a = "HIT_OLD" condition: $a }')
    with s2_env.db.session() as session:
        assert (
            session.exec(
                select(JobAgent.generation_id)
                .join(Job, Job.internal_id == JobAgent.job_id)
                .where(Job.id == on_n)
            ).one()
            == gen1.id
        )

    # Pinned job on N+1 and new search on N both finish cleanly.
    s2_env.drain_jobs()
    assert s2_env.db.get_job(pinned_on_n1).status == JobStatus.done
    assert s2_env.matched(pinned_on_n1) == {p1[0], p2[0]}
    assert s2_env.db.get_job(on_n).status == JobStatus.done
    assert s2_env.matched(on_n) == {p1[0]}

    # Roll forward back to N+1.
    forward = s2indexer.rollback_generation(s2_env.db, "default", 2)
    assert forward.generation == 2 and forward.current
    s2indexer.check_inventory(s2_env.db, "default")

    # Flipping back to ursadb_v6 lets already-pinned s2 jobs finish on s2.
    pinned_before_v6 = s2_env.submit(
        'rule r3 { strings: $a = "HIT_NEW" condition: $a }'
    )
    config.app_config.mquery.clear_cache()
    monkeypatch.setenv("MQUERY_INDEX_BACKEND", "ursadb_v6")
    s2_env.drain_jobs()
    assert s2_env.db.get_job(pinned_before_v6).status == JobStatus.done
    assert s2_env.matched(pinned_before_v6) == {p2[0]}


def test_pin_aware_gc_keeps_pinned_and_deletes_when_finished(s2_env):
    s2_env.add_files([(f"g{i}", f"VAL_{i}".encode()) for i in range(5)])
    # Publish generation 1 (one file) and pin a search on it before
    # publishing generations 2..5.
    s2indexer.step(
        s2_env.db,
        "default",
        data_dir=s2_env.data_dir,
        s2_bin=s2_env.s2_bin,
        batch_size=1,
        max_deltas=1,
        keep_generations=2,
    )
    pinned_job = s2_env.submit(
        'rule r { strings: $a = "VAL_0" condition: $a }'
    )

    # Finish indexing remaining files with max_deltas=1 so compaction
    # replaces gen 1's segment in later generations.
    s2indexer.drain(
        s2_env.db,
        "default",
        data_dir=s2_env.data_dir,
        s2_bin=s2_env.s2_bin,
        batch_size=1,
        max_deltas=1,
        keep_generations=2,
    )
    with s2_env.db.session() as session:
        gens_before = {
            g.generation: g
            for g in session.exec(
                select(IndexGeneration).where(
                    IndexGeneration.agent_group == "default"
                )
            ).all()
        }
    assert 1 in gens_before  # Kept because pinned_job is unfinished.
    gen1_paths = [
        Path(spec.path)
        for spec in indexbackend.parse_manifest(gens_before[1].manifest)
    ]
    assert all(p.is_file() for p in gen1_paths)

    # Finish the pinned job, then run GC again.
    s2_env.drain_jobs()
    assert s2_env.db.get_job(pinned_job).status == JobStatus.done
    deleted = s2indexer.gc_generations(
        s2_env.db,
        "default",
        keep=2,
        segments_dir=s2_env.data_dir / "default" / "segments",
    )
    assert 1 in deleted
    assert all(not p.exists() for p in gen1_paths)


def test_smoke_web_queue_daemon_on_s2(s2_env):
    _, indexed_paths = s2_env.add_files(
        [("idx1", b"MATCH_ME one"), ("idx2", b"decoy")]
    )
    s2indexer.drain(
        s2_env.db,
        "default",
        data_dir=s2_env.data_dir,
        s2_bin=s2_env.s2_bin,
        batch_size=2,
    )
    _, tail_paths = s2_env.add_files([("tail1", b"MATCH_ME tail")])
    job_id = s2_env.submit(
        'rule smoke { strings: $a = "MATCH_ME" condition: $a }'
    )
    s2_env.drain_jobs()
    job = s2_env.db.get_job(job_id)
    assert job.status == JobStatus.done
    assert s2_env.matched(job_id) == {indexed_paths[0], tail_paths[0]}
