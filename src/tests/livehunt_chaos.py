"""Livehunt chaos drill: 20 random SIGKILLs of workers and the ingester,
one Postgres restart (when configured), and a rule edit mid-stream.

Verifies that every committed catalog file receives exactly one final
outcome, there are zero duplicates, and the contiguous cursor reaches
the last committed catalog id.

Run directly:
    MQUERY_TEST_DATABASE_URL=postgresql://... python tests/livehunt_chaos.py
"""

import argparse
import importlib
import multiprocessing
import os
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlmodel import SQLModel, select

_src = Path(__file__).resolve().parents[1]
if str(_src.parent) not in sys.path:
    sys.path.insert(0, str(_src.parent))
_pkg = _src.name

config = importlib.import_module(f"{_pkg}.config")
conftest = importlib.import_module(f"{_pkg}.tests.conftest")
dbmodule = importlib.import_module(f"{_pkg}.db")
livehunt = importlib.import_module(f"{_pkg}.livehunt")
tasks = importlib.import_module(f"{_pkg}.tasks")
test_livehunt = importlib.import_module(f"{_pkg}.tests.test_livehunt")
CatalogFile = importlib.import_module(f"{_pkg}.models.generation").CatalogFile
LivehuntOutcome = importlib.import_module(
    f"{_pkg}.models.livehunt"
).LivehuntOutcome


def _v1_outcomes(db) -> int:
    with db.session() as session:
        return session.execute(
            text(
                "SELECT count(*) FROM livehuntoutcome WHERE ruleset_version = 1"
            )
        ).scalar_one()


def _worker_proc(db_url: str, group: str, lease_s: int) -> None:
    os.environ["DATABASE_URL"] = db_url
    os.environ["QUEUE_LEASE"] = str(lease_s)
    os.environ["MQUERY_INDEX_BACKEND"] = "s2"
    os.environ["MQUERY_BACKEND"] = "s2://local"
    config.app_config.database.clear_cache()
    config.app_config.queue.clear_cache()
    config.app_config.mquery.clear_cache()
    tasks.serve(group)


def _ingester_proc(
    db_url: str,
    group: str,
    files: list[str],
    progress_file: str,
    interval_s: float,
) -> None:
    os.environ["DATABASE_URL"] = db_url
    config.app_config.database.clear_cache()
    db = dbmodule.Database()
    db.engine = create_engine(db_url, pool_pre_ping=True)
    while True:
        try:
            with db.session() as session:
                seen = set(
                    session.exec(
                        select(CatalogFile.path).where(
                            CatalogFile.agent_group == group
                        )
                    ).all()
                )
            remaining = [p for p in files if p not in seen]
            break
        except Exception:
            time.sleep(0.2)
    idx = 0
    while idx < len(remaining):
        chunk = remaining[idx : idx + 5]
        entries = [(path, []) for path in chunk]
        try:
            db.register_catalog_files(group, entries)
        except Exception:
            time.sleep(0.2)
            continue
        idx += len(chunk)
        Path(progress_file).write_text(str(idx))
        time.sleep(interval_s)


def run_chaos_drill(
    db_url: str,
    *,
    num_files: int = 300,
    num_workers: int = 3,
    kills: int = 20,
    pg_restart_cmd: str | None = None,
    seed: int = 42,
) -> dict:
    rng = random.Random(seed)
    env_keys = (
        "DATABASE_URL",
        "QUEUE_LEASE",
        "MQUERY_INDEX_BACKEND",
        "MQUERY_BACKEND",
    )
    saved_env = {k: os.environ.get(k) for k in env_keys}
    os.environ["DATABASE_URL"] = db_url
    os.environ["QUEUE_LEASE"] = "2"
    os.environ["MQUERY_INDEX_BACKEND"] = "s2"
    os.environ["MQUERY_BACKEND"] = "s2://local"
    for grp in (
        config.app_config.database,
        config.app_config.queue,
        config.app_config.mquery,
    ):
        grp.clear_cache()

    db = dbmodule.Database()
    db.engine = create_engine(db_url, pool_size=20, pool_pre_ping=True)
    conftest.reset_database(db.engine)
    SQLModel.metadata.create_all(db.engine)
    db.register_active_agent("default", "s2://local", {}, [])

    tmp_dir = Path(tempfile.mkdtemp(prefix="lh-chaos-"))
    progress_file = str(tmp_dir / "ingested.txt")
    ctx = multiprocessing.get_context("spawn")
    workers: list[multiprocessing.process.BaseProcess] = []
    ingester: multiprocessing.process.BaseProcess | None = None
    reaper_stop = threading.Event()
    pg_restarted = False

    def spawn_worker():
        p = ctx.Process(
            target=_worker_proc, args=(db_url, "default", 2), daemon=False
        )
        p.start()
        return p

    def spawn_ingester(file_list: list[str]):
        p = ctx.Process(
            target=_ingester_proc,
            args=(db_url, "default", file_list, progress_file, 0.03),
            daemon=False,
        )
        p.start()
        return p

    def reaper_loop():
        while not reaper_stop.is_set():
            try:
                db.watch_searches(db.now())
            except Exception:
                pass
            time.sleep(0.5)

    try:
        file_list: list[str] = []
        for i in range(num_files):
            p = tmp_dir / f"sample_{i:04d}.bin"
            payload = (b"LIVE_V1_HIT " if i % 5 == 0 else b"") + (
                b"LIVE_V2_HIT " if i % 7 == 0 else b"padding"
            )
            p.write_bytes(payload)
            file_list.append(str(p))

        rule, ver1 = livehunt.save_rule(
            db,
            name="chaos",
            raw_yara='rule hit_v1 { strings: $a = "LIVE_V1_HIT" condition: $a }',
        )
        assert ver1 == 1

        reaper = threading.Thread(target=reaper_loop, daemon=True)
        reaper.start()

        workers = [spawn_worker() for _ in range(num_workers)]
        ingester = spawn_ingester(file_list)

        edited = False
        for step_idx in range(kills):
            time.sleep(0.15)
            # Mid-stream rule edit.
            if not edited and step_idx == kills // 2:
                # Edit only once v1 has recorded outcomes, so both versions occur.
                while not _v1_outcomes(db):
                    time.sleep(0.05)
                livehunt.save_rule(
                    db,
                    rule_id=rule["id"],
                    raw_yara=(
                        'rule hit_v2 { strings: $a = "LIVE_V2_HIT" '
                        "condition: $a }"
                    ),
                )
                edited = True

            # Optional Postgres restart mid-stream.
            if not pg_restarted and step_idx == (kills * 3) // 4:
                pg_restarted = True
                if pg_restart_cmd:
                    subprocess.run(pg_restart_cmd, shell=True, check=True)
                elif os.environ.get("MQUERY_TEST_PGDATA"):
                    pg_ctl = conftest._postgres_tool("pg_ctl")
                    if pg_ctl:
                        subprocess.run(
                            [
                                pg_ctl,
                                "-D",
                                os.environ["MQUERY_TEST_PGDATA"],
                                "-m",
                                "fast",
                                "restart",
                            ],
                            check=True,
                        )

            # Randomly SIGKILL either a worker or the ingester.
            if ingester.is_alive() and rng.random() < 0.25:
                ing_pid = ingester.pid
                if ing_pid is not None:
                    os.kill(ing_pid, signal.SIGKILL)
                ingester.join(timeout=2)
                ingester = spawn_ingester(file_list)
            else:
                alive = [i for i, w in enumerate(workers) if w.is_alive()]
                if alive:
                    idx = rng.choice(alive)
                    w_pid = workers[idx].pid
                    if w_pid is not None:
                        os.kill(w_pid, signal.SIGKILL)
                    workers[idx].join(timeout=2)
                    workers[idx] = spawn_worker()

        if not edited:
            livehunt.save_rule(
                db,
                rule_id=rule["id"],
                raw_yara=(
                    'rule hit_v2 { strings: $a = "LIVE_V2_HIT" condition: $a }'
                ),
            )

        # Let ingester finish all files (re-spawning if needed).
        ingester.join(timeout=60)
        if ingester.exitcode not in (0, None):
            ingester = spawn_ingester(file_list)
            ingester.join(timeout=60)

        # Ensure all workers are alive and wait for livehunt cursor to drain.
        for i, w in enumerate(workers):
            if not w.is_alive():
                workers[i] = spawn_worker()

        deadline = time.monotonic() + 60.0
        while time.monotonic() < deadline:
            try:
                db.watch_searches(db.now())
                with db.session() as session:
                    max_id = session.execute(
                        text("SELECT coalesce(max(id), 0) FROM catalogfile")
                    ).scalar_one()
                cursors = livehunt.list_rules(db)["cursors"]
                if (
                    cursors
                    and cursors[0]["cursor"] >= int(max_id)
                    and max_id > 0
                ):
                    break
            except Exception:
                pass
            time.sleep(0.2)

        inv = test_livehunt.check_livehunt_invariant(db)
        with db.session() as session:
            versions = {
                r
                for r in session.exec(
                    select(LivehuntOutcome.ruleset_version).distinct()
                ).all()
            }
            cat_count = session.execute(
                text("SELECT count(*) FROM catalogfile")
            ).scalar_one()
        assert inv["missing_below_cursor"] == 0, inv
        assert inv["duplicates"] == 0, inv
        assert inv["total_files"] == int(cat_count), inv
        assert inv["total_outcomes"] == inv["total_files"], inv
        assert inv["cursor"] == inv["high_water"], inv
        inv["versions_seen"] = sorted(versions)
        assert inv["versions_seen"] == [1, 2], inv
        return inv
    finally:
        reaper_stop.set()
        for w in workers:
            if w.is_alive():
                w.kill()
            w.join(timeout=2)
        if ingester is not None:
            if ingester.is_alive():
                ingester.kill()
            ingester.join(timeout=2)
        shutil.rmtree(tmp_dir, ignore_errors=True)
        for k, prev in saved_env.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev
        for grp in (
            config.app_config.database,
            config.app_config.queue,
            config.app_config.mquery,
        ):
            grp.clear_cache()
        db.engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run livehunt chaos drill.")
    parser.add_argument(
        "--db-url",
        default=os.environ.get(conftest.URL_VARIABLE),
        help="Throwaway Postgres URL (defaults to MQUERY_TEST_DATABASE_URL)",
    )
    parser.add_argument("--files", type=int, default=300)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--kills", type=int, default=20)
    parser.add_argument("--pg-restart-cmd", default=None)
    args = parser.parse_args()
    if not args.db_url:
        print(
            f"SKIP: set {conftest.URL_VARIABLE} or --db-url to run chaos drill"
        )
        return 0
    result = run_chaos_drill(
        args.db_url,
        num_files=args.files,
        num_workers=args.workers,
        kills=args.kills,
        pg_restart_cmd=args.pg_restart_cmd,
    )
    print("CHAOS PASS:", result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
