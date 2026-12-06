"""Stage-2 ("s2") indexer, compaction, rollback, and pin-aware GC.

Each group's state lives in PostgreSQL (`catalogfile` and `indexgeneration`)
and on disk under `<data_dir>/<group>/{segments,staging}` on one filesystem:

- `staging/` holds deterministic manifests (`delta-<prev_w>-<high_id>.manifest`)
  and `s2 build` / `s2 compact` scratch and staged segment outputs.
- `segments/` holds immutable, content-suffixed `.s2seg` files referenced by
  published `IndexGeneration` manifests.

Every step is safe to kill with SIGKILL and restart:
- `s2 build` resumes in-place from its scratch directory.
- `s2 compact` restarts cleanly in its scratch directory.
- Completed staged segments whose scratch directory is already gone are
  verified against their expected catalog ids and reused without rebuilding.
- Publishing a generation is one PostgreSQL transaction via
  `Database.publish_generation`.
- GC deletes `indexgeneration` rows in one PostgreSQL transaction before
  unlinking unreferenced `.s2seg` files from disk.
"""

import argparse
import hashlib
import logging
import os
from pathlib import Path
import shutil
import subprocess
import sys
from time import sleep
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
import urllib.parse
import zlib

from sqlalchemy import text
from sqlmodel import col, delete, select, update

from .db import Database, unfinished
from .lib import indexbackend
from .lib.indexbackend import BackendError, SegmentSpec
from .lib.ursadb import fs_path
from .models.generation import CatalogFile, IndexGeneration
from .models.job import Job
from .models.jobagent import JobAgent
from .util import setup_logging

DEFAULT_DATA_DIR = "/var/lib/mquery/s2"
DEFAULT_BATCH_SIZE = 1000
DEFAULT_MAX_DELTAS = 4
DEFAULT_KEEP_GENERATIONS = 3
DEFAULT_POLL_INTERVAL = 5.0

# Per-group PostgreSQL advisory lock namespace ("S2IX") so two indexers or
# GC passes on the same group do not step on each other.
_INDEXER_LOCK_HI = 0x53324958


def resolve_s2_bin(s2_bin: Optional[str] = None) -> str:
    """Locate the `s2` CLI binary."""
    candidates: List[str] = []
    if s2_bin:
        candidates.append(s2_bin)
    env_bin = os.environ.get("MQUERY_S2_BIN")
    if env_bin:
        candidates.append(env_bin)
    on_path = shutil.which("s2")
    if on_path:
        candidates.append(on_path)
    py_dir = Path(sys.executable).parent
    candidates.append(str(py_dir / "s2"))
    candidates.append(str(py_dir.parent.parent / "bin" / "s2"))
    for candidate in candidates:
        path = Path(candidate)
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    raise FileNotFoundError(
        "Cannot find executable `s2` binary; pass --s2-bin or set MQUERY_S2_BIN"
    )


def group_dirs(data_dir: str | Path, agent_group: str) -> Tuple[Path, Path]:
    """Return `(segments_dir, staging_dir)` for `agent_group` on one FS."""
    if not agent_group:
        raise ValueError("agent_group must not be empty")
    safe = urllib.parse.quote(agent_group, safe="._-")
    base = Path(data_dir) / safe
    segments_dir = base / "segments"
    staging_dir = base / "staging"
    segments_dir.mkdir(parents=True, exist_ok=True)
    staging_dir.mkdir(parents=True, exist_ok=True)
    return segments_dir, staging_dir


def _group_lock(db: Database, agent_group: str):
    """Context manager holding a session advisory lock for `agent_group`."""
    lo = zlib.crc32(agent_group.encode("utf-8")) & 0x7FFFFFFF

    class _Lock:
        def __init__(self) -> None:
            self.conn: Any = None

        def __enter__(self) -> None:
            self.conn = db.engine.connect()
            self.conn.execute(
                text("SELECT pg_advisory_lock(:hi, :lo)"),
                {"hi": _INDEXER_LOCK_HI, "lo": lo},
            )

        def __exit__(self, *args: Any) -> None:
            if self.conn is not None:
                try:
                    self.conn.execute(
                        text("SELECT pg_advisory_unlock(:hi, :lo)"),
                        {"hi": _INDEXER_LOCK_HI, "lo": lo},
                    )
                finally:
                    self.conn.close()

    return _Lock()


def _fsync_dir(path: Path) -> None:
    fd = os.open(fs_path(os.fspath(path)), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_manifest(
    manifest_path: Path, batch: Sequence[Tuple[int, str]]
) -> None:
    lines: List[bytes] = []
    for cid, file_path in batch:
        if "\n" in file_path or "\r" in file_path or "\0" in file_path:
            raise BackendError(
                f"Catalog path {file_path!r} (id {cid}) cannot go in a manifest"
            )
        try:
            encoded = f"{cid}\t{file_path}\n".encode("utf-8")
        except UnicodeEncodeError as exc:
            raise BackendError(
                f"Catalog path {file_path!r} (id {cid}) is not valid UTF-8"
            ) from exc
        lines.append(encoded)
    tmp = manifest_path.with_suffix(".manifest.tmp")
    with open(fs_path(os.fspath(tmp)), "wb") as handle:
        handle.writelines(lines)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(fs_path(os.fspath(tmp)), fs_path(os.fspath(manifest_path)))
    _fsync_dir(manifest_path.parent)


def _staged_matches(
    staged_seg: Path, scratch_dir: Path, expected_ids: List[int]
) -> bool:
    """True when `staged_seg` is already finished (no scratch left) and
    holds exactly `expected_ids`."""
    if not staged_seg.exists() or scratch_dir.exists():
        return False
    try:
        _, segment = indexbackend.verify_segment(staged_seg)
        ids, complete = indexbackend.s2py(
            "select", lambda m: m.select([segment], '"all"')
        )
    except BackendError:
        staged_seg.unlink(missing_ok=True)
        return False
    if complete and ids == expected_ids and segment.file_count == len(ids):
        return True
    staged_seg.unlink(missing_ok=True)
    return False


def _publish_staged_segment(
    staged_seg: Path, segments_dir: Path, name_prefix: str
) -> Path:
    """Place a verified staged segment into `segments_dir` under a
    content-suffixed name so rollbacks and re-indexes never overwrite
    another generation's file."""
    entry, _ = indexbackend.verify_segment(staged_seg)
    digest = entry["sha256"]
    final_seg = segments_dir / f"{name_prefix}-{digest[:12]}.s2seg"
    if not final_seg.exists():
        src = fs_path(os.fspath(staged_seg))
        dst = fs_path(os.fspath(final_seg))
        try:
            os.link(src, dst)
        except OSError:
            tmp = final_seg.with_suffix(".s2seg.tmp")
            shutil.copyfile(src, fs_path(os.fspath(tmp)))
            with open(fs_path(os.fspath(tmp)), "rb") as handle:
                os.fsync(handle.fileno())
            os.replace(fs_path(os.fspath(tmp)), dst)
        _fsync_dir(segments_dir)
    return final_seg


def _run_s2(cmd: List[str]) -> None:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip()
        raise BackendError(
            f"{Path(cmd[0]).name} {cmd[1]} failed ({proc.returncode}): "
            f"{detail}"
        )


def _current_generation(
    db: Database, agent_group: str
) -> Tuple[int, List[SegmentSpec], List[SegmentSpec]]:
    with db.session() as session:
        current = session.exec(
            select(IndexGeneration)
            .where(IndexGeneration.agent_group == agent_group)
            .where(IndexGeneration.current)
        ).one_or_none()
    if current is None:
        return 0, [], []
    base, delta = indexbackend.parse_manifest_parts(current.manifest)
    return int(current.watermark), base, delta


def _clean_stale_staging(staging_dir: Path, watermark: int) -> None:
    """Remove staging artifacts left behind if killed right after commit."""
    if not staging_dir.is_dir():
        return
    for entry in staging_dir.iterdir():
        name = entry.name
        if not name.startswith("delta-"):
            continue
        stem = name.split(".", 1)[0]
        parts = stem.split("-")
        if len(parts) != 3 or not parts[2].isdigit():
            continue
        if int(parts[2]) <= watermark and entry.is_file():
            entry.unlink(missing_ok=True)


def build_and_publish_batch(
    db: Database,
    agent_group: str,
    segments_dir: Path,
    staging_dir: Path,
    s2_bin: str,
    batch_size: int = DEFAULT_BATCH_SIZE,
    run_mib: Optional[int] = None,
    workers: Optional[int] = None,
    hook: Optional[Callable[[str], None]] = None,
) -> Optional[IndexGeneration]:
    """Index up to `batch_size` catalog files above the current watermark
    as one delta segment and publish the next generation."""
    watermark, base_specs, delta_specs = _current_generation(db, agent_group)
    with db.session() as session:
        batch = session.exec(
            select(CatalogFile.id, CatalogFile.path)
            .where(CatalogFile.agent_group == agent_group)
            .where(col(CatalogFile.id) > watermark)
            .order_by(col(CatalogFile.id))
            .limit(batch_size)
        ).all()
    if not batch:
        return None
    pairs = [(int(cid), str(path)) for cid, path in batch if cid is not None]
    high_id = pairs[-1][0]
    key = f"delta-{watermark}-{high_id}"
    manifest_path = staging_dir / f"{key}.manifest"
    staged_seg = staging_dir / f"{key}.s2seg"
    scratch_build = staging_dir / f"s2-build-{key}.s2seg"

    _write_manifest(manifest_path, pairs)
    expected_ids = [cid for cid, _ in pairs]
    if not _staged_matches(staged_seg, scratch_build, expected_ids):
        cmd = [
            s2_bin,
            "build",
            str(staged_seg),
            str(manifest_path),
            "--scratch",
            str(staging_dir),
        ]
        if run_mib is not None:
            cmd.extend(["--run-mib", str(run_mib)])
        if workers is not None:
            cmd.extend(["--workers", str(workers)])
        if hook is not None:
            hook("before_build")
        _run_s2(cmd)

    if hook is not None:
        hook("before_link")
    final_seg = _publish_staged_segment(staged_seg, segments_dir, key)
    if hook is not None:
        hook("before_publish")
    gen = db.publish_generation(
        agent_group,
        high_id,
        [s.path for s in base_specs],
        [*(s.path for s in delta_specs), final_seg],
    )
    if hook is not None:
        hook("after_publish")
    staged_seg.unlink(missing_ok=True)
    manifest_path.unlink(missing_ok=True)
    logging.info(
        "Published %s gen %s (watermark %s, +%s files)",
        agent_group,
        gen.generation,
        gen.watermark,
        len(pairs),
    )
    return gen


def maybe_compact(
    db: Database,
    agent_group: str,
    segments_dir: Path,
    staging_dir: Path,
    s2_bin: str,
    max_deltas: int = DEFAULT_MAX_DELTAS,
    hook: Optional[Callable[[str], None]] = None,
) -> Optional[IndexGeneration]:
    """Compact delta (or all) segments when delta count exceeds `max_deltas`.

    Two-tier compaction policy:
    - Each batch publishes a new delta segment in `delta_segments`.
    - When `len(delta_segments) > max_deltas`:
      - If `base_segments` is non-empty and `len(base_segments) < max_deltas`:
        compact `delta_segments` into one segment and promote it to
        `base_segments`, avoiding rewriting older base segments on every cycle.
      - Otherwise (no `base_segments` yet, or `len(base_segments) >= max_deltas`):
        compact `base_segments + delta_segments` into one single base segment.
    This bounds total segments per generation to at most `2 * max_deltas`.
    """
    watermark, base_specs, delta_specs = _current_generation(db, agent_group)
    if len(delta_specs) <= max_deltas:
        return None

    if base_specs and len(base_specs) < max_deltas:
        inputs = delta_specs
        kept_bases = base_specs
        tier = "delta"
    else:
        inputs = base_specs + delta_specs
        kept_bases = []
        tier = "all"

    inputs_hash = hashlib.sha256(
        ",".join(s.sha256 for s in inputs).encode("ascii")
    ).hexdigest()[:12]
    key = f"compact-{tier}-{watermark}-{inputs_hash}"
    staged_seg = staging_dir / f"{key}.s2seg"
    scratch_compact = staging_dir / f"s2-compact-{key}.s2seg"

    opened_inputs = indexbackend.open_segments(inputs)
    expected_ids, complete = indexbackend.s2py(
        "select", lambda m: m.select(opened_inputs, '"all"')
    )
    if not complete:
        raise BackendError("Failed to read input segment ids for compaction")

    if not _staged_matches(staged_seg, scratch_compact, expected_ids):
        cmd = [
            s2_bin,
            "compact",
            str(staged_seg),
            *(s.path for s in inputs),
            "--scratch",
            str(staging_dir),
        ]
        if hook is not None:
            hook("before_compact")
        _run_s2(cmd)

    if hook is not None:
        hook("before_compact_link")
    final_seg = _publish_staged_segment(staged_seg, segments_dir, key)
    if hook is not None:
        hook("before_compact_publish")
    gen = db.publish_generation(
        agent_group,
        watermark,
        [*(s.path for s in kept_bases), final_seg],
        (),
    )
    if hook is not None:
        hook("after_compact_publish")
    staged_seg.unlink(missing_ok=True)
    logging.info(
        "Compacted %s (%s) into gen %s (watermark %s, %s bases)",
        agent_group,
        tier,
        gen.generation,
        gen.watermark,
        len(kept_bases) + 1,
    )
    return gen


def rollback_generation(
    db: Database,
    agent_group: str,
    target_generation: Optional[int] = None,
) -> IndexGeneration:
    """Point `agent_group`'s current generation to `target_generation`
    (or the immediately preceding generation if None) in one transaction.
    Verifies the target generation's segment files first."""
    with db.session() as session:
        current = session.exec(
            select(IndexGeneration)
            .where(IndexGeneration.agent_group == agent_group)
            .where(IndexGeneration.current)
        ).one_or_none()
        if target_generation is None:
            if current is None:
                raise BackendError(
                    f"Group {agent_group} has no current generation"
                )
            target = session.exec(
                select(IndexGeneration)
                .where(IndexGeneration.agent_group == agent_group)
                .where(IndexGeneration.generation < current.generation)
                .order_by(col(IndexGeneration.generation).desc())
                .limit(1)
            ).first()
            if target is None:
                raise BackendError(
                    f"Group {agent_group} has no earlier generation"
                )
        else:
            target = session.exec(
                select(IndexGeneration)
                .where(IndexGeneration.agent_group == agent_group)
                .where(IndexGeneration.generation == target_generation)
            ).one_or_none()
            if target is None:
                raise BackendError(
                    f"Generation {target_generation} not found for"
                    f" {agent_group}"
                )
        manifest = target.manifest
        target_num = target.generation

    # Verify segments are intact before making this generation current.
    indexbackend.open_segments(indexbackend.parse_manifest(manifest))

    with db.session() as session:
        session.execute(
            text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": indexbackend.CATALOG_LOCK},
        )
        gens = session.exec(
            select(IndexGeneration)
            .where(IndexGeneration.agent_group == agent_group)
            .order_by(col(IndexGeneration.id))
            .with_for_update()
        ).all()
        cur_row = next((g for g in gens if g.current), None)
        tgt_row = next((g for g in gens if g.generation == target_num), None)
        if tgt_row is None:
            raise BackendError(
                f"Generation {target_num} disappeared during rollback"
            )
        if cur_row is not None and cur_row.id == tgt_row.id:
            return cur_row
        if cur_row is not None:
            cur_row.current = False
            session.flush()
        tgt_row.current = True
        session.commit()
        session.refresh(tgt_row)
        return tgt_row


def gc_generations(
    db: Database,
    agent_group: str,
    keep: int = DEFAULT_KEEP_GENERATIONS,
    segments_dir: Optional[Path] = None,
    hook: Optional[Callable[[str], None]] = None,
) -> List[int]:
    """Delete unpinned generations outside the current + last-`keep` window.

    Concurrency reasoning:
    - `IndexGeneration` rows for `agent_group` are locked `FOR UPDATE` in
      deterministic order, serializing against `rollback_generation` and
      other GC runs.
    - `indexbackend.pin(..., lock=True)` in `Database.submit` takes
      `FOR SHARE` on the `current = true` row until its `JobAgent` pin
      commits, so a concurrently admitted search cannot pin a generation
      after GC inspects `JobAgent`.
    - Only finished jobs (neither `processing` nor waiting `incomplete`
      retry) have their `JobAgent.generation_id` cleared before row deletion;
      `jobagent.generation_id` keeps `ON DELETE RESTRICT`, so Postgres still
      forbids deleting any row referenced by an active search.
    - Segment files are unlinked only AFTER the DB delete commits, and only
      when no remaining generation in `indexgeneration` references the path.
    """
    if keep < 1:
        raise ValueError("keep must be at least 1")

    with db.session() as session:
        gens = session.exec(
            select(IndexGeneration)
            .where(IndexGeneration.agent_group == agent_group)
            .order_by(col(IndexGeneration.generation).desc())
            .with_for_update()
        ).all()
        if not gens:
            return []

        all_gen_ids = [g.id for g in gens if g.id is not None]
        keep_ids = {g.id for g in gens if g.current}
        keep_ids.update(g.id for g in gens[:keep])
        pinned_ids = {
            gid
            for gid in session.exec(
                select(JobAgent.generation_id)
                .join(Job, Job.internal_id == JobAgent.job_id)
                .where(col(JobAgent.generation_id).in_(all_gen_ids))
                .where(unfinished())
            ).all()
            if gid is not None
        }
        keep_ids.update(pinned_ids)

        deletable = [g for g in gens if g.id not in keep_ids]
        kept = [g for g in gens if g.id in keep_ids]
        referenced_paths = {
            os.path.abspath(spec.path)
            for g in kept
            for spec in indexbackend.parse_manifest(g.manifest)
        }
        candidate_paths = {
            os.path.abspath(spec.path)
            for g in deletable
            for spec in indexbackend.parse_manifest(g.manifest)
        }
        to_unlink = sorted(candidate_paths - referenced_paths)
        deleted_nums = [int(g.generation) for g in deletable]

        if deletable:
            deletable_ids = [g.id for g in deletable if g.id is not None]
            unfinished_jobs = select(Job.internal_id).where(unfinished())
            session.execute(
                update(JobAgent)
                .where(col(JobAgent.generation_id).in_(deletable_ids))
                .where(~col(JobAgent.job_id).in_(unfinished_jobs))
                .values(generation_id=None)
                .execution_options(synchronize_session=False)
            )
            session.execute(
                delete(IndexGeneration)
                .where(col(IndexGeneration.id).in_(deletable_ids))
                .execution_options(synchronize_session=False)
            )
        if hook is not None:
            hook("before_gc_commit")
        session.commit()

    if hook is not None:
        hook("after_gc_commit")
    for path_str in to_unlink:
        Path(path_str).unlink(missing_ok=True)
    if segments_dir is not None and segments_dir.is_dir():
        for entry in segments_dir.iterdir():
            if (
                entry.suffix == ".s2seg"
                and entry.is_file()
                and os.path.abspath(entry) not in referenced_paths
            ):
                entry.unlink(missing_ok=True)
    return deleted_nums


def step(
    db: Database,
    agent_group: str,
    data_dir: str | Path = DEFAULT_DATA_DIR,
    s2_bin: Optional[str] = None,
    batch_size: int = DEFAULT_BATCH_SIZE,
    max_deltas: int = DEFAULT_MAX_DELTAS,
    keep_generations: int = DEFAULT_KEEP_GENERATIONS,
    run_mib: Optional[int] = None,
    workers: Optional[int] = None,
    hook: Optional[Callable[[str], None]] = None,
) -> bool:
    """Run one indexing/compaction/GC cycle for `agent_group`.

    Returns True if a batch or compaction was published.
    """
    exe = resolve_s2_bin(s2_bin)
    segments_dir, staging_dir = group_dirs(data_dir, agent_group)
    with _group_lock(db, agent_group):
        did_work = False
        if maybe_compact(
            db,
            agent_group,
            segments_dir,
            staging_dir,
            exe,
            max_deltas=max_deltas,
            hook=hook,
        ):
            did_work = True
        elif build_and_publish_batch(
            db,
            agent_group,
            segments_dir,
            staging_dir,
            exe,
            batch_size=batch_size,
            run_mib=run_mib,
            workers=workers,
            hook=hook,
        ):
            did_work = True
            maybe_compact(
                db,
                agent_group,
                segments_dir,
                staging_dir,
                exe,
                max_deltas=max_deltas,
                hook=hook,
            )
        watermark, _, _ = _current_generation(db, agent_group)
        _clean_stale_staging(staging_dir, watermark)
        gc_generations(
            db,
            agent_group,
            keep=keep_generations,
            segments_dir=segments_dir,
            hook=hook,
        )
        return did_work


def drain(
    db: Database,
    agent_group: str,
    data_dir: str | Path = DEFAULT_DATA_DIR,
    s2_bin: Optional[str] = None,
    batch_size: int = DEFAULT_BATCH_SIZE,
    max_deltas: int = DEFAULT_MAX_DELTAS,
    keep_generations: int = DEFAULT_KEEP_GENERATIONS,
    run_mib: Optional[int] = None,
    workers: Optional[int] = None,
    hook: Optional[Callable[[str], None]] = None,
) -> int:
    """Index all pending catalog batches for `agent_group`, compacting and
    collecting garbage as needed. Returns the number of steps that did work."""
    steps = 0
    while step(
        db,
        agent_group,
        data_dir=data_dir,
        s2_bin=s2_bin,
        batch_size=batch_size,
        max_deltas=max_deltas,
        keep_generations=keep_generations,
        run_mib=run_mib,
        workers=workers,
        hook=hook,
    ):
        steps += 1
    return steps


def check_inventory(db: Database, agent_group: str) -> Dict[str, int]:
    """Verify the inventory invariant for `agent_group` in a single
    REPEATABLE READ snapshot."""
    with db.session() as session:
        session.connection().execution_options(
            isolation_level="REPEATABLE READ"
        )
        return indexbackend.check_inventory(session, agent_group)


def indexer_main(
    group_id: str,
    data_dir: str = DEFAULT_DATA_DIR,
    s2_bin: Optional[str] = None,
    batch_size: int = DEFAULT_BATCH_SIZE,
    max_deltas: int = DEFAULT_MAX_DELTAS,
    keep_generations: int = DEFAULT_KEEP_GENERATIONS,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
    once: bool = False,
) -> None:
    db = Database()
    if once:
        drain(
            db,
            group_id,
            data_dir=data_dir,
            s2_bin=s2_bin,
            batch_size=batch_size,
            max_deltas=max_deltas,
            keep_generations=keep_generations,
        )
        return
    while True:
        did_work = step(
            db,
            group_id,
            data_dir=data_dir,
            s2_bin=s2_bin,
            batch_size=batch_size,
            max_deltas=max_deltas,
            keep_generations=keep_generations,
        )
        if not did_work:
            sleep(poll_interval)


def _add_group_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "group_id",
        nargs="?",
        default="default",
        help="Agent group name (default: default)",
    )


def main(argv: Optional[Sequence[str]] = None) -> None:
    parser = argparse.ArgumentParser(
        description="Manage stage-2 index generations."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Index new catalog files into s2.")
    _add_group_arg(run_p)
    run_p.add_argument("--data-dir", default=DEFAULT_DATA_DIR)
    run_p.add_argument("--s2-bin", default=None)
    run_p.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE)
    run_p.add_argument("--max-deltas", type=int, default=DEFAULT_MAX_DELTAS)
    run_p.add_argument(
        "--keep-generations", type=int, default=DEFAULT_KEEP_GENERATIONS
    )
    run_p.add_argument(
        "--poll-interval", type=float, default=DEFAULT_POLL_INTERVAL
    )
    run_p.add_argument("--once", action="store_true")

    rb_p = sub.add_parser(
        "rollback", help="Switch current generation to an earlier one."
    )
    _add_group_arg(rb_p)
    rb_p.add_argument("--generation", type=int, default=None)

    gc_p = sub.add_parser("gc", help="Delete unpinned old generations.")
    _add_group_arg(gc_p)
    gc_p.add_argument("--data-dir", default=DEFAULT_DATA_DIR)
    gc_p.add_argument(
        "--keep-generations", type=int, default=DEFAULT_KEEP_GENERATIONS
    )

    chk_p = sub.add_parser(
        "check", help="Check inventory invariant for a group."
    )
    _add_group_arg(chk_p)

    args = parser.parse_args(argv)
    setup_logging(logging.INFO)
    db = Database()

    if args.command == "run":
        indexer_main(
            args.group_id,
            data_dir=args.data_dir,
            s2_bin=args.s2_bin,
            batch_size=args.batch_size,
            max_deltas=args.max_deltas,
            keep_generations=args.keep_generations,
            poll_interval=args.poll_interval,
            once=args.once,
        )
    elif args.command == "rollback":
        gen = rollback_generation(db, args.group_id, args.generation)
        print(
            f"group={args.group_id} current_generation={gen.generation}"
            f" watermark={gen.watermark}"
        )
    elif args.command == "gc":
        segments_dir, _ = group_dirs(args.data_dir, args.group_id)
        with _group_lock(db, args.group_id):
            deleted = gc_generations(
                db,
                args.group_id,
                keep=args.keep_generations,
                segments_dir=segments_dir,
            )
        print(f"group={args.group_id} deleted_generations={deleted}")
    elif args.command == "check":
        report = check_inventory(db, args.group_id)
        print(report)


if __name__ == "__main__":
    main()
