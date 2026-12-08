"""Stage-2 ("s2") indexer, compaction, rollback, and pin-aware GC.

Each group's state lives in PostgreSQL (`catalogfile` and `indexgeneration`)
and on disk under `<data_dir>/<group>/` on one filesystem: `segments/` holds
the immutable `.s2seg` files that published generations list, `staging/`
holds the manifest, scratch and output of the one build or compaction in
progress, and `lock` serializes the indexer and GC of the group. The data
dir must be local: the lock is an flock, which NFS does not keep reliably.

Every step is safe to kill with SIGKILL and restart: `s2 build` resumes from
its scratch directory, a finished staged or placed segment is checked and
reused, and publishing a generation is one PostgreSQL transaction that
refuses if another generation became current (say, by a rollback) since the
step read it. The `s2` child inherits the group lock, so an orphaned child
keeps the group locked until it exits.
"""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import logging
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from time import sleep
from typing import (
    Any,
    Collection,
    Iterator,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
)
import urllib.parse

from sqlalchemy import text
from sqlmodel import col, delete, select, update

from .config import app_config
from .db import Database, unfinished
from .lib import filerecord, indexbackend, samples
from .lib.indexbackend import BackendError, SegmentSpec
from .lib.paths import fs_path
from .models.generation import CatalogFile, IndexGeneration, VerifiedSegment
from .models.job import Job
from .models.jobagent import JobAgent
from .util import setup_logging

# Segment count above which chunking gets a warning (once per group).
MANY_SEGMENTS = 64
_warned_many: Set[str] = set()
PLACEMENT_LOCK = 0x6D71706C  # "mqpl"


@dataclass(frozen=True)
class Options:
    data_dir: str | Path = "/var/lib/mquery/s2"
    s2_bin: Optional[str] = None
    # A batch ends at this many files or once it holds batch_mib MiB.
    batch_size: int = 10_000
    batch_mib: Optional[int] = 1024
    # Merge segments only when at least this many would merge.
    min_merge: int = 4
    keep_generations: int = 3
    run_mib: Optional[int] = None
    workers: Optional[int] = None
    # Build chunked segments, chunks of about this many bytes (None: off).
    # s2 can't compact them, so they stay as built.
    chunk_bytes: Optional[int] = None


def checkpoint(stage: str) -> None:
    """Called where tests kill or interleave a step."""


def resolve_s2_bin(s2_bin: Optional[str] = None) -> str:
    """The `s2` CLI: the argument, else $MQUERY_S2_BIN, else on PATH."""
    found = s2_bin or os.environ.get("MQUERY_S2_BIN") or shutil.which("s2")
    if not found:
        raise FileNotFoundError("Cannot find `s2`; pass --s2-bin")
    return found


def group_dirs(data_dir: str | Path, agent_group: str) -> Tuple[Path, Path]:
    """`(segments_dir, staging_dir)` of `agent_group`, resolved, so the
    paths stored in manifests do not depend on how data_dir is spelled."""
    if agent_group in ("", ".", ".."):
        raise ValueError(f"Invalid agent group {agent_group!r}")
    safe = urllib.parse.quote(agent_group, safe="._-")
    base = Path(os.path.realpath(data_dir)) / safe
    for sub in ("segments", "staging"):
        (base / sub).mkdir(parents=True, exist_ok=True)
    return base / "segments", base / "staging"


@contextmanager
def group_lock(
    data_dir: str | Path, agent_group: str
) -> Iterator[Tuple[Path, Path, int]]:
    """Hold the group's lock; gives its dirs and the lock fd. The flock
    belongs to the open file, so an `s2` child that inherits the fd keeps
    the group locked even if this process is killed."""
    segments_dir, staging_dir = group_dirs(data_dir, agent_group)
    lock = fs_path(str(segments_dir.parent / "lock"))
    fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield segments_dir, staging_dir, fd
    finally:
        os.close(fd)


def _fsync_dir(path: Path) -> None:
    fd = os.open(fs_path(os.fspath(path)), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_manifest(
    manifest_path: Path,
    batch: Sequence[Tuple[int, str]],
    stored: Collection[int] = (),
) -> None:
    """List `batch` for `s2 build`; the ids in `stored` are samples of
    the store, which it reads decoded."""
    lines: List[bytes] = []
    for cid, file_path in batch:
        if "\n" in file_path or "\r" in file_path or "\0" in file_path:
            raise BackendError(
                f"Catalog path {file_path!r} (id {cid}) cannot go in a manifest"
            )
        try:
            marker = ":zstd" if cid in stored else ""
            encoded = f"{cid}{marker}\t{file_path}\n".encode("utf-8")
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


def _run_s2(cmd: List[str], lock_fd: Optional[int] = None) -> None:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
        pass_fds=() if lock_fd is None else (lock_fd,),
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip()
        raise BackendError(
            f"{Path(cmd[0]).name} {cmd[1]} failed ({proc.returncode}): "
            f"{detail}"
        )


def _holds(segment: Path, ids: List[int]) -> bool:
    """Whether `segment` opens and holds exactly `ids`."""
    try:
        held = indexbackend.s2py(
            "select", lambda m: m.select([str(segment)], '"all"')
        )
    except BackendError:
        return False
    return held == (ids, True)


def _remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path, ignore_errors=True)
    else:
        path.unlink(missing_ok=True)


def compaction_inputs(
    specs: List[SegmentSpec], min_merge: int
) -> List[SegmentSpec]:
    """The newest segments (`specs` lists the oldest first) to merge into
    one, or none. The newest segments merge, together with the next older
    one, once they outweigh it. That keeps sizes geometric, so a
    generation holds O(log n) segments and each byte is rewritten
    O(log n) times; `min_merge` makes merges less frequent."""
    first, newer = len(specs), 0
    for i in range(len(specs) - 1, -1, -1):
        size = specs[i].size or 0
        if newer >= size:
            first = i
        newer += size
    return specs[first:] if len(specs) - first >= max(min_merge, 2) else []


def bounded(batch: Sequence[Any], mib: Optional[int]) -> List[Any]:
    """The first rows of `batch`, (id, path, source, size) rows, up to
    the one that brings it to `mib` MiB; at least one. Sizes not known
    count as nothing."""
    if mib is None:
        return list(batch)
    total, limit = 0, mib << 20
    for n, row in enumerate(batch):
        total += row[3] or 0
        if total >= limit:
            return list(batch[: n + 1])
    return list(batch)


def _make_segment(
    exe: str,
    args: List[str],
    key: str,
    ids: List[int],
    dirs: Tuple[Path, Path, int],
    listed: Set[str],
) -> Path:
    """Run `s2 <args[0]> <staged> <args[1:]>` and move its output into
    the segments dir, reusing what a killed run of `key` finished. Never
    reuses a segment a generation lists: it may be one rolled back."""
    segments_dir, staging_dir, lock_fd = dirs
    for placed in sorted(segments_dir.glob(f"{key}-*.s2seg")):
        if str(placed) not in listed and _holds(placed, ids):
            return placed
    staged = staging_dir / f"{key}.s2seg"
    if staged.exists():
        # s2 renames its output into place, so it is complete; a killed
        # run may have left the scratch dir behind.
        if not _holds(staged, ids):
            staged.unlink()
        _remove(staging_dir / f"s2-{args[0]}-{staged.name}")
    if not staged.exists():
        cmd = [exe, args[0], str(staged), *args[1:]]
        _run_s2([*cmd, "--scratch", str(staging_dir)], lock_fd)
    # One filesystem: the rename is atomic and leaves the file unchanged.
    placed = segments_dir / f"{key}-{os.urandom(6).hex()}.s2seg"
    os.rename(fs_path(str(staged)), fs_path(str(placed)))
    _fsync_dir(segments_dir)
    return placed


def step(db: Database, agent_group: str, opts: Options) -> bool:
    """Publish one compaction, or else one batch of new catalog files, as
    the group's next generation, then collect garbage. True if it did."""
    exe = resolve_s2_bin(opts.s2_bin)
    with group_lock(opts.data_dir, agent_group) as dirs:
        staging = dirs[1]
        with db.session() as session:
            current = session.exec(
                select(IndexGeneration)
                .where(IndexGeneration.agent_group == agent_group)
                .where(IndexGeneration.current)
            ).one_or_none()
            prev = current.watermark if current is not None else 0
            specs = []
            if current is not None:
                specs = indexbackend.parse_manifest(current.manifest)
            listed = {
                spec.path
                for manifest in session.exec(
                    select(IndexGeneration.manifest).where(
                        IndexGeneration.agent_group == agent_group
                    )
                )
                for spec in indexbackend.parse_manifest(manifest)
            }
        # A segment whose file changed is read through here, where no
        # search waits for it.
        opened = indexbackend.open_segments(specs, db.engine)
        # Only segments newer than the last chunked one can be merged.
        chunked = [
            n + 1
            for n, segment in enumerate(opened)
            if segment.capabilities & indexbackend.CAP_UNITS
        ]
        merge = compaction_inputs(
            specs[max(chunked, default=0) :], opts.min_merge
        )
        if opts.chunk_bytes is not None and len(specs) >= MANY_SEGMENTS:
            if agent_group not in _warned_many:
                _warned_many.add(agent_group)
                logging.warning(
                    "%s has %d segments and chunked segments are never "
                    "compacted: use larger batches (--batch-size, "
                    "--batch-mib)",
                    agent_group,
                    len(specs),
                )
        batch: Sequence[Any] = []
        if not merge:
            with db.session() as session:
                batch = session.exec(
                    select(
                        CatalogFile.id,
                        CatalogFile.path,
                        CatalogFile.source,
                        CatalogFile.size,
                    )
                    .where(CatalogFile.agent_group == agent_group)
                    .where(col(CatalogFile.id) > prev)
                    .order_by(col(CatalogFile.id))
                    .limit(opts.batch_size)
                ).all()
        batch = bounded(batch, opts.batch_mib)
        key = None
        if merge:
            digest = hashlib.sha256(",".join(s.sha256 for s in merge).encode())
            key = f"compact-{prev}-{digest.hexdigest()[:12]}"
        elif batch:
            key = f"delta-{prev}-{batch[-1][0]}"
        ours = {f"{key}.manifest", f"{key}.s2seg"}
        ours |= {f"s2-build-{key}.s2seg", f"s2-compact-{key}.s2seg"}
        # Anything else in staging is left over from a killed run.
        for entry in staging.iterdir():
            if key is None or entry.name not in ours:
                _remove(entry)
        if key is None:
            return False
        inputs: List[Any] = []
        if merge:
            inputs = indexbackend.open_segments(merge, db.engine)
            ids, _ = indexbackend.s2py(
                "select", lambda m: m.select(inputs, '"all"')
            )
            args = ["compact", *(s.path for s in merge)]
            watermark, kept = prev, specs[: -len(merge)]
        else:
            manifest = staging / f"{key}.manifest"
            ids = [int(row[0]) for row in batch]
            stored = {int(r[0]) for r in batch if r[2] is not None}
            _write_manifest(
                manifest, [(int(i), str(p)) for i, p, _, _ in batch], stored
            )
            args = ["build", str(manifest)]
            if opts.run_mib is not None:
                args += ["--run-mib", str(opts.run_mib)]
            if opts.workers is not None:
                args += ["--workers", str(opts.workers)]
            if opts.chunk_bytes is not None:
                args += ["--chunk-bytes", str(opts.chunk_bytes)]
            watermark, kept = ids[-1], specs
        placed = _make_segment(exe, args, key, ids, dirs, listed)
        # `s2 compact` opened its inputs by path: they are what was
        # verified only if the same files are still there.
        try:
            same = indexbackend.open_segments(merge, db.engine) == inputs
        except BackendError:
            same = False
        if not same:
            placed.unlink()
            raise BackendError("A segment changed while it was merged")
        checkpoint("before_publish")
        gen = db.publish_generation(
            agent_group,
            watermark,
            [*kept, placed],
            expected=current.id if current is not None else 0,
        )
        checkpoint("after_publish")
        logging.info(
            "Published %s generation %s (%s)",
            agent_group,
            gen.generation,
            key,
        )
        gc_generations(db, agent_group, dirs[0], opts.keep_generations)
        return True


def drain(db: Database, agent_group: str, opts: Options) -> int:
    """Run steps until there is nothing to do. Gives how many did work."""
    steps = 0
    while step(db, agent_group, opts):
        steps += 1
    return steps


def rollback_generation(
    db: Database, agent_group: str, target: Optional[int] = None
) -> IndexGeneration:
    """Make generation `target` current again, by default the one that
    was current when the current one was published. Takes effect at
    once: a step that read the old current generation then fails to
    publish and starts over on this one."""
    with db.session() as session:
        cur = session.exec(
            select(IndexGeneration)
            .where(IndexGeneration.agent_group == agent_group)
            .where(IndexGeneration.current)
        ).one_or_none()
        if target is None and cur is not None:
            target = cur.previous
        tgt = session.exec(
            select(IndexGeneration)
            .where(IndexGeneration.agent_group == agent_group)
            .where(IndexGeneration.generation == target)
        ).one_or_none()
        if tgt is None:
            raise BackendError(f"{agent_group} has no generation {target}")
        tgt_id, manifest = tgt.id, tgt.manifest
    # Verify before taking row locks, which would stall searches.
    specs = indexbackend.parse_manifest(manifest)
    for spec in specs:
        indexbackend.check_segment(db.engine, spec, reread=True)
    indexbackend.open_segments(specs, db.engine)
    with db.session() as session:
        # Same lock order as gc_generations.
        gens = session.exec(
            select(IndexGeneration)
            .where(IndexGeneration.agent_group == agent_group)
            .order_by(col(IndexGeneration.id))
            .with_for_update()
        ).all()
        cur = next((g for g in gens if g.current), None)
        tgt = next((g for g in gens if g.id == tgt_id), None)
        # A generation published meanwhile does not matter: the target
        # is what was asked for.
        if tgt is None:
            raise BackendError(f"Generation {target} was deleted meanwhile")
        if cur is not None and cur.id != tgt.id:
            cur.current = False
            session.flush()
        tgt.current = True
        session.commit()
        session.refresh(tgt)
        return tgt


def _inode(path: str | Path) -> Tuple[int, int]:
    st = os.stat(fs_path(str(path)))
    return st.st_dev, st.st_ino


def gc_generations(
    db: Database, agent_group: str, segments_dir: Path, keep: int
) -> List[int]:
    """Delete the generations that are not current, among the newest
    `keep`, or pinned by an unfinished search, then the files in
    `segments_dir` that no remaining generation lists. Callers hold the
    group lock. Gives the deleted generation numbers.

    A search pins the current generation in the transaction that adds its
    `JobAgent` row, whose foreign key on the generation is RESTRICT: if
    GC deletes a generation that a search is pinning, one of the two
    fails instead of the search running on deleted segments.
    """
    if keep < 1:
        raise ValueError("keep must be at least 1")
    with db.session() as session:
        # Same lock order as rollback_generation.
        gens = session.exec(
            select(IndexGeneration)
            .where(IndexGeneration.agent_group == agent_group)
            .order_by(col(IndexGeneration.id))
            .with_for_update()
        ).all()
        newest = sorted(gens, key=lambda g: g.generation, reverse=True)
        keep_ids = {g.id for g in newest[:keep]}
        keep_ids |= {g.id for g in gens if g.current}
        unfinished_jobs = select(Job.internal_id).where(unfinished())
        keep_ids |= set(
            session.exec(
                select(JobAgent.generation_id)
                .where(col(JobAgent.generation_id).in_([g.id for g in gens]))
                .where(col(JobAgent.job_id).in_(unfinished_jobs))
            ).all()
        )
        doomed = [g for g in gens if g.id not in keep_ids]
        kept = [
            spec
            for g in gens
            if g.id in keep_ids
            for spec in indexbackend.parse_manifest(g.manifest)
        ]
        deleted = [int(g.generation) for g in doomed]
        doomed_ids = [g.id for g in doomed]
        if doomed:
            session.execute(
                update(JobAgent)
                .where(col(JobAgent.generation_id).in_(doomed_ids))
                .where(~col(JobAgent.job_id).in_(unfinished_jobs))
                .values(generation_id=None)
                .execution_options(synchronize_session=False)
            )
            session.execute(
                delete(IndexGeneration)
                .where(col(IndexGeneration.id).in_(doomed_ids))
                .execution_options(synchronize_session=False)
            )
        checkpoint("before_gc_commit")
        session.commit()
    checkpoint("after_gc_commit")
    if not kept:
        return deleted  # No generations: nothing tells live files apart.
    try:
        listing = {_inode(p): p for p in segments_dir.glob("*.s2seg")}
        live = {_inode(spec.path) for spec in kept}
    except OSError as exc:
        logging.warning("Not sweeping %s: %s", segments_dir, exc)
        return deleted
    if not live <= listing.keys():
        # Then the generations do not use this directory: sweep nothing.
        logging.warning(
            "Not sweeping %s: live segments elsewhere", segments_dir
        )
        return deleted
    for found, path in listing.items():
        if found not in live:
            path.unlink(missing_ok=True)
    with db.session() as session:
        session.execute(
            delete(VerifiedSegment)
            .where(
                col(VerifiedSegment.path).startswith(
                    f"{segments_dir}/", autoescape=True
                )
            )
            .where(col(VerifiedSegment.path).not_in([s.path for s in kept]))
            .execution_options(synchronize_session=False)
        )
        session.commit()
    return deleted


def store_sample(source: str, store_dir: str) -> str:
    """Write the file at `source` into the sample store, once: gives the
    path of the stored sample, `<store_dir>/<sha256[:2]>/<sha256>-<tag>.zst`
    where the tag stands for the source path. So a stored path belongs to
    one source, and the same content under another name is a sample of
    its own: rules see each name."""
    with open(fs_path(source), "rb") as handle:
        data = handle.read()
    digest = hashlib.sha256(data).hexdigest()
    tag = hashlib.sha256(os.fsencode(source)).hexdigest()[:16]
    folder = Path(os.path.realpath(store_dir)) / digest[:2]
    path = folder / f"{digest}-{tag}{samples.SUFFIX}"
    if path.exists():
        return str(path)
    folder.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(samples.encode(data))
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(tmp, path)  # Never replaces a sample once written.
        except FileExistsError:
            pass
    finally:
        os.unlink(tmp)
    _fsync_dir(folder)
    return str(path)


def add_files(
    db: Database,
    agent_group: str,
    paths: Sequence[str],
    store_dir: Optional[str] = None,
    *,
    force: bool = False,
) -> List[int]:
    """Register files in the group's catalog. With `store_dir` the files
    are written into the sample store, and the stored samples registered
    in their place, once per group and source path. Gives the ids of the
    new rows. For raw files, skip unchanged paths unless forced."""
    if store_dir is None:
        raw = list(dict.fromkeys(os.path.realpath(path) for path in paths))
        stored = db.stored_sources(raw)
        if stored:
            # One path is either a stored sample or a raw file, never both.
            raise BackendError(f"{next(iter(stored))!r} is a stored sample")
        ids = db.register_catalog_files(
            agent_group, [(path, []) for path in raw], skip_unchanged=not force
        )
        if ids and app_config.yarax.file_records and filerecord.usable():
            with db.session() as session:
                added = session.exec(
                    select(CatalogFile.path).where(
                        col(CatalogFile.id).in_(ids)
                    )
                ).all()
            for path in added:
                filerecord.save(db, path, app_config.yarax.max_file_size)
        return ids
    sources = {}
    for path in paths:
        source = os.path.realpath(path)
        sources[store_sample(source, store_dir)] = source
    known = db.stored_sources(list(sources), agent_group)
    entries = [(path, []) for path in sources if path not in known]
    return db.register_catalog_files(agent_group, entries, sources)


def pick_sample_group(sample_roots: dict[str, str]) -> str:
    """Pick the sample disk with the most bytes available to the ingester."""

    def available(group: str) -> int:
        info = os.statvfs(sample_roots[group])
        return info.f_bavail * info.f_frsize

    return max(sorted(sample_roots), key=available)


def place_files(
    db: Database, sample_roots: dict[str, str], paths: Sequence[str]
) -> dict[str, list[int]]:
    """Place new sources together and keep already placed sources on disk."""
    sources = list(dict.fromkeys(os.path.realpath(path) for path in paths))
    by_group: dict[str, list[str]] = {}
    with db.session() as session:
        # Serialize placement without holding the catalog lock during writes.
        session.execute(
            text("SELECT pg_advisory_xact_lock(:key)"), {"key": PLACEMENT_LOCK}
        )
        assigned = {}
        for source, group in session.exec(
            select(CatalogFile.source, CatalogFile.agent_group)
            .where(col(CatalogFile.source).in_(sources))
            .distinct()
        ):
            if (
                group not in sample_roots
                or assigned.get(source, group) != group
            ):
                raise BackendError(
                    f"Cannot place {source!r}: already in {group}"
                )
            assigned[source] = group
        unassigned = [source for source in sources if source not in assigned]
        if unassigned:
            by_group[pick_sample_group(sample_roots)] = unassigned
        for source, group in assigned.items():
            by_group.setdefault(group, []).append(source)
        return {
            group: add_files(db, group, group_sources, sample_roots[group])
            for group, group_sources in by_group.items()
        }


def indexer_main(
    group_id: str, opts: Options, poll_interval: float, once: bool
) -> None:
    db = Database()
    if once:
        drain(db, group_id, opts)
        return
    delay = poll_interval
    while True:
        try:
            did_work = step(db, group_id, opts)
            delay = poll_interval
            if did_work:
                continue
        except Exception:
            logging.exception("Indexing %s failed", group_id)
            delay = min(delay * 2, 300.0)
        sleep(delay)


def positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


# s2 needs chunks of at least a quarter of the average to cover its
# 256-byte window.
MIN_CHUNK_BYTES = 1020


def chunk_bytes(text: str) -> int:
    value = int(text)
    if value < MIN_CHUNK_BYTES:
        raise argparse.ArgumentTypeError(
            f"must be at least {MIN_CHUNK_BYTES} (s2 needs chunks of "
            "at least the 256-byte window)"
        )
    return value


def main(argv: Optional[Sequence[str]] = None) -> None:
    defaults = Options()
    parser = argparse.ArgumentParser(
        description="Manage stage-2 index generations."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    add_p = sub.add_parser(
        "add",
        help="Add files to the catalog.",
        description="Add files to the catalog. Without --store files are "
        "indexed where they are: change one after adding it and searches "
        "can miss it until it is added again.",
    )
    add_p.add_argument("group_id")
    add_p.add_argument("paths", nargs="+")
    add_options = add_p.add_mutually_exclusive_group()
    add_options.add_argument(
        "--store", default=None, help="Keep them zstd-compressed in this dir."
    )
    add_options.add_argument(
        "--force",
        action="store_true",
        help="Register unchanged raw files too.",
    )
    place_p = sub.add_parser(
        "place", help="Add files using the sample disk with most free space."
    )
    place_p.add_argument("paths", nargs="+")
    place_p.add_argument(
        "--sample-root",
        nargs=2,
        action="append",
        required=True,
        metavar=("GROUP", "DIR"),
        help="Existing sample root, once per group.",
    )
    run_p = sub.add_parser("run", help="Index new catalog files into s2.")
    rb_p = sub.add_parser("rollback", help="Make an older generation current.")
    gc_p = sub.add_parser("gc", help="Delete unpinned old generations.")
    for p in (run_p, rb_p, gc_p):
        p.add_argument("group_id", nargs="?", default="default")
    for p in (run_p, gc_p):
        p.add_argument("--data-dir", default=defaults.data_dir)
        p.add_argument(
            "--keep-generations", type=int, default=defaults.keep_generations
        )
    run_p.add_argument("--s2-bin", default=None)
    run_p.add_argument("--batch-size", type=int, default=defaults.batch_size)
    run_p.add_argument(
        "--batch-mib",
        type=positive_int,
        default=defaults.batch_mib,
        help="end a batch once its files hold this many MiB",
    )
    run_p.add_argument("--min-merge", type=int, default=defaults.min_merge)
    run_p.add_argument("--run-mib", type=int, default=None)
    run_p.add_argument("--workers", type=int, default=None)
    run_p.add_argument(
        "--chunk-bytes",
        type=chunk_bytes,
        default=None,
        help="build chunked segments, chunks of about this many bytes "
        f"(at least {MIN_CHUNK_BYTES}), "
        "for the translator's near nodes (they are never compacted)",
    )
    run_p.add_argument("--poll-interval", type=float, default=5.0)
    run_p.add_argument("--once", action="store_true")
    rb_p.add_argument("--generation", type=int, default=None)

    args = parser.parse_args(argv)
    setup_logging(logging.INFO)
    if args.command == "add":
        ids = add_files(
            Database(), args.group_id, args.paths, args.store, force=args.force
        )
        print(f"group={args.group_id} added={len(ids)}")
    elif args.command == "place":
        roots = dict(args.sample_root)
        if len(roots) != len(args.sample_root):
            place_p.error("Specify one sample root per group")
        for group, ids in place_files(Database(), roots, args.paths).items():
            print(f"group={group} added={len(ids)}")
    elif args.command == "run":
        opts = Options(
            data_dir=args.data_dir,
            s2_bin=args.s2_bin,
            batch_size=args.batch_size,
            batch_mib=args.batch_mib,
            min_merge=args.min_merge,
            keep_generations=args.keep_generations,
            run_mib=args.run_mib,
            workers=args.workers,
            chunk_bytes=args.chunk_bytes,
        )
        indexer_main(args.group_id, opts, args.poll_interval, args.once)
    elif args.command == "rollback":
        gen = rollback_generation(Database(), args.group_id, args.generation)
        print(f"group={args.group_id} current_generation={gen.generation}")
    elif args.command == "gc":
        with group_lock(args.data_dir, args.group_id) as (segs, _, _):
            deleted = gc_generations(
                Database(), args.group_id, segs, args.keep_generations
            )
        print(f"group={args.group_id} deleted_generations={deleted}")


if __name__ == "__main__":
    main()
