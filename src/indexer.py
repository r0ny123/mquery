"""The ursadb indexer, compaction, rollback, and pin-aware GC.

Each group's state lives in PostgreSQL (`catalogfile` and `indexgeneration`)
and on disk under `<data_dir>/<group>/` on one filesystem: `segments/` holds
the immutable `.s2seg` files that published generations list, `staging/`
holds the manifest, scratch and output of the one build or compaction in
progress, and `lock` serializes the indexer and GC of the group. The data
dir must be local: the lock is an flock, which NFS does not keep reliably.

Every step is safe to kill with SIGKILL and restart: `ursadb build` resumes from
its scratch directory, a finished staged or placed segment is checked and
reused, and publishing a generation is one PostgreSQL transaction that
refuses if another generation became current (say, by a rollback) since the
step read it. The `ursadb` child inherits the group lock, so an orphaned child
keeps the group locked until it exits.
"""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
from itertools import batched, groupby
import json
import logging
import os
from pathlib import Path
import shutil
import stat
from struct import Struct, error as StructError
import subprocess
import sys
from time import sleep, time, time_ns
from typing import (
    Any,
    Collection,
    Dict,
    Iterator,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
)
import urllib.parse

from sqlalchemy import and_, or_, select as sa_select, text
from sqlmodel import col, delete, select, update

from .config import app_config
from .db import Database, unfinished
from . import samplestore
from .lib import filerecord, indexbackend, samples
from .lib.indexbackend import BackendError, SegmentSpec
from .lib.paths import encodable, fs_path
from .models.generation import CatalogFile, IndexGeneration, VerifiedSegment
from .models.job import Job, JobStatus
from .models.jobagent import JobAgent
from .util import setup_logging

PLACEMENT_LOCK = 0x6D71706C  # "mqpl"
# Exit code of the scrub child when the segment is corrupt. Any other
# exit or signal means the check did not run to the end.
SCRUB_FAILED = 3
RECHECK_LIMIT = 1000
# How long a done search keeps its generation: for its certificate, stored
# right after it ends (a shared sweep has none), and for its canary audits.
CERTIFY_SECONDS = 600
AUDIT_SECONDS = 86400


@dataclass(frozen=True)
class Options:
    data_dir: str | Path = "/var/lib/mquery/s2"
    ursadb_bin: Optional[str] = None
    # A batch ends at this many files or once it holds batch_mib MiB.
    batch_size: int = 100_000
    batch_mib: Optional[int] = 32 * 1024
    # Merge this many segments of the same size class at once.
    min_merge: int = 32
    keep_generations: int = 3
    run_mib: Optional[int] = None
    workers: Optional[int] = None
    # Build chunked segments, chunks of about this many bytes (None: off).
    chunk_bytes: Optional[int] = None
    # Every segment is scrubbed (verified in full) this often, one at a
    # time, at least scrub_interval seconds apart.
    scrub_days: int = app_config.mquery.scrub_days
    scrub_interval: float = 600.0
    # Raw paths stat'd per step on the rolling freshness check.
    recheck_limit: int = RECHECK_LIMIT


def checkpoint(stage: str) -> None:
    """Called where tests kill or interleave a step."""


def resolve_ursadb_bin(ursadb_bin: Optional[str] = None) -> str:
    """The `ursadb` CLI: the argument, else $MQUERY_URSADB_BIN, else on PATH."""
    from_env = os.environ.get("MQUERY_URSADB_BIN")
    found = ursadb_bin or from_env or shutil.which("ursadb")
    if not found:
        raise FileNotFoundError("Cannot find `ursadb`; pass --ursadb-bin")
    return found


def _dir_name(agent_group: str) -> str:
    return urllib.parse.quote(agent_group, safe="._-")


def group_dirs(data_dir: str | Path, agent_group: str) -> Tuple[Path, Path]:
    """`(segments_dir, staging_dir)` of `agent_group`, resolved, so the
    paths stored in manifests do not depend on how data_dir is spelled."""
    if agent_group in ("", ".", ".."):
        raise ValueError(f"Invalid agent group {agent_group!r}")
    base = Path(os.path.realpath(data_dir)) / _dir_name(agent_group)
    for sub in ("segments", "staging"):
        (base / sub).mkdir(parents=True, exist_ok=True)
    return base / "segments", base / "staging"


@contextmanager
def group_lock(
    data_dir: str | Path, agent_group: str
) -> Iterator[Tuple[Path, Path, int]]:
    """Hold the group's lock; gives its dirs and the lock fd. The flock
    belongs to the open file, so an `ursadb` child that inherits the fd keeps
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
    """List `batch` for `ursadb build`; the ids in `stored` are samples of
    the store, which it reads decoded."""
    tmp = manifest_path.with_suffix(".manifest.tmp")
    with open(fs_path(os.fspath(tmp)), "wb") as handle:
        for cid, path in batch:
            _check_manifest_path(path)
            marker = ":zstd" if cid in stored else ""
            packed = samples.locate(path) if cid in stored else None
            if packed is not None:
                path, offset, length = packed
                marker += f"@{offset}+{length}"
            handle.write(f"{cid}{marker}\t{path}\n".encode("utf-8"))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(fs_path(os.fspath(tmp)), fs_path(os.fspath(manifest_path)))
    _fsync_dir(manifest_path.parent)


def _check_manifest_path(path: str) -> None:
    if any(char in path for char in "\n\r\0"):
        raise BackendError(f"Path {path!r} cannot go in a manifest")
    if not encodable(path):
        raise BackendError(f"Path {path!r} is not valid UTF-8")


def _check_input(path: str, *, probe_open: bool = False) -> None:
    _check_manifest_path(path)
    try:
        if not stat.S_ISREG(os.stat(fs_path(path)).st_mode):
            raise OSError("not a regular file")
        if probe_open:
            # A path replaced by a pipe after stat must not block add.
            fd = os.open(fs_path(path), os.O_RDONLY | os.O_NONBLOCK)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OSError("not a regular file")
            finally:
                os.close(fd)
    except OSError as exc:
        raise BackendError(f"Cannot open {path!r}: {exc}") from exc


class _UrsadbCommandError(BackendError):
    def __init__(self, cmd: List[str], code: int, detail: str):
        self.detail = detail
        super().__init__(
            f"{Path(cmd[0]).name} {cmd[1]} failed ({code}): {detail}"
        )


def _run_ursadb(cmd: List[str], lock_fd: Optional[int] = None) -> None:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
        pass_fds=() if lock_fd is None else (lock_fd,),
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip()
        raise _UrsadbCommandError(cmd, proc.returncode, detail)


def _holds(segment: Path, ids: List[int]) -> bool:
    """Whether a recovered segment verifies and holds exactly `ids`."""

    def check(module: Any) -> bool:
        opened = module.open(str(segment))
        if module.select([opened], '"all"') != (ids, True):
            return False
        opened.verify()
        return True

    try:
        return indexbackend.call_ursadb("verify recovered segment", check)
    except BackendError:
        return False


def _remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path, ignore_errors=True)
    else:
        path.unlink(missing_ok=True)


def _clean_staging(staging: Path, key: Optional[str] = None) -> None:
    ours = {f"{key}.manifest", f"{key}.s2seg"}
    ours |= {f"s2-build-{key}.s2seg", f"s2-compact-{key}.s2seg"}
    for entry in staging.iterdir():
        if key is None or entry.name not in ours:
            _remove(entry)


# A size class with this many segments is merged early while they total
# less than SMALL_MERGE_BYTES: a slow trickle of files would otherwise
# leave hundreds of tiny segments, each with its own fixed overhead.
SMALL_MERGE_COUNT = 4
SMALL_MERGE_BYTES = 1 << 30


def compaction_inputs(
    specs: List[SegmentSpec], min_merge: int
) -> List[SegmentSpec]:
    """Pick the first full size class in manifest order. Each class
    covers a factor of two in on-disk bytes. With none full, pick the
    smallest class that holds SMALL_MERGE_COUNT segments of under
    SMALL_MERGE_BYTES in all."""
    classes: dict[int, list[SegmentSpec]] = {}
    sizes: dict[str, int] = {}
    for spec in specs:
        size = spec.size
        if size is None:
            size = os.stat(fs_path(spec.path)).st_size
        sizes[spec.path] = size
        group = classes.setdefault(size.bit_length(), [])
        group.append(spec)
        if len(group) == max(min_merge, 2):
            return group
    early = min(SMALL_MERGE_COUNT, max(min_merge, 2))
    for _, group in sorted(classes.items()):
        if (
            len(group) >= early
            and sum(sizes[spec.path] for spec in group) < SMALL_MERGE_BYTES
        ):
            return group
    return []


def _compaction_kind(
    entry: Tuple[SegmentSpec, Any],
) -> Optional[Tuple[int, int, int, int]]:
    spec, segment = entry
    if not segment.capabilities & indexbackend.CAP_UNITS:
        return None
    # The ursadb v1 header gives the section count and table. The units
    # section (9) starts with the window, min, average and max chunk sizes.
    header = Struct("<8sHH20x")
    section = Struct("<I4xQQ")
    params = Struct("<4I")
    try:
        with open(fs_path(spec.path), "rb") as handle:
            magic, version, count = header.unpack(handle.read(header.size))
            if (magic, version) == (b"URS2SEG\0", 1):
                table = handle.read(section.size * count)
                for section_id, offset, size in section.iter_unpack(table):
                    if section_id == 9 and size >= params.size:
                        handle.seek(offset)
                        return params.unpack(handle.read(params.size))
    except (OSError, StructError, OverflowError) as exc:
        raise BackendError(
            f"Cannot read chunk parameters for {spec.path!r}"
        ) from exc
    raise BackendError(f"Cannot read chunk parameters for {spec.path!r}")


def bounded(
    batch: Sequence[Any], mib: Optional[int], cap: Optional[int] = None
) -> List[Any]:
    """The first rows of `batch`, (id, path, source, size) rows, up to
    the one that brings it to `mib` MiB and short of the one that would
    take it past `cap` MiB; at least one. Sizes not known count as
    nothing."""
    total = 0
    for n, row in enumerate(batch):
        total += row[3] or 0
        if cap is not None and n and total > cap << 20:
            return list(batch[:n])
        if mib is not None and total >= mib << 20:
            return list(batch[: n + 1])
    return list(batch)


# Best effort at keeping `ursadb build` to one merge pass: it merges this
# many runs at once (its --fan-in default), and runs past that in extra
# merge passes on one thread, up to half again the time.
FAN_IN = 256
DEFAULT_RUN_MIB = 128
# Buffered bytes of (gram, file) pairs per input byte: about 1.8 measured
# on executables. Random or packed data can take 7.5; its batches fall
# back to the extra merge passes, slower but the same index.
PAIR_DENSITY = 2
# For the workers' runs and as much again to sort them, within the
# indexer's default 4 GiB.
BUILD_MEMORY_MIB = 2048


def build_workers(opts: Options) -> int:
    """`opts.workers`, else as ursadb counts its workers: one per CPU
    this process may run on, at most 8."""
    if opts.workers is not None:
        return opts.workers
    try:
        return min(len(os.sched_getaffinity(0)), 8)
    except (AttributeError, OSError):  # No affinity call, or not allowed.
        return min(os.cpu_count() or 1, 8)


def _run_budget(workers: int) -> Optional[Tuple[int, int]]:
    """The largest run in MiB the workers can sort within the memory
    budget, and the full runs to plan for in one merge pass; None if
    not even 1 MiB runs fit. The rest is left for the partial runs a
    worker spills when it runs out of files or takes over others': 3
    to 5 per worker measured, though nothing bounds them."""
    if not 0 < workers <= BUILD_MEMORY_MIB // 2:
        return None
    largest = BUILD_MEMORY_MIB // (2 * workers)
    return largest, max(FAN_IN - 4 * workers, FAN_IN // 2)


def batch_cap(opts: Options, workers: int) -> Optional[int]:
    """With no run size set, the MiB of input the largest affordable
    runs should build in one merge pass."""
    budget = _run_budget(workers)
    if opts.run_mib is not None or budget is None:
        return None
    return budget[0] * budget[1] // PAIR_DENSITY


def run_mib(
    batch: Sequence[Any], opts: Options, workers: int
) -> Optional[int]:
    """The run size for building `batch`: `opts.run_mib`, else the
    smallest affordable one that should keep it to one merge pass, or
    None while ursadb's default does."""
    budget = _run_budget(workers)
    if opts.run_mib is not None or budget is None:
        return opts.run_mib
    largest, runs = budget
    pairs = sum(row[3] or 0 for row in batch) * PAIR_DENSITY
    mib = min(max(-(-pairs // (runs << 20)), DEFAULT_RUN_MIB), largest)
    return None if mib == DEFAULT_RUN_MIB else mib


def _make_segment(
    exe: str,
    args: List[str],
    key: str,
    ids: List[int],
    dirs: Tuple[Path, Path, int],
    listed: Set[str],
) -> Tuple[Path, bool]:
    """Run `ursadb <args[0]> <staged> <args[1:]>` and move its output into
    the segments dir, reusing what a killed run of `key` finished. Never
    reuses a segment a generation lists: it may be one rolled back.
    Returns the path and whether `ursadb` built it during this step."""
    segments_dir, staging_dir, lock_fd = dirs
    for placed in sorted(segments_dir.glob(f"{key}-*.s2seg")):
        if str(placed) not in listed and _holds(placed, ids):
            return placed, False
    staged = staging_dir / f"{key}.s2seg"
    if staged.exists():
        # ursadb renames its output into place, so it is complete; a killed
        # run may have left the scratch dir behind.
        if not _holds(staged, ids):
            staged.unlink()
        _remove(staging_dir / f"s2-{args[0]}-{staged.name}")
    built = not staged.exists()
    if built:
        cmd = [exe, args[0], str(staged), *args[1:]]
        _run_ursadb([*cmd, "--scratch", str(staging_dir)], lock_fd)
    # One filesystem: the rename is atomic and leaves the file unchanged.
    placed = segments_dir / f"{key}-{os.urandom(6).hex()}.s2seg"
    os.rename(fs_path(str(staged)), fs_path(str(placed)))
    _fsync_dir(segments_dir)
    return placed, built


def _make_fast_copy(exe: str, segment: Path, lock_fd: int) -> None:
    """Give a new segment its fast copy (`ursadb fast-copy`) if the fast
    dir is set, before it is published, so searches open it with the
    copy. A copy that fails is only logged: the segment is then read on
    its own."""
    copy = indexbackend.fast_copy(segment)
    if copy is None or copy.exists():
        return
    try:
        copy.parent.mkdir(parents=True, exist_ok=True)
        cmd = [exe, "fast-copy", str(segment), str(copy.parent)]
        _run_ursadb(cmd, lock_fd)
    except (BackendError, OSError) as exc:
        logging.warning("No fast copy of %s: %s", segment, exc)


def _build_batch(
    exe: str,
    key: str,
    batch: Sequence[Any],
    dirs: Tuple[Path, Path, int],
    listed: Set[str],
    opts: Options,
    workers: int,
) -> Tuple[Optional[Path], bool, List[int]]:
    """Leave unreadable inputs for the scanner and advance past the batch."""
    inputs, skipped, stored = {}, [], set()
    names: Dict[int, str] = {}
    for cid, path, source, _, retired_ns in batch:
        if retired_ns is not None:
            skipped.append(cid)
            continue
        packed = samples.locate(path) if source is not None else None
        try:
            _check_input(path if packed is None else packed[0])
        except BackendError as exc:
            logging.warning("Skipping index input %d: %s", cid, exc)
            skipped.append(cid)
            continue
        inputs[cid] = path
        if source is not None:
            stored.add(cid)
        if packed is not None:
            # How ursadb names a range of a pack in its errors.
            names[cid] = "{}@{}+{}".format(*packed)
    staging = dirs[1]
    while inputs:
        build_key = key
        if skipped:
            digest = hashlib.sha256(str(sorted(skipped)).encode())
            build_key += f"-{digest.hexdigest()[:12]}"
        _clean_staging(staging, build_key)
        manifest = staging / f"{build_key}.manifest"
        _write_manifest(manifest, list(inputs.items()), stored)
        args = ["build", str(manifest)]
        run = run_mib(batch, opts, workers)
        # A run size chosen here was chosen for these workers.
        chosen = opts.run_mib is None and run is not None
        for flag, value in (
            ("--run-mib", run),
            ("--workers", workers if chosen else opts.workers),
            ("--chunk-bytes", opts.chunk_bytes),
        ):
            if value is not None:
                args += [flag, str(value)]
        try:
            placed, built = _make_segment(
                exe, args, build_key, list(inputs), dirs, listed
            )
        except _UrsadbCommandError as exc:
            # ursadb prefixes open, read and decode errors with the input path.
            # Scratch, output and configuration failures must still fail the step.
            detail = exc.detail.removeprefix("ursadb: ")
            bad = [
                cid
                for cid, path in inputs.items()
                if detail.startswith(f"{names.get(cid, path)}: ")
            ]
            if not bad:
                raise
            for cid in bad:
                del inputs[cid]
            skipped.extend(bad)
            logging.warning("Skipping index input ids %s: %s", bad, exc)
        else:
            return placed, built, sorted(skipped)
    _clean_staging(staging)
    return None, False, sorted(skipped)


def recheck_raw(
    db: Database, agent_group: str, watermark: int, limit: int
) -> int:
    """Stat at most `limit` current raw rows of `agent_group` from the
    cursor kept on the current generation, and register again any path
    whose stamp moved, or that has a stamp now and had none: the new row
    lands in the tail and supersedes the old one. A path that can't be
    stat'd, or that this host sees on another device, is left alone."""
    if watermark <= 0 or limit <= 0:
        return 0
    current = (
        col(IndexGeneration.agent_group) == agent_group,
        col(IndexGeneration.current),
    )
    with db.session() as session:
        start = session.exec(
            select(IndexGeneration.recheck_cursor).where(*current)
        ).one_or_none()
        rows: Sequence[Any] = []
        # From the cursor, and from the start again once it ran off the end.
        for cursor in dict.fromkeys((start or 0, 0)):
            rows = session.exec(
                select(
                    CatalogFile.id,
                    CatalogFile.path,
                    CatalogFile.raw_stamp,
                )
                .where(
                    CatalogFile.agent_group == agent_group,
                    col(CatalogFile.source).is_(None),
                    col(CatalogFile.retired_ns).is_(None),
                    col(CatalogFile.id) > cursor,
                    col(CatalogFile.id) <= watermark,
                )
                .order_by(col(CatalogFile.id))
                .limit(limit)
            ).all()
            if rows:
                break
        session.execute(
            update(IndexGeneration)
            .where(*current)
            .values(recheck_cursor=rows[-1][0] if len(rows) == limit else 0)
        )
        session.commit()
    changed: List[str] = []
    for _, path, raw_stamp in rows:
        try:
            info = os.stat(fs_path(path))
        except OSError:
            continue
        if raw_stamp is None or (
            raw_stamp.split(":", 1)[0] == str(info.st_dev)
            and filerecord.stamp(info) != raw_stamp
        ):
            changed.append(path)
    registered = (
        db.register_catalog_files(agent_group, changed, skip_unchanged=True)
        if changed
        else []
    )
    with db.session() as session:
        session.execute(
            update(IndexGeneration)
            .where(*current)
            .values(raw_rechecked_ns=time_ns())
        )
        session.commit()
    return len(registered)


def step(db: Database, agent_group: str, opts: Options) -> bool:
    """Publish one compaction, or else one batch of new catalog files, as
    the group's next generation, then collect garbage. True if it did."""
    exe = resolve_ursadb_bin(opts.ursadb_bin)
    with group_lock(opts.data_dir, agent_group) as dirs:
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
        merge = []
        for _, run in groupby(
            zip(specs, opened, strict=True), key=_compaction_kind
        ):
            merge = compaction_inputs(
                [spec for spec, _ in run], opts.min_merge
            )
            if merge:
                break
        batch: Sequence[Any] = []
        if not merge:
            recheck_raw(db, agent_group, prev, opts.recheck_limit)
            with db.session() as session:
                batch = session.execute(
                    sa_select(
                        col(CatalogFile.id),
                        col(CatalogFile.path),
                        col(CatalogFile.source),
                        col(CatalogFile.size),
                        col(CatalogFile.retired_ns),
                    )
                    .where(col(CatalogFile.agent_group) == agent_group)
                    .where(col(CatalogFile.id) > prev)
                    .order_by(col(CatalogFile.id))
                    .limit(opts.batch_size)
                ).all()
        # One count for sizing and building, should CPUs change meanwhile.
        workers = build_workers(opts)
        batch = bounded(batch, opts.batch_mib, batch_cap(opts, workers))
        if not merge and not batch:
            _clean_staging(dirs[1])
            return False
        skipped: List[int] = []
        if merge:
            digest = hashlib.sha256(",".join(s.sha256 for s in merge).encode())
            key = f"compact-{prev}-{digest.hexdigest()[:12]}"
            _clean_staging(dirs[1], key)
            inputs = indexbackend.open_segments(merge, db.engine)
            ids, _ = indexbackend.call_ursadb(
                "select", lambda m: m.select(inputs, '"all"')
            )
            args = ["compact", *(s.path for s in merge)]
            merged = set(merge)
            watermark, kept = prev, [s for s in specs if s not in merged]
            placed, built = _make_segment(exe, args, key, ids, dirs, listed)
            # Check that compact opened the same inputs we verified.
            try:
                same = indexbackend.open_segments(merge, db.engine) == inputs
            except BackendError:
                same = False
            if not same:
                placed.unlink()
                raise BackendError("A segment changed while it was merged")
        else:
            watermark, kept = batch[-1][0], specs
            key = f"delta-{prev}-{watermark}"
            placed, built, skipped = _build_batch(
                exe, key, batch, dirs, listed, opts, workers
            )
        if placed is not None:
            _make_fast_copy(exe, placed, dirs[2])
        checkpoint("before_publish")
        gen = db.publish_generation(
            agent_group,
            watermark,
            kept if placed is None else [*kept, placed],
            expected=current.id if current is not None else 0,
            not_indexed=skipped,
            built_segment=placed if built else None,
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


def _retained_specs(db: Database, agent_group: str) -> List[SegmentSpec]:
    """The segments of every retained generation, once each."""
    with db.session() as session:
        found = {
            spec
            for manifest in session.exec(
                select(IndexGeneration.manifest).where(
                    IndexGeneration.agent_group == agent_group
                )
            )
            for spec in indexbackend.parse_manifest(manifest)
        }
    return sorted(found, key=lambda spec: spec.path)


def due_for_scrub(
    specs: Collection[SegmentSpec],
    scrub_days: float,
    now: float,
    exclude: Collection[str] = (),
) -> Optional[SegmentSpec]:
    """The segment scrubbed longest ago, if it is past its period."""
    oldest = None
    for spec in specs:
        if spec.path in exclude:
            continue
        last = indexbackend.scrub_state(spec.path).last
        if last <= now - scrub_days * 86400 and (
            oldest is None or (last, spec.path) < oldest[:2]
        ):
            oldest = (last, spec.path, spec)
    return oldest[2] if oldest else None


def verify_for_scrub(spec: SegmentSpec) -> Optional[str]:
    """Verify one segment in full (this is what the scrub child runs).
    Needs no lock: a segment is never changed after it is published.
    Gives the failure, None when it passed."""
    try:
        checked, _, _ = indexbackend.verify_segment(spec.path)
        if checked.sha256 != spec.sha256:
            raise BackendError(f"Segment {spec.path!r} sha256 mismatch")
    except (BackendError, OSError) as exc:
        return str(exc) or type(exc).__name__
    return None


def record_scrub(
    db: Database,
    agent_group: str,
    opts: Options,
    spec: SegmentSpec,
    failure: Optional[str],
    stamp: str,
) -> bool:
    """Write the result of a scrub of the file `stamp` describes. Takes
    the group lock only for this, and drops the result of a segment that
    went away or changed meanwhile. Gives whether it was recorded."""
    with group_lock(opts.data_dir, agent_group):
        if spec not in _retained_specs(db, agent_group):
            return False
        try:
            now_stamp = indexbackend._stamp(indexbackend._identity(spec.path))
        except OSError:
            return False
        if stamp != now_stamp:
            return False  # Not the file that was checked.
        if failure is not None:
            logging.error("Scrubbing %s failed: %s", spec.path, failure)
        indexbackend.write_scrub_receipt(
            spec.path, None if failure is None else (stamp, failure)
        )
    return True


class Scrubber:
    """Scrubs in a child process, at most once per `opts.scrub_interval`
    seconds however busy the indexer is. Neither the verification nor the
    wait for it holds the group lock or stops indexing. This is the one
    way a segment is verified for a scrub."""

    def __init__(self, db: Database, agent_group: str, opts: Options):
        self.db, self.group, self.opts = db, agent_group, opts
        self.next_at = 0.0
        self.running: Optional[Tuple[Any, SegmentSpec, str]] = None
        # Segments whose verifier died; tried again after the others.
        self.unfinished: Set[str] = set()

    def _launch(self, spec: SegmentSpec) -> Any:
        # By module name with the package's parent on the path, so that
        # neither the working directory nor how this process was started
        # (`-m`, a script) matters.
        module = __spec__.name if __spec__ else __name__
        root = Path(__file__).resolve().parents[module.count(".")]
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            filter(None, [str(root), env.get("PYTHONPATH")])
        )
        return subprocess.Popen(
            [
                sys.executable,
                "-m",
                module,
                "scrub-verify",
                spec.path,
                "--sha256",
                spec.sha256,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )

    def start(self, spec: SegmentSpec) -> bool:
        """Start verifying `spec`. The file is stamped before the child
        reads it, so the result is held to the file that was checked."""
        try:
            stamp = indexbackend._stamp(indexbackend._identity(spec.path))
            self.running = (self._launch(spec), spec, stamp)
        except OSError as exc:
            logging.warning("Cannot scrub %s: %s", spec.path, exc)
            self.unfinished.add(spec.path)
            return False
        return True

    def _finish(self) -> None:
        assert self.running is not None
        proc, spec, stamp = self.running
        self.running = None
        _, err = proc.communicate()
        failure = None
        if proc.returncode == SCRUB_FAILED:
            failure = (err or "").strip()[-1000:] or "verification failed"
        elif proc.returncode != 0:
            # Killed, out of memory, could not start: that says nothing
            # of the segment. No receipt; it is tried again.
            logging.warning(
                "Scrub of %s did not finish (verifier exited with %s): %s",
                spec.path,
                proc.returncode,
                (err or "").strip()[-300:],
            )
            self.unfinished.add(spec.path)
            return
        record_scrub(self.db, self.group, self.opts, spec, failure, stamp)

    def tick(self, now: Optional[float] = None) -> None:
        now = time() if now is None else now
        if self.running is not None:
            if self.running[0].poll() is None:
                return
            self._finish()
        if now < self.next_at:
            return
        self.next_at = now + self.opts.scrub_interval
        specs = _retained_specs(self.db, self.group)
        overdue = indexbackend.scrub_overdue(specs, self.opts.scrub_days, now)
        if overdue:
            logging.warning(
                "%s: %s segments are overdue for a scrub (more than twice "
                "every %s days)",
                self.group,
                len(overdue),
                self.opts.scrub_days,
            )
        spec = due_for_scrub(specs, self.opts.scrub_days, now, self.unfinished)
        if spec is None and self.unfinished:
            self.unfinished.clear()
            spec = due_for_scrub(specs, self.opts.scrub_days, now)
        if spec is not None:
            self.start(spec)


def scrub_all(
    db: Database, agent_group: str, opts: Options, force: bool = False
) -> int:
    """Scrub every segment that is due (or every one with `force`), the
    most overdue first, one child at a time. Gives how many finished."""
    now = time()
    scrubber = Scrubber(db, agent_group, opts)
    todo = sorted(
        (
            (indexbackend.scrub_state(spec.path).last, spec.path, spec)
            for spec in _retained_specs(db, agent_group)
        ),
        key=lambda row: row[:2],
    )
    done = 0
    for last, _, spec in todo:
        if not force and last > now - opts.scrub_days * 86400:
            continue
        if scrubber.start(spec):
            scrubber._finish()
            done += spec.path not in scrubber.unfinished
    return done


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
    `keep`, or pinned by a search that needs it, then the files in
    `segments_dir` that no remaining generation lists. Callers hold the
    group lock. Gives the deleted generation numbers.

    An unfinished search needs its generation, and so does a done one, for
    a while, until its certificate is stored and its canary audits ran.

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
        ended_ago = db._clock(session) - col(Job.finished)
        needed = or_(
            unfinished(),
            and_(
                col(Job.status) == JobStatus.done,
                or_(
                    and_(
                        col(Job.certificate).is_(None),
                        ended_ago < CERTIFY_SECONDS,
                    ),
                    and_(
                        col(JobAgent.canary_attempts).is_not(None),
                        ended_ago < AUDIT_SECONDS,
                    ),
                ),
            ),
        )
        pins = (
            select(JobAgent.id)
            .join(Job, col(Job.internal_id) == JobAgent.job_id)
            .where(col(JobAgent.generation_id).in_([g.id for g in gens]))
            .where(needed)
        )
        keep_ids |= set(
            session.exec(
                select(JobAgent.generation_id).where(
                    col(JobAgent.id).in_(pins)
                )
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
                .where(~col(JobAgent.id).in_(pins))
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
            indexbackend.scrub_receipt(path).unlink(missing_ok=True)
            path.unlink(missing_ok=True)
    # Copies of deleted segments, and temp files of killed copiers: a
    # copier holds the group lock, so none is running now.
    root = app_config.mquery.ursadb_fast_dir
    fast = Path(root) / _dir_name(agent_group) if root else None
    names = {f"{Path(spec.path).name}.fast" for spec in kept}
    try:
        for path in fast.glob("*.fast*") if fast else ():
            if path.name not in names:
                path.unlink(missing_ok=True)
    except OSError as exc:
        logging.warning("Not sweeping %s: %s", fast, exc)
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


# Files registered in one transaction. Postgres takes at most 65,535
# parameters in a query.
ADD_BATCH = 10_000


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
    for path in paths:
        _check_manifest_path(path)
    raw = list(dict.fromkeys(os.path.realpath(path) for path in paths))
    for path in raw:
        _check_input(path, probe_open=True)
    if store_dir is None:
        stored = db.stored_sources(raw)
        if stored:
            # One path is either a stored sample or a raw file, never both.
            raise BackendError(f"{next(iter(stored))!r} is a stored sample")
        ids = db.register_catalog_files(
            agent_group, raw, skip_unchanged=not force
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
    _check_manifest_path(store_dir)
    return samplestore.store_samples(db, agent_group, raw, store_dir)


def list_files(paths: Sequence[str]) -> Tuple[List[str], List[str]]:
    """`paths` with each folder replaced by the files under it, and what
    under those folders cannot be added. Symlinks in them are skipped."""
    files, bad = [], []

    def refuse(exc: OSError) -> None:
        bad.append(str(BackendError(f"Cannot list folder: {exc}")))

    for path in paths:
        if not os.path.isdir(path):
            _check_input(path, probe_open=True)
            files.append(os.path.realpath(path))
            continue
        top = os.path.realpath(path)
        for folder, folders, names in os.walk(top, onerror=refuse):
            folders.sort()
            for name in sorted(names):
                file = os.path.join(folder, name)
                if os.path.islink(file):
                    continue
                try:
                    _check_input(file, probe_open=True)
                except BackendError as exc:
                    bad.append(str(exc))
                else:
                    files.append(file)
    return list(dict.fromkeys(files)), bad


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
    scrubber = Scrubber(db, group_id, opts)
    delay = poll_interval
    while True:
        try:
            scrubber.tick()
        except Exception:
            logging.exception("Scrubbing %s failed", group_id)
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


# ursadb needs chunks of at least a quarter of the average to cover its
# 256-byte window.
MIN_CHUNK_BYTES = 1020


def chunk_bytes(text: str) -> int:
    value = int(text)
    if value < MIN_CHUNK_BYTES:
        raise argparse.ArgumentTypeError(
            f"must be at least {MIN_CHUNK_BYTES} (ursadb needs chunks of "
            "at least the 256-byte window)"
        )
    return value


def main(argv: Optional[Sequence[str]] = None) -> None:
    defaults = Options()
    parser = argparse.ArgumentParser(description="Manage index generations.")
    sub = parser.add_subparsers(dest="command", required=True)
    add_p = sub.add_parser(
        "add",
        help="Add files to the catalog.",
        description="Add files to the catalog. Without --store files are "
        "indexed where they are: change one after adding it and searches "
        "can miss it until it is added again.",
    )
    add_p.add_argument("group_id")
    add_p.add_argument("paths", nargs="+", help="Files, or folders of them.")
    add_options = add_p.add_mutually_exclusive_group()
    add_options.add_argument(
        "--store",
        default=None,
        help="Keep them zstd-compressed in the packs of this sample store.",
    )
    add_options.add_argument(
        "--force",
        action="store_true",
        help="Register unchanged raw files too.",
    )
    retire_p = sub.add_parser(
        "retire", help="Exclude catalog files from future searches and builds."
    )
    retire_p.add_argument(
        "paths", nargs="+", help="Catalog or original paths."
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
    run_p = sub.add_parser("run", help="Index new catalog files into ursadb.")
    rb_p = sub.add_parser("rollback", help="Make an older generation current.")
    gc_p = sub.add_parser("gc", help="Delete unpinned old generations.")
    for p in (run_p, rb_p, gc_p):
        p.add_argument("group_id", nargs="?", default="default")
    for p in (run_p, gc_p):
        p.add_argument("--data-dir", default=defaults.data_dir)
        p.add_argument(
            "--keep-generations", type=int, default=defaults.keep_generations
        )
    run_p.add_argument("--ursadb-bin", default=None)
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
        "for the translator's near nodes",
    )
    run_p.add_argument("--poll-interval", type=float, default=5.0)
    run_p.add_argument(
        "--scrub-days",
        type=positive_int,
        default=defaults.scrub_days,
        help="days between full verification passes in idle time",
    )
    run_p.add_argument(
        "--scrub-interval",
        type=float,
        default=defaults.scrub_interval,
        help="seconds between scrubs of one segment each, busy or idle",
    )
    run_p.add_argument("--once", action="store_true")
    scrub_p = sub.add_parser(
        "scrub",
        help="Verify due segments in full, or report scrub status.",
        description="Verify the segments that are due in full, without "
        "holding the group lock while it reads them.",
    )
    scrub_p.add_argument("group_id", nargs="?", default="default")
    scrub_p.add_argument("--data-dir", default=defaults.data_dir)
    scrub_p.add_argument(
        "--scrub-days", type=positive_int, default=defaults.scrub_days
    )
    scrub_p.add_argument(
        "--all", action="store_true", help="scrub every segment now"
    )
    scrub_p.add_argument(
        "--status",
        action="store_true",
        help="print failed and overdue segments, and exit 1 on a failure",
    )
    store_help = {
        "migrate-store": "Move the samples of a store kept a file each into "
        "its packs. Stopped, it carries on when run again.",
        "compact-store": "Rewrite the packs of a store that are mostly "
        "retired samples, and delete them.",
        "verify-store": "Check every packed sample of a store against its "
        "name and catalog size; exit 1 on a failure.",
    }
    for name, about in store_help.items():
        store_p = sub.add_parser(name, help=about, description=about)
        store_p.add_argument("store")
        if name != "verify-store":
            store_p.add_argument(
                "--data-dir",
                default=defaults.data_dir,
                help="The indexer's data dir: builds in progress are waited for.",
            )
    verify_p = sub.add_parser("scrub-verify", help=argparse.SUPPRESS)
    verify_p.add_argument("path")
    verify_p.add_argument("--sha256", required=True)
    rb_p.add_argument("--generation", type=int, default=None)

    args = parser.parse_args(argv)
    setup_logging(logging.INFO)
    if args.command == "add":
        db, added = Database(), 0
        try:
            paths, bad = list_files(args.paths)
            for problem in bad:
                print(problem, file=sys.stderr)
            for batch in batched(paths, ADD_BATCH):
                added += len(
                    add_files(
                        db, args.group_id, batch, args.store, force=args.force
                    )
                )
        except (BackendError, OSError) as exc:
            add_p.error(f"{exc} (added {added} files before it)")
        print(f"group={args.group_id} added={added}")
        if bad:
            sys.exit(1)
    elif args.command == "retire":
        paths = list(
            dict.fromkeys(os.path.realpath(path) for path in args.paths)
        )
        retired = Database().retire_catalog_files(paths)
        print(f"retired={retired}")
    elif args.command == "place":
        roots = dict(args.sample_root)
        if len(roots) != len(args.sample_root):
            place_p.error("Specify one sample root per group")
        for group, ids in place_files(Database(), roots, args.paths).items():
            print(f"group={group} added={len(ids)}")
    elif args.command == "run":
        opts = Options(
            data_dir=args.data_dir,
            ursadb_bin=args.ursadb_bin,
            batch_size=args.batch_size,
            batch_mib=args.batch_mib,
            min_merge=args.min_merge,
            keep_generations=args.keep_generations,
            run_mib=args.run_mib,
            workers=args.workers,
            chunk_bytes=args.chunk_bytes,
            scrub_days=args.scrub_days,
            scrub_interval=args.scrub_interval,
        )
        indexer_main(args.group_id, opts, args.poll_interval, args.once)
    elif args.command == "scrub-verify":
        failure = verify_for_scrub(SegmentSpec(args.path, args.sha256))
        if failure is not None:
            print(failure, file=sys.stderr)
            sys.exit(SCRUB_FAILED)
    elif args.command == "scrub":
        db = Database()
        scrub_opts = Options(
            data_dir=args.data_dir, scrub_days=args.scrub_days
        )
        if args.status:
            report = indexbackend.scrub_report(db, args.scrub_days)
            print(json.dumps(report, indent=2))
            sys.exit(1 if report["failed"] else 0)
        done = scrub_all(db, args.group_id, scrub_opts, args.all)
        print(f"group={args.group_id} scrubbed={done}")
    elif args.command in store_help:
        try:
            if args.command == "migrate-store":
                moved = samplestore.migrate_store(
                    Database(), args.store, args.data_dir
                )
                print(f"moved={moved}")
            elif args.command == "compact-store":
                packs, freed = samplestore.compact_store(
                    Database(), args.store, args.data_dir
                )
                print(f"deleted_packs={packs} freed_bytes={freed}")
            else:
                bad = samplestore.verify_store(Database(), args.store)
                for path, problem in bad:
                    print(f"{path}\t{problem}")
                if bad:
                    sys.exit(1)
        except BackendError as exc:
            parser.error(str(exc))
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
