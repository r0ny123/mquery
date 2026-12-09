"""Writing the sample store's packs, and keeping them: moving a store
kept a file per sample into packs, compacting packs, and verifying them.

A packed sample's catalog path names its range (samples.locate), so
moving one changes its path: migrate_store and compact_store rewrite the
catalog rows and the matches of the samples they move in the commit that
moves them, and refuse to run while a search is running, which could
still hold the old paths. That commit waits for the index builds that
read paths before it (see _fence), and is refused while a livehunt step
holds a sample it moves.
"""

import fcntl
import hashlib
import logging
import os
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Dict, Generator, Iterator, List, Sequence, Tuple

from sqlalchemy import or_, text
from sqlmodel import Session, col, select

from .db import CLAIMED, QUEUED, STAGED, WAITING, Database, unfinished
from .lib import samples
from .lib.indexbackend import BackendError
from .lib.paths import encode_path, fs_path
from .models.generation import CatalogFile
from .models.job import Job, JobStatus
from .models.jobdataset import JobDelivery

# A pack is rewritten once this share of it holds no live sample.
DEAD_SHARE = 0.25
JOURNAL = "migrating"
UNNAMED = (
    "no catalog row names this pack (safe to delete once you have checked "
    "that no row names it by another path)"
)


def store_samples(
    db: Database, agent_group: str, sources: Sequence[str], store_dir: str
) -> List[int]:
    """Append the files at `sources` to the store's packs and register
    them in the group's catalog, in that order, so that catalog id order
    is pack order. A source whose content the group has as an active
    sample already is left out: a stored path belongs to one source, and
    the same content under another name is a sample of its own. Gives
    the ids of the new rows."""
    have: Dict[str, set] = {}
    added: Dict[str, str] = {}
    with samples.PackWriter(store_dir) as writer:
        # Under the pack lock, so that two adds of a source store it once.
        for path, source in _active_stored(db, agent_group, sources):
            have.setdefault(source, set()).add(Path(path).name)
        for source in sources:
            try:
                with open(fs_path(source), "rb") as handle:
                    data = handle.read()
            except OSError as exc:
                raise BackendError(f"Cannot read {source!r}: {exc}") from exc
            digest = hashlib.sha256(data).hexdigest()
            name = samples.store_filename(digest, source)
            if name in have.setdefault(source, set()):
                continue
            have[source].add(name)
            added[writer.append(samples.encode(data), name)] = source
        writer.sync()
        # Still under the pack lock: ids are handed out in pack order.
        return db.register_catalog_files(agent_group, list(added), added)


def _active_stored(
    db: Database, agent_group: str, sources: Sequence[str]
) -> List[Tuple[str, str]]:
    with db.session() as session:
        rows = session.exec(
            select(CatalogFile.path, CatalogFile.source).where(
                CatalogFile.agent_group == agent_group,
                col(CatalogFile.source).in_(list(sources)),
                col(CatalogFile.retired_ns).is_(None),
            )
        ).all()
    return [(path, source) for path, source in rows if source is not None]


def _refuse_if_busy(db: Database) -> None:
    """A livehunt's standing job runs for good: _commit_moves fences it."""
    with db.session() as session:
        busy = select(Job.internal_id).where(unfinished(), ~col(Job.livehunt))
        if session.exec(busy).first():
            raise BackendError(
                "A search is running: stop the workers and let searches "
                "finish or cancel them first"
            )


def _bounds(prefix: str) -> Tuple[str, str]:
    """The paths that start with `prefix`, which ends with "/", are the
    ones in [low, high): a range of the path index."""
    raw = encode_path(prefix)
    high = raw[:-1] + bytes([raw[-1] + 1])
    return prefix, high.decode("utf-8", "surrogateescape")


def _under(prefix: str):
    """Catalog rows of stored samples whose path starts with `prefix`."""
    low, high = _bounds(prefix)
    path = col(CatalogFile.path)
    return col(CatalogFile.source).is_not(None), path >= low, path < high


def _repath(session: Session, moved: Dict[str, str]) -> List[int]:
    """Point every catalog row and match at an old path to its new one.
    Gives the ids of the catalog rows."""
    session.execute(
        text("CREATE TEMP TABLE moved (old bytea, new bytea) ON COMMIT DROP")
    )
    session.execute(
        text("INSERT INTO moved VALUES (:old, :new)"),
        [
            {"old": encode_path(old), "new": encode_path(new)}
            for old, new in moved.items()
        ],
    )
    session.execute(text("ANALYZE moved"))  # So match is read by its index.
    ids = session.execute(
        text(
            "UPDATE catalogfile c SET path = m.new FROM moved m "
            "WHERE c.path = m.old AND c.source IS NOT NULL RETURNING c.id"
        )
    ).scalars()
    session.execute(
        text(
            "UPDATE match t SET file = m.new FROM moved m WHERE t.file = m.old"
        )
    )
    return list(ids)


def _groups(data_dir: str) -> List[Path]:
    """The index groups under the indexer's `data_dir`."""
    base = Path(os.path.realpath(data_dir))
    found = (
        sorted(p for p in base.iterdir() if p.is_dir())
        if base.is_dir()
        else []
    )
    if not found:
        raise BackendError(
            f"No index group under {base}: give the indexer's --data-dir"
        )
    return found


@contextmanager
def _fence(groups: List[Path]) -> Generator[None, None, None]:
    """Hold the lock of every index group: an index build holds it from
    reading its batch's paths until it is published."""
    with ExitStack() as stack:
        for group in groups:
            fd = os.open(
                fs_path(str(group / "lock")), os.O_RDWR | os.O_CREAT, 0o600
            )
            stack.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield


def _refuse_if_held(session: Session, ids: Sequence[int]) -> None:
    held = select(JobDelivery.id).where(
        col(JobDelivery.state).in_([STAGED, WAITING, QUEUED, CLAIMED]),
        col(JobDelivery.candidate_ids).bool_op("&&")(list(ids)),
    )
    if session.exec(held).first():
        raise BackendError(
            "A livehunt step holds samples this would move: let the "
            "workers catch up, then run this again"
        )


def _commit_moves(
    db: Database, moved: Dict[str, str], groups: List[Path]
) -> None:
    """Commit the moves, durably, before their old bytes are deleted."""
    if not moved:
        return
    with _fence(groups), db.session() as session:
        db._synchronous(session)
        # No livehunt step is queued meanwhile: that takes the lock of its
        # standing job. Only those, in id order, as lease() takes them.
        session.exec(
            select(Job.internal_id)
            .where(col(Job.livehunt), Job.status == JobStatus.processing)
            .order_by(col(Job.internal_id))
            .with_for_update()
        ).all()
        _refuse_if_held(session, _repath(session, moved))
        session.commit()


def _legacy_rows(
    db: Database, root: str, after: int, limit: int
) -> List[Tuple[int, str]]:
    low, high = _bounds(f"{root}/{samples.PACKS}/")
    path = col(CatalogFile.path)
    with db.session() as session:
        rows = session.exec(
            select(CatalogFile.id, CatalogFile.path)
            .where(*_under(f"{root}/"), col(CatalogFile.id) > after)
            .where(or_(path < low, path >= high))
            .order_by(col(CatalogFile.id))
            .limit(limit)
        ).all()
    return [(cid, path) for cid, path in rows]


def _unlink(paths: Sequence[str]) -> None:
    for path in paths:
        try:
            os.unlink(fs_path(path))
            os.rmdir(fs_path(os.path.dirname(path)))
        except OSError:
            pass  # Gone already, or a directory that still holds files.


def _finish_journal(db: Database, journal: Path) -> None:
    """Delete the files a stopped migration moved and did not delete."""
    if not journal.exists():
        return
    listed = journal.read_bytes().decode("utf-8", "surrogateescape")
    old = [path for path in listed.split("\n") if path]
    with db.session() as session:
        kept = set(
            session.exec(
                select(CatalogFile.path).where(col(CatalogFile.path).in_(old))
            ).all()
        )
    _unlink([path for path in old if path not in kept])
    journal.unlink()


def _write_journal(journal: Path, moved: Dict[str, str]) -> None:
    with open(fs_path(str(journal)), "wb") as handle:
        handle.write(encode_path("\n".join(moved)))
        handle.flush()
        os.fsync(handle.fileno())


def migrate_store(
    db: Database, store_dir: str, data_dir: str, batch: int = 1000
) -> int:
    """Move the samples of the store at `store_dir` that are kept a file
    each into its packs, as they are, in catalog id order. Each batch is
    made durable, then its rows and matches point to the packs in one
    commit, then the old files are deleted. Stopped at any point, it
    carries on where it stopped when run again. Gives the number of
    files moved."""
    _refuse_if_busy(db)
    groups = _groups(data_dir)
    root = os.path.realpath(store_dir)
    total, after = 0, 0
    with samples.PackWriter(root) as writer:
        journal = writer.dir / JOURNAL
        _finish_journal(db, journal)
        while rows := _legacy_rows(db, root, after, batch):
            after = rows[-1][0]
            with db.session() as session:
                _refuse_if_held(session, [cid for cid, _ in rows])
            moved: Dict[str, str] = {}
            with _undo_copies(db, writer, moved):
                for _, path in rows:
                    if path in moved:
                        continue
                    try:
                        with open(fs_path(path), "rb") as handle:
                            data = handle.read()
                    except OSError as exc:
                        logging.warning("Not moving %s: %s", path, exc)
                        continue
                    moved[path] = writer.append(data, Path(path).name)
                _write_journal(journal, moved)
                writer.sync()  # The packs, and the journal's directory.
                _commit_moves(db, moved, groups)
            _unlink(list(moved))
            journal.unlink()
            total += len(moved)
    return total


def _pack_paths(db: Database, pack: str) -> Dict[str, bool]:
    """The paths of the samples in `pack`, and whether any catalog row at
    each is active."""
    live: Dict[str, bool] = {}
    with db.session() as session:
        for path, retired_ns in session.exec(
            select(CatalogFile.path, CatalogFile.retired_ns).where(
                *_under(f"{pack}/")
            )
        ):
            live[path] = live.get(path, False) or retired_ns is None
    return live


def _named(db: Database, root: str) -> bool:
    """Whether a catalog row names a pack of the store at `root`."""
    with db.session() as session:
        found = select(CatalogFile.id).where(
            *_under(f"{root}/{samples.PACKS}/")
        )
        return session.exec(found.limit(1)).first() is not None


def _has_row(db: Database, path: str) -> bool:
    with db.session() as session:
        found = select(CatalogFile.id).where(CatalogFile.path == path)
        return session.exec(found.limit(1)).first() is not None


def _require_named(db: Database, root: str, numbers: Sequence[int]) -> None:
    if numbers and not _named(db, root):
        raise BackendError(
            f"No catalog row names a pack of {root}: give the store by "
            "the path it was added with, and check the database"
        )


@contextmanager
def _undo_copies(
    db: Database, writer: samples.PackWriter, moved: Dict[str, str]
) -> Generator[None, None, None]:
    """Drop what the block appended to the packs if it fails, unless a row
    names the copies: the commit can fail after it is made."""
    mark = writer.number, writer.size
    try:
        yield
    except BaseException:
        if not moved or not _has_row(db, next(iter(moved.values()))):
            writer.rewind(*mark)
        raise


def _by_offset(paths: Iterator[str]) -> List[Tuple[str, int, int]]:
    found = []
    for path in paths:
        located = samples.locate(path)
        if located is not None:
            found.append((path, located[1], located[2]))
    return sorted(found, key=lambda entry: entry[1])


def compact_store(
    db: Database, store_dir: str, data_dir: str
) -> Tuple[int, int]:
    """Rewrite the packs of the store at `store_dir` of which at least
    DEAD_SHARE holds no active sample (retired, or bytes no path names),
    copying their active samples into a new pack in the order they were,
    and delete them. Catalog rows of retired samples that were not
    copied are left naming the deleted pack. A pack no catalog row names
    is kept. Gives the number of packs deleted and the bytes freed."""
    _refuse_if_busy(db)
    groups = _groups(data_dir)
    root = os.path.realpath(store_dir)
    deleted = freed = 0
    with samples.PackWriter(root) as writer:
        numbers = sorted(samples.pack_numbers(writer.dir))
        _require_named(db, root, numbers)
        for number in numbers:
            pack = str(writer.dir / f"{number:08d}.pack")
            size = os.stat(fs_path(pack)).st_size
            rows = _pack_paths(db, pack)
            if size and not rows:
                logging.warning("Keeping %s: no catalog row names it", pack)
                continue
            live = _by_offset(p for p, on in rows.items() if on)
            used = sum(
                len(samples.record(Path(path).name)) + length
                for path, _, length in live
            )
            if size == 0 or (live and size - used < DEAD_SHARE * size):
                continue
            with db.session() as session:
                ids = select(CatalogFile.id).where(*_under(f"{pack}/"))
                _refuse_if_held(session, session.exec(ids).all())
            if not deleted:
                # Past the last pack, so that a deleted pack's number,
                # which retired rows may still name, is never given again.
                writer.fresh()
            moved: Dict[str, str] = {}
            with _undo_copies(db, writer, moved):
                fd = os.open(fs_path(pack), os.O_RDONLY)
                try:
                    for path, offset, length in live:
                        data = samples.read_range(fd, offset, length)
                        moved[path] = writer.append(data, Path(path).name)
                finally:
                    os.close(fd)
                writer.sync()
                _commit_moves(db, moved, groups)
            os.unlink(fs_path(pack))
            deleted += 1
            freed += size - used
    return deleted, freed


def verify_store(db: Database, store_dir: str) -> List[Tuple[str, str]]:
    """Read every packed sample of the store at `store_dir`, a pack at a
    time in pack order, and check that it decodes to the bytes its name
    has the sha256 of, and to the length its catalog rows say. Gives
    (path, problem) for each one that does not, for each active sample
    whose pack is gone, and for each pack no catalog row names."""
    root = os.path.realpath(store_dir)
    packs = Path(root) / samples.PACKS
    bad: List[Tuple[str, str]] = []
    numbers = sorted(samples.pack_numbers(packs)) if packs.is_dir() else []
    for number in numbers:
        pack = str(packs / f"{number:08d}.pack")
        with db.session() as session:
            sizes = dict(
                session.exec(
                    select(CatalogFile.path, CatalogFile.size).where(
                        *_under(f"{pack}/")
                    )
                ).all()
            )
        if not sizes and os.stat(fs_path(pack)).st_size:
            bad.append((pack, UNNAMED))
        fd = os.open(fs_path(pack), os.O_RDONLY)
        try:
            for path, offset, length in _by_offset(iter(sizes)):
                try:
                    data = samples.decode(
                        samples.read_range(fd, offset, length)
                    )
                except (OSError, samples.Damaged) as exc:
                    bad.append((path, f"unreadable: {exc}"))
                    continue
                digest = (
                    Path(path).name.split("-")[0].removesuffix(samples.SUFFIX)
                )
                if hashlib.sha256(data).hexdigest() != digest:
                    bad.append((path, "sha256 mismatch"))
                elif sizes[path] is not None and sizes[path] != len(data):
                    bad.append((path, "size mismatch"))
        finally:
            os.close(fd)
    with db.session() as session:
        active = session.exec(
            select(CatalogFile.path)
            .where(*_under(f"{packs}/"), col(CatalogFile.retired_ns).is_(None))
            .execution_options(yield_per=10000)
        )
        for path in active:
            found = samples.locate(path)
            if found and not os.path.exists(fs_path(found[0])):
                bad.append((path, "pack missing"))
    return bad
