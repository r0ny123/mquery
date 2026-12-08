"""The stage-2 ("s2") index: an immutable generation of segments, queried
in-process with s2py, plus a direct scan of the catalog files above the
generation's watermark (the tail).

Soundness rule: any binding error, deadline, manifest defect or checksum
failure raises `BackendError`, which fails the step; a search without a
stored IR widens to a full scan. Never fewer candidates than the index
promises.
"""

import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import stat
import threading
from time import monotonic, monotonic_ns
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple

from sqlalchemy import BigInteger, String, and_, any_, func, literal, or_, text
from sqlalchemy import select as sa_select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlmodel import Session, col, select

from ..models.generation import CatalogFile, IndexGeneration
from ..models.job import Job
from ..models.jobdataset import SELECT_PART
from ..models.yarax import YaraxJob
from .paths import fs_path

S2 = "s2"
EVERY_FILE = "{}"
# The IR of a search that selects every file.
ALL = json.dumps("all")
MANIFEST_VERSION = 1
# s2core's capability bit of a segment built from only part of gram space.
CAP_SLICE = 16
# Catalog ids looked up per statement.
ID_CHUNK = 100_000
# Reads of the current generation an admission makes before giving up.
PIN_ATTEMPTS = 3
# Catalog inserts and generation publishes hold this transaction lock, so
# catalog ids commit in the order they are handed out: a watermark never
# passes an id that is not committed yet.
CATALOG_LOCK = 0x5332CA7A
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_OPEN_LOCK = threading.Lock()
# Segment path -> (stat identity, open segment).
_OPEN: Dict[str, Tuple[Tuple[int, ...], Any]] = {}


class BackendError(RuntimeError):
    """The index could not produce a complete, verified answer."""


class PinnedScope(NamedTuple):
    """The index snapshot a search is pinned on, for one worker group."""

    datasets: List[str]
    generation_id: Optional[int] = None
    tail_watermark: Optional[int] = None


class SegmentSpec(NamedTuple):
    path: str
    sha256: str
    size: Optional[int] = None


def s2py(what: str, call: Callable[[Any], Any]) -> Any:
    """Run `call` on the s2py module. Any failure of the binding, a Rust
    panic included, is a BackendError."""
    try:
        return call(importlib.import_module("s2py"))
    except (ImportError, OSError, ValueError, RuntimeError) as exc:
        raise BackendError(f"s2py {what} failed: {exc}") from exc
    except BaseException as exc:
        if type(exc).__name__ != "PanicException":
            raise
        raise BackendError(f"s2py panicked in {what}") from None


def file_sha256(path: str | Path, limit: Optional[int] = None) -> str:
    """The sha256 of a file. When `limit` is given, hashing stops at
    `limit` bytes, which the file must have."""
    digest = hashlib.sha256()
    total = 0
    with open(fs_path(os.fspath(path)), "rb") as handle:
        while True:
            step = 1 << 20
            if limit is not None:
                step = min(step, limit - total)
                if step <= 0:
                    break
            chunk = handle.read(step)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    if limit is not None and total != limit:
        raise BackendError(
            f"Segment {str(path)!r} ended at {total} bytes, expected {limit}"
        )
    return digest.hexdigest()


def verify_segment(path: str | Path) -> Tuple[Dict[str, Any], Any]:
    """Check a segment's contents through. Gives its manifest entry and
    the open segment. Refuses a slice, which cannot answer every query."""
    raw = fs_path(os.fspath(path))
    try:
        size = os.stat(raw).st_size
        digest = file_sha256(path, limit=size)
        if os.stat(raw).st_size != size:
            raise BackendError(f"Segment {str(path)!r} changed while verified")
    except OSError as exc:
        raise BackendError(
            f"Cannot read segment {str(path)!r}: {exc}"
        ) from exc

    def check(module: Any) -> Any:
        segment = module.open(str(path))
        segment.verify()
        if segment.capabilities & CAP_SLICE:
            raise ValueError("it holds only a slice of gram space")
        return segment

    entry = {"path": str(path), "sha256": digest, "size": size}
    return entry, s2py(f"verify of {path}", check)


def parse_manifest(raw: Any) -> List[SegmentSpec]:
    """The segments of a manifest: {"version": 1, "base_segments": [...],
    "delta_segments": [...]}, each a {"path", "sha256", "size"} object."""
    if not isinstance(raw, dict) or raw.get("version") != MANIFEST_VERSION:
        raise BackendError("Unsupported generation manifest")
    specs = []
    for field in ("base_segments", "delta_segments"):
        items = raw.get(field)
        if not isinstance(items, list):
            raise BackendError(f"Manifest {field} must be a list")
        for item in items:
            path = item.get("path") if isinstance(item, dict) else None
            digest = item.get("sha256") if isinstance(item, dict) else None
            size = item.get("size") if isinstance(item, dict) else None
            if (
                not isinstance(path, str)
                or not path
                or not isinstance(digest, str)
                or not _SHA256_RE.fullmatch(digest)
                or (
                    size is not None
                    and (
                        isinstance(size, bool)
                        or not isinstance(size, int)
                        or size < 0
                    )
                )
            ):
                raise BackendError(f"Invalid segment in manifest {field}")
            specs.append(SegmentSpec(path, digest, size))
    return specs


def _identity(path: str) -> Tuple[int, ...]:
    info = os.stat(fs_path(path))
    if not stat.S_ISREG(info.st_mode):
        raise BackendError(f"Segment {path!r} is not a regular file")
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def open_segment(spec: SegmentSpec) -> Any:
    """Open a segment of a published generation, once per process while
    its file stays the same. Publishing verified its contents, so a
    search or an admission estimate never reads it through again."""
    try:
        identity = _identity(spec.path)
        if spec.size is not None and identity[2] != spec.size:
            raise BackendError(
                f"Segment {spec.path!r} size mismatch"
                f" (expected {spec.size}, got {identity[2]})"
            )
        with _OPEN_LOCK:
            cached = _OPEN.get(spec.path)
        if cached is not None and cached[0] == identity:
            return cached[1]
        segment = s2py(f"open of {spec.path}", lambda m: m.open(spec.path))
        if _identity(spec.path) != identity:
            raise BackendError(f"Segment {spec.path!r} changed while opened")
    except OSError as exc:
        raise BackendError(
            f"Cannot read segment {spec.path!r}: {exc}"
        ) from exc
    with _OPEN_LOCK:
        _OPEN[spec.path] = (identity, segment)
    return segment


def open_segments(specs: List[SegmentSpec]) -> List[Any]:
    """Open a generation's segments. Open segments whose file is gone or
    changed are dropped first, so a deleted generation does not keep its
    disk."""
    with _OPEN_LOCK:
        for path, (identity, _) in list(_OPEN.items()):
            try:
                if _identity(path) == identity:
                    continue
            except (OSError, BackendError):
                pass
            del _OPEN[path]
    return [open_segment(spec) for spec in specs]


def check_sha256(spec: SegmentSpec) -> None:
    """Read a segment through and compare it with its manifest entry."""
    try:
        digest = file_sha256(spec.path, limit=spec.size)
    except OSError as exc:
        raise BackendError(
            f"Cannot read segment {spec.path!r}: {exc}"
        ) from exc
    if digest != spec.sha256:
        raise BackendError(f"Segment {spec.path!r} sha256 mismatch")


def query_ir(query: Optional[str], translation: Any) -> str:
    """The translated query, or '"all"' for a full scan."""
    if (
        query is None
        or query.strip() == EVERY_FILE
        or not isinstance(translation, dict)
        or translation.get("combined_ir") is None
    ):
        # Soundness: never narrow without a stored IR.
        return ALL
    return json.dumps(translation["combined_ir"])


def resolve_s2_ir(job: Job, yarax_job: Optional[YaraxJob]) -> str:
    """The yx2ursa JSON IR for `job`, or '"all"' for a full scan."""
    return query_ir(
        None if job.shared_sweep else job.ursadb_query,
        yarax_job.translation if yarax_job is not None else None,
    )


def pin(session: Session, group: str, *, retain: bool = False) -> PinnedScope:
    """Pin the group's current generation and the catalog files above its
    watermark, both from one snapshot. Retain the row during admission
    until the job can reference it. The row is locked by id after the
    read: a lock in the read itself would wait out a rollback and then
    find no current row at all."""
    for _ in range(PIN_ATTEMPTS):
        generation, top = session.execute(
            text(
                """
                SELECT
                    (SELECT id FROM indexgeneration
                     WHERE agent_group = :group AND current = true),
                    COALESCE(
                        (SELECT max(id) FROM catalogfile
                         WHERE agent_group = :group),
                        0
                    )
                """
            ),
            {"group": group},
        ).one()
        if not retain or generation is None:
            break
        # A savepoint, so a lock on a row that is no longer current is
        # let go before the next attempt.
        attempt = session.begin_nested()
        still_current = session.execute(
            text(
                "SELECT current FROM indexgeneration WHERE id = :id "
                "FOR KEY SHARE"
            ),
            {"id": generation},
        ).scalar()
        if still_current:
            attempt.commit()
            break
        attempt.rollback()
    else:
        raise BackendError(f"The current generation of {group} kept changing")
    if generation is None and top == 0:
        return PinnedScope([])
    label = f"s2:gen:{generation}" if generation is not None else "s2:tail"
    return PinnedScope([label], generation, int(top))


def carries(taints: List[str]) -> Any:
    """SQL condition: the catalog file carries every one of `taints`."""
    has = col(CatalogFile.taints).op("@>", is_comparison=True)
    return has(literal(taints, ARRAY(String)))


def to_scan(taints: List[str], floor: int) -> Any:
    """SQL condition: the catalog file carries every one of `taints` and
    has no outcome yet below the reuse `floor`. Only a stored sample has
    one there: its bytes can't change, while a raw path can be written
    over, so it is scanned again whatever the search it reuses said."""
    fresh = or_(col(CatalogFile.id) > floor, col(CatalogFile.source).is_(None))
    return and_(carries(taints), fresh)


def _selected(
    session: Session,
    group: str,
    generation_id: Optional[int],
    ir: str,
    remaining_ms: Callable[[], Optional[int]],
) -> Tuple[int, Optional[List[int]]]:
    """The pinned generation's watermark and the ids it selects: None
    for every catalog id up to the watermark, which a search of every
    file reads from the catalog in id order instead of from s2."""
    if generation_id is None:
        return 0, []
    gen = session.get(IndexGeneration, generation_id)
    if gen is None or gen.agent_group != group:
        raise BackendError(f"Pinned generation {generation_id} is gone")
    segments = open_segments(parse_manifest(gen.manifest))
    if ir == ALL:
        # Its segments hold exactly the catalog ids up to the watermark,
        # each once (see Database.publish_generation): a row missing
        # since then shows in the count.
        held = session.execute(
            sa_select(func.count()).where(
                CatalogFile.agent_group == group,
                col(CatalogFile.id) <= gen.watermark,
            )
        ).scalar_one()
        if held != gen.file_count:
            raise BackendError(
                f"s2 catalog is missing {gen.file_count - held} file(s)"
            )
        return gen.watermark, None
    deadline_ms = remaining_ms()
    ids, complete = s2py(
        "select", lambda m: m.select(segments, ir, deadline_ms)
    )
    if not complete:
        raise BackendError("s2 select ran out of time")
    return gen.watermark, ids


def candidate_rows(
    session: Session,
    group: str,
    generation_id: Optional[int],
    tail_watermark: int,
    ir: str,
    taints: List[str],
    value: Any,
    progress: Callable[[], None] = lambda: None,
    remaining_ms: Callable[[], Optional[int]] = lambda: None,
    floor: int = 0,
) -> List[Any]:
    """Read one catalog column for each candidate in the pinned scope
    that the search it reuses, up to catalog id `floor`, left open."""
    watermark, ids = _selected(session, group, generation_id, ir, remaining_ms)
    assert ids is not None, "a search of every file is counted, not listed"
    files = (
        select(CatalogFile.id, value, to_scan(taints, floor))
        .where(CatalogFile.agent_group == group)
        .order_by(col(CatalogFile.id))
    )
    rows = []
    for start in range(0, len(ids), ID_CHUNK):
        wanted = literal(ids[start : start + ID_CHUNK], ARRAY(BigInteger))
        rows += session.exec(
            files.where(col(CatalogFile.id) == any_(wanted))
        ).all()
        progress()
    missing = set(ids) - {row[0] for row in rows}
    if missing:
        raise BackendError(
            f"s2 catalog is missing {len(missing)} file(s), "
            f"first id {min(missing)}"
        )
    rows += session.exec(
        files.where(col(CatalogFile.id).between(watermark + 1, tail_watermark))
    ).all()
    return [value for _, value, carried in rows if carried]


def set_statement_timeout(session: Session, ms: int) -> None:
    session.execute(text("SET LOCAL statement_timeout = :ms"), {"ms": ms})


def candidate_count(
    session: Session,
    group: str,
    generation_id: Optional[int],
    tail_watermark: int,
    taints: List[str],
    remaining_ms: Callable[[], Optional[int]] = lambda: None,
    floor: int = 0,
) -> int:
    """How many files a search of every file scans: the catalog files of
    the pinned scope with `taints` that the search it reuses, up to
    catalog id `floor`, left open. Counted in the database, so nothing
    is listed before the first batch is queued."""
    ms = remaining_ms()
    if ms is not None:
        set_statement_timeout(session, ms)
    _selected(session, group, generation_id, ALL, remaining_ms)
    return session.execute(
        sa_select(func.count()).where(
            CatalogFile.agent_group == group,
            col(CatalogFile.id) <= tail_watermark,
            to_scan(taints, floor),
        )
    ).scalar_one()


def candidate_bytes(
    session: Session,
    group: str,
    generation_id: Optional[int],
    tail_watermark: int,
    ir: str,
    taints: List[str],
    remaining_ms: Callable[[], int],
    floor: int = 0,
) -> Optional[int]:
    """The total size of the files `candidate_rows` would list, summed in
    the database. None when any of them has no recorded size."""
    watermark, ids = _selected(session, group, generation_id, ir, remaining_ms)
    if ids is None:
        ids, watermark = [], 0  # Every file is in the range below.
    ids = sorted(set(ids))
    carried = to_scan(taints, floor)
    totals = sa_select(
        func.count(),
        func.count().filter(carried),
        func.count(CatalogFile.size).filter(carried),
        func.sum(CatalogFile.size).filter(carried),
    ).where(CatalogFile.agent_group == group)
    scopes: List[Tuple[Any, Optional[List[int]]]] = [
        (col(CatalogFile.id) == any_(literal(chunk, ARRAY(BigInteger))), chunk)
        for chunk in (
            ids[start : start + ID_CHUNK]
            for start in range(0, len(ids), ID_CHUNK)
        )
    ]
    scopes.append(
        (col(CatalogFile.id).between(watermark + 1, tail_watermark), None)
    )
    total = 0
    for scope, chunk in scopes:
        set_statement_timeout(session, remaining_ms())
        found, wanted, sized, size = session.execute(totals.where(scope)).one()
        if chunk is not None and found != len(chunk):
            raise BackendError(
                f"s2 catalog is missing {len(chunk) - found} file(s)"
            )
        if sized != wanted:
            return None
        total += int(size or 0)
    return total


def select_dataset(
    agent: Any, claim: Any, renew: Callable[[], None], pop_size: int
) -> None:
    """Select the candidates of the pinned generation and tail, and queue
    them in batches. Stored samples up to the search's reuse floor have
    their outcome already, from the search it reused, and are left out.
    A worker whose filters scan other bytes than the index read selects
    every file: the index can't narrow what it never saw. A search of
    every file only counts them here; its batches are read from the
    catalog, in id order, as the queue takes them."""
    job = claim.job
    if claim.part != SELECT_PART:
        raise RuntimeError("Not a dataset select")
    if claim.tail_watermark is None:
        raise BackendError("The search was not pinned on an s2 index")
    deadline = 0.0

    def progress() -> None:
        # Restart the step's timeout, here and in the database, and know
        # when it runs out.
        nonlocal deadline
        deadline = monotonic() + claim.timeout
        renew()
        agent.db.renew_deadline(claim.token, claim.timeout)

    def remaining_ms() -> Optional[int]:
        # s2py blocks in Rust, past the step's alarm.
        if claim.timeout <= 0:
            return None
        ms = int((deadline - monotonic()) * 1000)
        if ms <= 0:
            raise BackendError("No time left for the s2 select")
        return ms

    started = monotonic_ns()
    progress()
    group = agent.group_id
    blind = agent.plugins.changes_bytes
    floor = 0 if blind else claim.reuse_floor or 0
    with agent.db.session() as session:
        yarax_job = session.exec(
            select(YaraxJob).where(YaraxJob.job_id == job.internal_id)
        ).first()
        ir = ALL if blind else resolve_s2_ir(job, yarax_job)
        if ir == ALL:
            expected = candidate_count(
                session,
                group,
                claim.generation_id,
                claim.tail_watermark,
                job.taints,
                remaining_ms,
                floor,
            )
        else:
            candidates = candidate_rows(
                session,
                group,
                claim.generation_id,
                claim.tail_watermark,
                ir,
                job.taints,
                CatalogFile.path,
                progress,
                remaining_ms,
                floor,
            )
    lookup_ns = monotonic_ns() - started
    if ir == ALL:
        agent.db.open_stream(job.id, claim.token, expected, floor, lookup_ns)
        return
    expected = len(candidates)
    for position in range(0, expected, pop_size):
        chunk = candidates[position : position + pop_size]
        if not agent.db.stage_batches(
            job.id, claim.token, expected, position, chunk
        ):
            return
        renew()
    agent.db.record_select(job.id, claim.token, expected, lookup_ns)
