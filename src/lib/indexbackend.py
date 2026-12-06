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
from time import monotonic
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple

from sqlalchemy import BigInteger, any_, literal, text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlmodel import Session, col, select

from ..models.generation import CatalogFile, IndexGeneration
from ..models.job import Job
from ..models.jobdataset import SELECT_PART
from ..models.yarax import YaraxJob
from .ursadb import PILOT_TAINT, fs_path

S2 = "s2"
EVERY_FILE = "{}"
MANIFEST_VERSION = 1
# s2core's capability bit of a segment built from only part of gram space.
CAP_SLICE = 16
# Catalog ids looked up per statement.
ID_CHUNK = 100_000
# Catalog inserts and generation publishes hold this transaction lock, so
# catalog ids commit in the order they are handed out: a watermark never
# passes an id that is not committed yet.
CATALOG_LOCK = 0x5332CA7A
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_OPEN_LOCK = threading.Lock()
# Segment path -> (sha256, stat identity, open segment).
_OPEN: Dict[str, Tuple[str, Tuple[int, ...], Any]] = {}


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


def file_sha256(
    path: str | Path,
    progress: Optional[Callable[[], None]] = None,
    limit: Optional[int] = None,
) -> str:
    """The sha256 of a file; `progress` is called after every GiB.

    When `limit` is given, hashing stops at `limit` bytes so a growing
    file cannot keep renewing a worker's lease forever.
    """
    digest = hashlib.sha256()
    total = 0
    with open(fs_path(os.fspath(path)), "rb") as handle:
        chunk_no = 0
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
            if progress is not None and chunk_no % 1024 == 1023:
                progress()
            chunk_no += 1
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


def parse_manifest_parts(
    raw: Any,
) -> Tuple[List[SegmentSpec], List[SegmentSpec]]:
    """Return `(base_segments, delta_segments)` from a generation manifest."""
    if not isinstance(raw, dict) or raw.get("version") != MANIFEST_VERSION:
        raise BackendError("Unsupported generation manifest")
    parts: List[List[SegmentSpec]] = []
    for field in ("base_segments", "delta_segments"):
        items = raw.get(field)
        if not isinstance(items, list):
            raise BackendError(f"Manifest {field} must be a list")
        specs: List[SegmentSpec] = []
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
        parts.append(specs)
    return parts[0], parts[1]


def parse_manifest(raw: Any) -> List[SegmentSpec]:
    """The segments of a manifest: {"version": 1, "base_segments": [...],
    "delta_segments": [...]}, each a {"path", "sha256", "size"} object."""
    base, delta = parse_manifest_parts(raw)
    return base + delta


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


def _open_segment(spec: SegmentSpec, progress: Callable[[], None]) -> Any:
    try:
        identity = _identity(spec.path)
        if spec.size is not None and identity[2] != spec.size:
            raise BackendError(
                f"Segment {spec.path!r} size mismatch"
                f" (expected {spec.size}, got {identity[2]})"
            )
        with _OPEN_LOCK:
            cached = _OPEN.get(spec.path)
        if cached is not None and cached[:2] == (spec.sha256, identity):
            return cached[2]
        if file_sha256(spec.path, progress, limit=spec.size) != spec.sha256:
            raise BackendError(f"Segment {spec.path!r} sha256 mismatch")
        segment = s2py(f"open of {spec.path}", lambda m: m.open(spec.path))
        if _identity(spec.path) != identity:
            raise BackendError(f"Segment {spec.path!r} changed while opened")
    except OSError as exc:
        raise BackendError(
            f"Cannot read segment {spec.path!r}: {exc}"
        ) from exc
    with _OPEN_LOCK:
        _OPEN[spec.path] = (spec.sha256, identity, segment)
    return segment


def open_segments(
    specs: List[SegmentSpec], progress: Callable[[], None] = lambda: None
) -> List[Any]:
    """Open a generation's segments. publish_generation verified their
    contents; a worker checks each against its manifest sha256 the first
    time it opens it. Open segments whose file is gone or changed are
    dropped first, so a deleted generation does not keep its disk."""
    with _OPEN_LOCK:
        for path, (_, identity, _) in list(_OPEN.items()):
            try:
                if _identity(path) == identity:
                    continue
            except (OSError, BackendError):
                pass
            del _OPEN[path]
    return [_open_segment(spec, progress) for spec in specs]


def resolve_s2_ir(job: Job, yarax_job: Optional[YaraxJob]) -> str:
    """The yx2ursa JSON IR for `job`, or '"all"' for a full scan."""
    if (
        job.shared_sweep
        or job.ursadb_query is None
        or job.ursadb_query.strip() == EVERY_FILE
        or yarax_job is None
        or not isinstance(yarax_job.translation, dict)
        or yarax_job.translation.get("combined_ir") is None
    ):
        # Soundness: never narrow without a stored IR.
        return json.dumps("all")
    return json.dumps(yarax_job.translation["combined_ir"])


def _taints_match(file_taints: List[str], requested: List[str]) -> bool:
    if PILOT_TAINT in file_taints and PILOT_TAINT not in requested:
        return False
    return set(requested).issubset(file_taints)


def pin(session: Session, group: str, lock: bool = False) -> PinnedScope:
    """Pin the group's current generation and the catalog files above its
    watermark, both from one snapshot. Nothing for a group with neither.

    When `lock` is true, holds `FOR SHARE` on the pinned generation row so
    GC cannot remove it before the job's `JobAgent` pin commits.
    """
    clause = " FOR SHARE" if lock else ""
    generation = session.execute(
        text(
            "SELECT id FROM indexgeneration"
            f" WHERE agent_group = :group AND current = true{clause}"
        ),
        {"group": group},
    ).scalar_one_or_none()
    top = session.execute(
        text(
            "SELECT COALESCE(max(id), 0) FROM catalogfile"
            " WHERE agent_group = :group"
        ),
        {"group": group},
    ).scalar_one()
    if generation is None and top == 0:
        return PinnedScope([])
    label = f"s2:gen:{generation}" if generation is not None else "s2:tail"
    return PinnedScope([label], generation, int(top))


def check_inventory(session: Session, agent_group: str) -> Dict[str, int]:
    """Verify the inventory invariant for `agent_group` within `session`:
    (ids in current generation's segments) U (catalog ids > W) == all
    catalog ids of the group, and the two sets are disjoint.
    """
    current = session.exec(
        select(IndexGeneration)
        .where(IndexGeneration.agent_group == agent_group)
        .where(IndexGeneration.current)
    ).one_or_none()
    watermark = current.watermark if current is not None else 0
    seg_ids: List[int] = []
    if current is not None:
        segments = open_segments(parse_manifest(current.manifest))
        held = sum(seg.file_count for seg in segments)
        seg_ids, complete = s2py(
            "select", lambda m: m.select(segments, '"all"')
        )
        if not complete or len(seg_ids) != held:
            raise BackendError(
                f"Generation {current.generation} segments hold {held} files"
                f" ({len(seg_ids)} distinct), incomplete={not complete}"
            )
    all_ids = [
        int(cid)
        for cid in session.exec(
            select(CatalogFile.id)
            .where(CatalogFile.agent_group == agent_group)
            .order_by(col(CatalogFile.id))
        ).all()
        if cid is not None
    ]
    below = [cid for cid in all_ids if cid <= watermark]
    tail = [cid for cid in all_ids if cid > watermark]
    overlap = set(seg_ids) & set(tail)
    if overlap:
        raise BackendError(
            f"Inventory invariant violated for {agent_group}: "
            f"ids in both segments and tail (first {min(overlap)})"
        )
    if seg_ids != below:
        missing = sorted(set(below) - set(seg_ids))
        extra = sorted(set(seg_ids) - set(below))
        raise BackendError(
            f"Inventory invariant violated for {agent_group}: "
            f"missing={missing[:5]}, extra={extra[:5]}"
        )
    return {
        "generation": int(current.generation) if current is not None else 0,
        "watermark": int(watermark),
        "segment_files": len(seg_ids),
        "tail_files": len(tail),
        "total_files": len(all_ids),
    }


def select_dataset(
    agent: Any, claim: Any, renew: Callable[[], None], pop_size: int
) -> None:
    """Select the candidates of the pinned generation and tail, and queue
    them in batches."""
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

    progress()
    group = agent.group_id
    with agent.db.session() as session:
        yarax_job = session.exec(
            select(YaraxJob).where(YaraxJob.job_id == job.internal_id)
        ).first()
        watermark, ids = 0, []
        if claim.generation_id is not None:
            gen = session.get(IndexGeneration, claim.generation_id)
            if gen is None or gen.agent_group != group:
                raise BackendError(
                    f"Pinned generation {claim.generation_id} is gone"
                )
            watermark = gen.watermark
            segments = open_segments(parse_manifest(gen.manifest), progress)
            progress()
            # s2py blocks in Rust, past the step's alarm: give it only the
            # time the step has left.
            deadline_ms = None
            if claim.timeout > 0:
                deadline_ms = int((deadline - monotonic()) * 1000)
                if deadline_ms <= 0:
                    raise BackendError("No time left for the s2 select")
            ir = resolve_s2_ir(job, yarax_job)
            ids, complete = s2py(
                "select", lambda m: m.select(segments, ir, deadline_ms)
            )
            if not complete:
                raise BackendError("s2 select ran out of time")
        files = (
            select(CatalogFile.id, CatalogFile.path, CatalogFile.taints)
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
            files.where(
                col(CatalogFile.id).between(
                    watermark + 1, claim.tail_watermark
                )
            )
        ).all()
    candidates = [
        path
        for _, path, taints in rows
        if _taints_match(list(taints or []), job.taints)
    ]
    expected = len(candidates)
    for position in range(0, expected, pop_size):
        chunk = candidates[position : position + pop_size]
        if not agent.db.stage_batches(
            job.id, claim.token, expected, position, chunk
        ):
            return
        renew()
    agent.db.record_select(job.id, claim.token, expected)
