"""IndexBackend abstraction with `ursadb_v6` and `s2` implementations.

`ursadb_v6` talks to an UrsaDB ZMQ daemon, preserving today's behavior.
`s2` evaluates the yx2ursa JSON IR in-process via `s2py.select` against
an immutable generation (base segments + delta segments, sha256-verified)
plus a direct tail scan for catalog files above the generation watermark.

Soundness rule: any backend error, deadline, manifest defect, checksum
failure, or incomplete result raises `BackendError` (marking the job
incomplete) or widens to a full scan (`"all"`), never silently returning
fewer candidates.
"""

from abc import ABC, abstractmethod
from collections import OrderedDict
import hashlib
import importlib
import json
import logging
import os
from pathlib import Path
import re
import stat
import threading
from time import monotonic, sleep
from typing import (
    Any,
    Callable,
    Dict,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
)

from sqlalchemy import text
from sqlmodel import Session, col, select

from ..config import app_config
from ..models.agentgroup import AgentGroup
from ..models.generation import CatalogFile, IndexGeneration
from ..models.job import Job
from ..models.jobagent import JobAgent
from ..models.jobdataset import SELECT_PART
from ..models.yarax import YaraxJob
from .ursadb import PILOT_TAINT, QuarantinedDatasetsError, UrsaDb, fs_path

EVERY_FILE = "{}"
MANIFEST_VERSION = 1
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SEGMENT_CACHE_MAX = 256
_SEGMENT_CACHE_LOCK = threading.Lock()
_SEGMENT_CACHE: OrderedDict[Tuple[Any, ...], Any] = OrderedDict()


class BackendError(RuntimeError):
    """The index backend could not produce a complete, verified answer."""


class PinnedScope(NamedTuple):
    """The index snapshot pinned when a search starts."""

    datasets: List[str]
    generation_id: Optional[int] = None
    tail_watermark: Optional[int] = None


class SegmentSpec(NamedTuple):
    path: str
    sha256: str

    def to_dict(self) -> Dict[str, str]:
        return {"path": self.path, "sha256": self.sha256}


class GenerationManifest(NamedTuple):
    version: int
    watermark: int
    base_segments: Tuple[SegmentSpec, ...]
    delta_segments: Tuple[SegmentSpec, ...]

    @property
    def all_segments(self) -> Tuple[SegmentSpec, ...]:
        return self.base_segments + self.delta_segments


def file_sha256(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(fs_path(str(path)), "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def make_manifest(
    watermark: int,
    base_segments: Sequence[SegmentSpec] = (),
    delta_segments: Sequence[SegmentSpec] = (),
) -> Dict[str, Any]:
    """Build a canonical manifest JSON v1 dictionary."""
    if type(watermark) is not int or watermark < 0:
        raise ValueError(f"Invalid watermark: {watermark!r}")
    return {
        "version": MANIFEST_VERSION,
        "watermark": watermark,
        "base_segments": [seg.to_dict() for seg in base_segments],
        "delta_segments": [seg.to_dict() for seg in delta_segments],
    }


def _parse_segment_list(raw: Any, field: str) -> Tuple[SegmentSpec, ...]:
    if not isinstance(raw, list):
        raise BackendError(f"Manifest {field} must be a list")
    specs: List[SegmentSpec] = []
    for item in raw:
        if not isinstance(item, dict):
            raise BackendError(f"Manifest {field} entry must be an object")
        path = item.get("path")
        sha256 = item.get("sha256")
        if (
            not isinstance(path, str)
            or not path
            or not isinstance(sha256, str)
            or not _SHA256_RE.fullmatch(sha256)
        ):
            raise BackendError(f"Invalid segment entry in manifest {field}")
        specs.append(SegmentSpec(path=path, sha256=sha256))
    return tuple(specs)


def parse_manifest(
    raw: Any, expected_watermark: Optional[int] = None
) -> GenerationManifest:
    """Validate and parse manifest JSON v1."""
    if not isinstance(raw, dict):
        raise BackendError("Generation manifest must be a JSON object")
    version = raw.get("version")
    if type(version) is not int or version != MANIFEST_VERSION:
        raise BackendError(
            f"Unsupported generation manifest version: {version!r}"
        )
    watermark = raw.get("watermark")
    if type(watermark) is not int or watermark < 0:
        raise BackendError(
            f"Invalid generation manifest watermark: {watermark!r}"
        )
    if expected_watermark is not None and watermark != expected_watermark:
        raise BackendError(
            f"Generation watermark {expected_watermark} disagrees with manifest {watermark}"
        )
    if "base_segments" in raw:
        base_raw = raw["base_segments"]
        base_field = "base_segments"
    elif "segments" in raw:
        base_raw = raw["segments"]
        base_field = "segments"
    else:
        raise BackendError("Generation manifest has no segment list")
    base_segments = _parse_segment_list(base_raw, base_field)
    delta_raw = raw.get("delta_segments", [])
    delta_segments = _parse_segment_list(delta_raw, "delta_segments")
    return GenerationManifest(
        version=version,
        watermark=watermark,
        base_segments=base_segments,
        delta_segments=delta_segments,
    )


def _load_s2py() -> Any:
    try:
        return importlib.import_module("s2py")
    except ImportError as exc:
        raise BackendError(f"s2py is not installed ({exc})") from exc


def _is_binding_panic(exc: BaseException) -> bool:
    return type(exc).__name__ == "PanicException"


def _stat_key(spec: SegmentSpec) -> Tuple[Any, ...]:
    info = os.stat(fs_path(spec.path))
    if not stat.S_ISREG(info.st_mode):
        raise BackendError(f"Segment {spec.path!r} is not a regular file")
    return (
        spec.path,
        spec.sha256,
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def open_verified_segment(spec: SegmentSpec) -> Any:
    """Verify sha256 + internal section checksums and open `spec` with s2py."""
    try:
        key = _stat_key(spec)
    except BackendError:
        raise
    except OSError as exc:
        raise BackendError(
            f"Cannot stat segment {spec.path!r}: {exc}"
        ) from exc

    with _SEGMENT_CACHE_LOCK:
        cached = _SEGMENT_CACHE.get(key)
        if cached is not None:
            _SEGMENT_CACHE.move_to_end(key)
            return cached

    s2py = _load_s2py()
    try:
        actual = file_sha256(spec.path)
        if actual != spec.sha256:
            raise BackendError(
                f"Segment {spec.path!r} sha256 mismatch "
                f"(expected {spec.sha256}, got {actual})"
            )
        seg = s2py.open(spec.path)
        seg.verify()
        after_key = _stat_key(spec)
        if after_key != key:
            raise BackendError(
                f"Segment {spec.path!r} changed while verifying"
            )
    except BackendError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise BackendError(
            f"Segment {spec.path!r} failed verification: {exc}"
        ) from exc
    except BaseException as exc:
        if _is_binding_panic(exc):
            raise BackendError(
                f"s2py panicked verifying {spec.path!r}"
            ) from None
        raise

    with _SEGMENT_CACHE_LOCK:
        _SEGMENT_CACHE[key] = seg
        _SEGMENT_CACHE.move_to_end(key)
        while len(_SEGMENT_CACHE) > _SEGMENT_CACHE_MAX:
            _SEGMENT_CACHE.popitem(last=False)
    return seg


def resolve_s2_ir(job: Job, yarax_job: Optional[YaraxJob]) -> str:
    """Return the yx2ursa JSON IR string for `job`, or '"all"' for full scan."""
    if (
        job.shared_sweep
        or job.ursadb_query is None
        or job.ursadb_query.strip() == EVERY_FILE
    ):
        return json.dumps("all")
    if (
        yarax_job is not None
        and isinstance(yarax_job.translation, dict)
        and yarax_job.translation.get("combined_ir") is not None
    ):
        return json.dumps(yarax_job.translation["combined_ir"])
    # Soundness: never narrow without a stored IR.
    return json.dumps("all")


def _taints_match(
    file_taints: Sequence[str], requested: Sequence[str]
) -> bool:
    if PILOT_TAINT in file_taints and PILOT_TAINT not in requested:
        return False
    return set(requested).issubset(file_taints)


class IndexBackend(ABC):
    name: str

    @abstractmethod
    def pin(
        self,
        session: Optional[Session],
        group: str,
        agent: AgentGroup,
        taints: List[str],
    ) -> PinnedScope:
        """Pin the index coverage for a newly submitted search."""

    @abstractmethod
    def select_dataset(
        self,
        agent: Any,
        claim: Any,
        renew: Callable[[], None],
        pop_size: int,
    ) -> None:
        """Select candidates for a leased SELECT_PART step and stage batches."""

    @abstractmethod
    def verify_pins(
        self,
        db: Any,
        bindings: Sequence[JobAgent],
        pins: Dict[int, List[str]],
    ) -> Optional[List[str]]:
        """Check whether pinned index scope still exists for a retry.

        Returns list of missing pin descriptions (`[]` when all present),
        or `None` when the backend is transiently unreachable.
        """


def _pop_batch_v6(
    ursa: UrsaDb, iterator: str, count: int, budget_seconds: float
) -> Any:
    deadline = monotonic() + budget_seconds
    refusals = 0
    while True:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise RuntimeError("ursadb iterator stayed locked")
        pop = ursa.pop(iterator, count, timeout_ms=int(remaining * 1000))
        if not pop.was_locked:
            return pop
        refusals += 1
        pause = min(0.05 * 2**refusals, 0.5, deadline - monotonic())
        if pause > 0:
            sleep(pause)


class UrsaDbV6Backend(IndexBackend):
    name = "ursadb_v6"

    def pin(
        self,
        session: Optional[Session],
        group: str,
        agent: AgentGroup,
        taints: List[str],
    ) -> PinnedScope:
        datasets = UrsaDb(agent.ursadb_url).searchable_datasets(taints)
        return PinnedScope(datasets=datasets)

    def select_dataset(
        self,
        agent: Any,
        claim: Any,
        renew: Callable[[], None],
        pop_size: int,
    ) -> None:
        job = claim.job
        if claim.part != SELECT_PART or job.ursadb_query is None:
            raise RuntimeError("Not a dataset select")

        result = agent.ursa.query(job.ursadb_query, dataset=claim.dataset_id)
        if "error" in result:
            reason = result["error"]
            if "Invalid dataset specified in query" in reason:
                reason = (
                    f"Pinned dataset {claim.dataset_id} missing or compacted: "
                    f"{reason}"
                )
            raise RuntimeError(reason)

        iterator, expected = result["iterator"], result["file_count"]
        position = 0
        while position < expected:
            count = min(pop_size, expected - position)
            pop = _pop_batch_v6(agent.ursa, iterator, count, 60.0)
            if pop.total_files != expected:
                raise RuntimeError("ursadb pop changed the candidate total")
            if pop.iterator_pos != position + count:
                raise RuntimeError("Overlapping ursadb cursor ranges")
            if not agent.db.stage_batches(
                job.id, claim.token, expected, position, pop.files
            ):
                return
            renew()
            position += count
        agent.db.record_select(job.id, claim.token, expected)

    def verify_pins(
        self,
        db: Any,
        bindings: Sequence[JobAgent],
        pins: Dict[int, List[str]],
    ) -> Optional[List[str]]:
        gone: List[str] = []
        for binding in bindings:
            assert binding.id is not None
            pinned = pins.get(binding.id, [])
            try:
                existing = set(
                    UrsaDb(
                        binding.ursadb_url or app_config.mquery.backend
                    ).searchable_datasets()
                )
            except QuarantinedDatasetsError:
                raise
            except Exception:
                logging.exception(
                    "Cannot list the datasets for a retry of binding %s",
                    binding.id,
                )
                return None
            gone += [dataset for dataset in pinned if dataset not in existing]
        return gone


class S2Backend(IndexBackend):
    name = "s2"

    def pin(
        self,
        session: Optional[Session],
        group: str,
        agent: AgentGroup,
        taints: List[str],
    ) -> PinnedScope:
        assert session is not None
        # Single statement so generation_id and max catalog_id come from one
        # consistent MVCC snapshot.
        row = session.execute(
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
        gen_id = int(row[0]) if row[0] is not None else None
        tail_watermark = int(row[1])
        dataset_label = f"s2:gen:{gen_id}" if gen_id is not None else "s2:tail"
        return PinnedScope(
            datasets=[dataset_label],
            generation_id=gen_id,
            tail_watermark=tail_watermark,
        )

    def _resolve_catalog_ids(
        self,
        session: Session,
        group: str,
        catalog_ids: Sequence[int],
        requested_taints: Sequence[str],
    ) -> List[str]:
        if not catalog_ids:
            return []
        found: Dict[int, Tuple[str, List[str]]] = {}
        for start in range(0, len(catalog_ids), 10_000):
            chunk = list(catalog_ids[start : start + 10_000])
            rows = session.exec(
                select(CatalogFile.id, CatalogFile.path, CatalogFile.taints)
                .where(CatalogFile.agent_group == group)
                .where(col(CatalogFile.id).in_(chunk))
            ).all()
            for cid, path, taints in rows:
                assert cid is not None
                found[int(cid)] = (path, list(taints or []))
        missing = [cid for cid in catalog_ids if cid not in found]
        if missing:
            raise BackendError(
                f"s2 catalog is missing {len(missing)} file(s), "
                f"first id {missing[0]}"
            )
        paths: List[str] = []
        for cid in catalog_ids:
            path, file_taints = found[cid]
            if _taints_match(file_taints, requested_taints):
                paths.append(path)
        return paths

    def _tail_paths(
        self,
        session: Session,
        group: str,
        above_watermark: int,
        up_to_watermark: int,
        requested_taints: Sequence[str],
    ) -> List[str]:
        if up_to_watermark <= above_watermark:
            return []
        rows = session.exec(
            select(CatalogFile.path, CatalogFile.taints)
            .where(CatalogFile.agent_group == group)
            .where(col(CatalogFile.id) > above_watermark)
            .where(col(CatalogFile.id) <= up_to_watermark)
            .order_by(col(CatalogFile.id))
        ).all()
        return [
            path
            for path, file_taints in rows
            if _taints_match(list(file_taints or []), requested_taints)
        ]

    def select_dataset(
        self,
        agent: Any,
        claim: Any,
        renew: Callable[[], None],
        pop_size: int,
    ) -> None:
        job = claim.job
        if claim.part != SELECT_PART:
            raise RuntimeError("Not a dataset select")

        with agent.db.session() as session:
            yarax_job = session.exec(
                select(YaraxJob).where(YaraxJob.job_id == job.internal_id)
            ).first()
            ir = resolve_s2_ir(job, yarax_job)

            gen_watermark = 0
            seg_paths: List[str] = []
            if claim.generation_id is not None:
                gen = session.get(IndexGeneration, claim.generation_id)
                if gen is None:
                    raise BackendError(
                        f"Pinned generation {claim.generation_id} is missing"
                    )
                if gen.agent_group != agent.group_id:
                    raise BackendError(
                        f"Pinned generation {claim.generation_id} belongs to "
                        f"{gen.agent_group!r}, not {agent.group_id!r}"
                    )
                manifest = parse_manifest(
                    gen.manifest, expected_watermark=gen.watermark
                )
                gen_watermark = manifest.watermark
                segments = [
                    open_verified_segment(spec)
                    for spec in manifest.all_segments
                ]
                if segments:
                    s2py = _load_s2py()
                    deadline_ms = max(1, int(claim.timeout * 1000))
                    try:
                        catalog_ids, complete = s2py.select(
                            segments, ir, deadline_ms
                        )
                    except (ValueError, OSError, RuntimeError) as exc:
                        raise BackendError(f"s2 select failed: {exc}") from exc
                    except BaseException as exc:
                        if _is_binding_panic(exc):
                            raise BackendError(
                                "s2py select panicked"
                            ) from None
                        raise
                    if not complete:
                        raise BackendError(
                            "s2 select did not complete before deadline"
                        )
                    seg_paths = self._resolve_catalog_ids(
                        session, agent.group_id, catalog_ids, job.taints
                    )

            tail_end = (
                claim.tail_watermark
                if claim.tail_watermark is not None
                else gen_watermark
            )
            tail_paths = self._tail_paths(
                session, agent.group_id, gen_watermark, tail_end, job.taints
            )

        candidates = list(dict.fromkeys([*seg_paths, *tail_paths]))
        expected = len(candidates)
        for position in range(0, expected, pop_size):
            chunk = candidates[position : position + pop_size]
            if not agent.db.stage_batches(
                job.id, claim.token, expected, position, chunk
            ):
                return
            renew()
        agent.db.record_select(job.id, claim.token, expected)

    def verify_pins(
        self,
        db: Any,
        bindings: Sequence[JobAgent],
        pins: Dict[int, List[str]],
    ) -> Optional[List[str]]:
        gen_ids = [
            binding.generation_id
            for binding in bindings
            if binding.generation_id is not None
        ]
        if not gen_ids:
            return []
        with db.session() as session:
            existing = set(
                session.exec(
                    select(IndexGeneration.id).where(
                        col(IndexGeneration.id).in_(gen_ids)
                    )
                ).all()
            )
        return [f"s2:gen:{gid}" for gid in gen_ids if gid not in existing]


_BACKENDS: Dict[str, IndexBackend] = {
    "ursadb_v6": UrsaDbV6Backend(),
    "s2": S2Backend(),
}


def get_backend(name: Optional[str] = None) -> IndexBackend:
    selected = name or app_config.mquery.index_backend
    backend = _BACKENDS.get(selected)
    if backend is None:
        raise ValueError(f"Unknown index backend: {selected!r}")
    return backend
