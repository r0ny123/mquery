"""The ursadb index: an immutable generation of segments, queried
in-process with ursadb, plus a direct scan of the catalog files above the
generation's watermark (the tail).

A segment is read through once, when it is published. Every later open
checks that its digest is the one in the manifest, and ursadb checks each
page it reads against checksums that digest covers.

Soundness rule: any binding error, deadline, manifest defect or checksum
failure raises `BackendError`, which fails the step; a search without a
stored IR widens to a full scan. Never fewer candidates than the index
promises.
"""

from array import array
from bisect import bisect_left
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from heapq import merge
import importlib
from itertools import chain, groupby, islice, zip_longest
import json
import logging
from operator import itemgetter
import os
from pathlib import Path
import re
import stat
import sys
from struct import iter_unpack, pack, unpack_from
import tempfile
import threading
from time import monotonic, monotonic_ns, time as wall_time
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
    TypedDict,
    Union,
)

from sqlalchemy import (
    BigInteger,
    and_,
    any_,
    bindparam,
    delete,
    func,
    literal,
    literal_column,
    text,
    update,
)
from sqlalchemy import select as sa_select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.engine import Result
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlmodel import Session, col, select

from ..config import app_config
from ..models.agentgroup import AgentGroup
from ..models.generation import CatalogFile, IndexGeneration
from ..models.huntrange import HuntMatch, HuntRange, HuntRevocation
from ..models.job import Job
from ..models.jobagent import JobAgent
from ..models.jobdataset import SELECT_PART, JobDataset
from ..models.yarax import YaraxJob
from . import filerecord, learned
from .paths import fs_path
from .prepared import BY_INDEX, Prepared

# Stored in job.index_backend and jobagent.ursadb_url. The value dates from
# when the engine was called s2; it stays so that existing rows still match.
URSADB = "s2"
EVERY_FILE = "{}"
# The IR of a search that selects every file.
ALL = json.dumps("all")
MANIFEST_VERSION = 2
# ursadb-core's capability bit of a segment built from only part of gram space.
CAP_SLICE = 16
# ursadb-core's capability bit of a chunked segment.
CAP_UNITS = 32
# Catalog ids looked up per statement.
ID_CHUNK = 100_000
# Raw files looked at before a step's timeout starts again.
RAW_CHUNK = 10_000
# Overlap the catalog read with checks of the preceding chunks. Only
# stat calls leave the worker's main thread, never the session or lease.
CHECKERS = 4
_CHECKS = ThreadPoolExecutor(max_workers=CHECKERS)
# Milliseconds a submission spends on finding its own candidates: enough
# for 400 rules. What a slower one read is in memory for the worker's try.
ADMIT_MS = 500
# Milliseconds to find out whether learned values narrow a search.
TOLD_MS = 2000
# Reads of the current generation an admission makes before giving up.
PIN_ATTEMPTS = 3
# Catalog inserts and generation publishes hold this transaction lock, so
# catalog ids commit in the order they are handed out: a watermark never
# passes an id that is not committed yet.
CATALOG_LOCK = 0x5332CA7A
# Serialize retirements with the search pins that decide when they apply.
RETIRE_LOCK = 0x53325245
# After any catalog id, and any time in nanoseconds.
LAST_ID = 2**63 - 1
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_OPEN_LOCK = threading.Lock()
# Segment path -> (stat identity, sha256, open segment).
_OPEN: Dict[str, Tuple[Tuple[int, ...], str, Any]] = {}


class BackendError(RuntimeError):
    """The index could not produce a complete, verified answer."""


# The plan, engine build and translator key whose closed ranges a
# search reuses, and once it began to select, the closing order of the
# last range it may use.
Ledger = Optional[
    Union[Tuple[str, str, Optional[str]], Tuple[str, str, Optional[str], int]]
]
# Held by a closing range from taking its place in the order until it
# commits, and by a search while it reads where that order has got to.
CLOSE_LOCK = 0x5332CA7B


class TooMany(Exception):
    """A select found more candidates than its caller asked for."""


class PinnedScope(NamedTuple):
    """The index snapshot a search is pinned on, for one worker group."""

    datasets: List[str]
    generation_id: Optional[int] = None
    tail_watermark: Optional[int] = None


class SegmentSpec(NamedTuple):
    path: str
    sha256: str
    size: Optional[int] = None


def call_ursadb(what: str, call: Callable[[Any], Any]) -> Any:
    """Run `call` on the ursadb module. Any failure of the binding, a Rust
    panic included, is a BackendError."""
    try:
        return call(importlib.import_module("ursadb"))
    except (ImportError, OSError, ValueError, RuntimeError) as exc:
        raise BackendError(f"ursadb {what} failed: {exc}") from exc
    except BaseException as exc:
        if type(exc).__name__ != "PanicException":
            raise
        raise BackendError(f"ursadb panicked in {what}") from None


def fast_dir(segment: str | Path) -> Optional[Path]:
    """Where the fast copy of `segment` is kept: under the ursadb_fast_dir
    setting, in a directory per group, so a group's GC sees only its own
    copies. None when the setting is empty."""
    root = app_config.mquery.ursadb_fast_dir
    return Path(root) / Path(segment).parent.parent.name if root else None


def fast_copy(segment: str | Path) -> Optional[Path]:
    """The path of `segment`'s fast copy, None when there are no copies."""
    fast = fast_dir(segment)
    return fast / f"{Path(segment).name}.fast" if fast else None


def _copy_identity(path: str) -> Tuple[int, ...]:
    """Tells a segment's fast copy apart, so that an open made through a
    copy that was since dropped is not reused. () without a copy."""
    copy = fast_copy(path)
    try:
        info = os.stat(copy) if copy else None
    except OSError:
        info = None
    return (info.st_ino, info.st_ctime_ns) if info else ()


def open_segment_file(module: Any, path: str | Path) -> Any:
    """Open a segment, reading all but its posting lists from its fast
    copy when it has a current one; ursadb uses the segment otherwise."""
    fast = fast_dir(path)
    if fast is None:
        return module.open(str(path))
    return module.open(str(path), fast_dir=str(fast))


def verify_segment(
    path: str | Path,
    *,
    built: bool = False,
) -> Tuple[SegmentSpec, Any]:
    """Check a segment's contents through. Gives its manifest entry and
    the open segment. Refuses a slice, which cannot answer every query. One
    just `built` is not read through: each page has a checksum, checked when
    the page is first read, and the idle scrub takes new segments first."""
    identity = _identity(str(path))

    def check(segment: Any) -> Any:
        if segment.capabilities & CAP_SLICE:
            raise ValueError("it holds only a slice of gram space")
        if not built:
            segment.verify()
        return segment

    def check_with_copy(module: Any) -> Any:
        try:
            return check(open_segment_file(module, path))
        except (OSError, ValueError, RuntimeError) as exc:
            copy = fast_copy(path)
            if copy is None:
                raise
            # A bad copy must not fail a good segment: drop the copy.
            segment = check(module.open(str(path)))
            copy.unlink(missing_ok=True)
            logging.warning("Dropped the fast copy of %s: %s", path, exc)
            return segment

    segment = call_ursadb(f"verify of {path}", check_with_copy)
    if _identity(str(path)) != identity:
        raise BackendError(f"Segment {str(path)!r} changed while verified")
    return SegmentSpec(str(path), segment.digest.hex(), identity[2]), segment


def parse_manifest(raw: Any) -> List[SegmentSpec]:
    """The segments of a manifest: {"version": 2, "base_segments": [...],
    "delta_segments": [...]}, each a {"path", "sha256", "size"} object."""
    if not isinstance(raw, dict) or raw.get("version") != MANIFEST_VERSION:
        raise BackendError(
            "This index was built by a development version of mquery 2.0,"
            " which this version cannot read"
        )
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
    try:
        info = os.stat(fs_path(path))
    except OSError as exc:
        raise BackendError(f"Cannot read segment {path!r}: {exc}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise BackendError(f"Segment {path!r} is not a regular file")
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _stamp(identity: Tuple[int, ...]) -> str:
    # Without the device number, which a reboot may change.
    return ":".join(map(str, identity[1:]))


def scrub_receipt(path: str | Path) -> Path:
    return Path(f"{path}.scrub")


class ScrubState(NamedTuple):
    last: float  # when the segment was last scrubbed; 0 if never
    stamp: str = ""  # the file that failed its scrub, if one did
    failure: str = ""


def scrub_state(path: str | Path) -> ScrubState:
    receipt = scrub_receipt(path)
    try:
        last = receipt.stat().st_mtime
        raw = receipt.read_bytes().decode(errors="replace")
    except FileNotFoundError:
        return ScrubState(0.0)
    except OSError:
        return ScrubState(0.0)
    stamp, _, failure = raw.partition("\n")
    return ScrubState(last, stamp, failure)


def write_scrub_receipt(
    path: str | Path, failed: Optional[Tuple[str, str]]
) -> None:
    """Record a scrub: an empty receipt when it passed. For one that
    failed, the stamp of the file that failed, which keeps every process
    from serving it, and the reason. The receipt's mtime is the time of
    the scrub."""
    receipt = scrub_receipt(path)
    body = b""
    if failed is not None:
        body = f"{failed[0]}\n{failed[1][:1000]}".encode()
    with tempfile.NamedTemporaryFile(dir=receipt.parent, delete=False) as tmp:
        temporary = Path(tmp.name)
        try:
            os.fchmod(tmp.fileno(), 0o644)
            tmp.write(body)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(temporary, receipt)
            fd = os.open(receipt.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            temporary.unlink(missing_ok=True)


def scrub_overdue(
    specs: Iterable[SegmentSpec], scrub_days: float, now: float
) -> List[SegmentSpec]:
    """Segments not scrubbed for more than twice the period."""
    return [spec for spec in specs if _is_overdue(spec, scrub_days, now)]


def _is_overdue(spec: SegmentSpec, scrub_days: float, now: float) -> bool:
    """A segment is as young as the later of its last scrub and its
    file: one that was just published is not overdue."""
    last = scrub_state(spec.path).last
    try:
        last = max(last, os.stat(fs_path(spec.path)).st_mtime)
    except OSError:
        pass
    return last < now - 2 * scrub_days * 86400


SCRUB_DAYS = 30


class ScrubReport(TypedDict):
    segments: int
    failed: List[Dict[str, str]]
    overdue: int


def scrub_report(
    db: Any, scrub_days: float = SCRUB_DAYS, now: Optional[float] = None
) -> ScrubReport:
    """Scrub results of the segments searches use now: the ones that
    failed (and why) and how many are overdue. For the health check."""
    now = wall_time() if now is None else now
    failed: List[Dict[str, str]] = []
    overdue = total = 0
    with db.session() as session:
        rows = session.execute(
            text(
                "SELECT agent_group, manifest FROM indexgeneration "
                "WHERE current = true"
            )
        ).all()
    for group, manifest in rows:
        for spec in parse_manifest(manifest):
            total += 1
            state = scrub_state(spec.path)
            try:
                current = _stamp(_identity(spec.path))
            except OSError:
                current = ""
            if state.stamp and state.stamp == current:
                failed.append(
                    {
                        "group": group,
                        "path": spec.path,
                        "failure": state.failure,
                        "at": str(int(state.last)),
                    }
                )
            overdue += _is_overdue(spec, scrub_days, now)
    return ScrubReport(segments=total, failed=failed, overdue=overdue)


def open_segment(spec: SegmentSpec) -> Any:
    """Open a segment of a published generation, once per process while
    its file stays the same. Its digest must be the manifest's. That digest
    covers the checksum of every page, which ursadb checks as it first
    reads the page, so the file need not be read through."""
    identity = _identity(spec.path)
    if spec.size is not None and identity[2] != spec.size:
        raise BackendError(
            f"Segment {spec.path!r} size mismatch"
            f" (expected {spec.size}, got {identity[2]})"
        )
    receipt = scrub_receipt(spec.path)
    try:
        if (
            receipt.stat().st_size
            and receipt.read_bytes().split(b"\n", 1)[0]
            == _stamp(identity).encode()
        ):
            raise BackendError(f"Segment {spec.path!r} failed its scrub")
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise BackendError(
            f"Cannot read scrub result for {spec.path!r}"
        ) from exc
    opened_as = identity + _copy_identity(spec.path)
    with _OPEN_LOCK:
        cached = _OPEN.get(spec.path)
    if cached is not None and cached[:2] == (opened_as, spec.sha256):
        return cached[2]
    segment = call_ursadb(
        f"open of {spec.path}", lambda m: open_segment_file(m, spec.path)
    )
    if _identity(spec.path) != identity:
        raise BackendError(f"Segment {spec.path!r} changed while opened")
    if segment.digest.hex() != spec.sha256:
        raise BackendError(f"Segment {spec.path!r} digest mismatch")
    with _OPEN_LOCK:
        _OPEN[spec.path] = (opened_as, spec.sha256, segment)
    return segment


def open_segments(specs: List[SegmentSpec]) -> List[Any]:
    """Open a generation's segments. Open segments whose file is gone or
    changed are dropped first, so a deleted generation does not keep its
    disk."""
    with _OPEN_LOCK:
        for path, (identity, _, _) in list(_OPEN.items()):
            try:
                if _identity(path) + _copy_identity(path) == identity:
                    continue
            except BackendError:
                pass
            del _OPEN[path]
    return [open_segment(spec) for spec in specs]


def query_ir(
    query: Optional[str],
    translation: Any,
    learns: Optional[List[str]] = None,
    pinned_ns: Optional[int] = None,
) -> str:
    """The translated query, or '"all"' for a full scan, with what a search
    that `learns` asks of the values of files (see learned.plan)."""
    if (
        query is None
        or not isinstance(translation, dict)
        or (ir := translation.get("combined_ir")) is None
        or (query.strip() == EVERY_FILE and ir != "all")
    ):
        # Soundness: never narrow without a stored IR.
        return ALL
    facts = translation.get("facts")
    return json.dumps(learned.plan(ir, facts, learns, pinned_ns))


def resolve_ursadb_ir(job: Job, yarax_job: Optional[YaraxJob]) -> str:
    """The yx2ursa JSON IR for `job`, or '"all"' for a full scan."""
    return query_ir(
        None if job.shared_sweep else job.ursadb_query,
        yarax_job.translation if yarax_job is not None else None,
        job.learns,
        job.pinned_ns,
    )


# SQL: the current generation of a group and its last catalog file, both from
# one snapshot. A generation to `retain` until a search refers to it is locked
# by its id: a lock on the current one would wait out a rollback and then find
# none at all. It is `stale` when another one became current meanwhile.
PINNED = """
    SELECT pinned.*, {retain} AND pinned.generation_id IS NOT NULL AND (
        SELECT current FROM indexgeneration
        WHERE id = pinned.generation_id AND {retain} FOR KEY SHARE
    ) IS NOT TRUE AS stale
    FROM (
        SELECT
            (SELECT id FROM indexgeneration
             WHERE agent_group = {group} AND current) AS generation_id,
            coalesce((SELECT max(id) FROM catalogfile
                      WHERE agent_group = {group}), 0) AS tail
    ) AS pinned
"""
_PIN = text("SAVEPOINT pin;" + PINNED.format(group=":group", retain=":retain"))


def pinned(session: Session, read: Callable[[], Result[Any]]) -> List[Any]:
    """The rows of `read`, which has PINNED after a savepoint `pin`: to go
    back to it lets go of the lock on a stale generation."""
    for _ in range(PIN_ATTEMPTS):
        rows = list(read())
        if not any(row.stale for row in rows):
            return rows
        session.execute(text("ROLLBACK TO SAVEPOINT pin"))
    raise BackendError("The current index generation kept changing")


def scope(row: Any) -> PinnedScope:
    """The generation and the catalog files above its watermark, from a row
    with PINNED."""
    generation, tail = row.generation_id, int(row.tail)
    if generation is None and tail == 0:
        return PinnedScope([])
    label = "tail" if generation is None else f"gen:{generation}"
    return PinnedScope([f"ursadb:{label}"], generation, tail)


def pin(session: Session, group: str, *, retain: bool = False) -> PinnedScope:
    """The scope of a group now (see PINNED)."""
    given = {"group": group, "retain": retain}
    return scope(pinned(session, lambda: session.execute(_PIN, given))[0])


# SQL: the catalog rows of the `group` a search pinned at `generation` and
# `tail` covers: those of the generation, checked against the catalog when it
# was published, and the tail above its watermark.
COVERED_ROWS = """
    SELECT coalesce(g.file_count + cardinality(g.not_indexed), 0)
        + (SELECT count(*) FROM catalogfile
           WHERE agent_group = :group
             AND id > coalesce(g.watermark, 0) AND id <= :tail)
    FROM (SELECT 1) AS one
    LEFT JOIN indexgeneration g ON g.id = :generation
"""


# Catalog ids between two kept counts, at least.
COUNT_STEP = 4096
# SQL: `files` and `stored` samples among the catalog rows of a group up to
# an id, from the last count kept below it.
ROWS_UP_TO = """
    SELECT coalesce(k.files, 0) + t.files AS files,
           coalesce(k.stored, 0) + t.stored AS stored
    FROM (SELECT 1) AS one
    LEFT JOIN LATERAL (
        SELECT * FROM catalogcount
        WHERE agent_group = {group} AND last_id <= {last}
        ORDER BY last_id DESC LIMIT 1
    ) AS k ON true
    CROSS JOIN LATERAL (
        SELECT count(*) AS files, count(source) AS stored FROM catalogfile
        WHERE agent_group = {group} AND id > coalesce(k.last_id, -1)
          AND id <= {last}
    ) AS t
"""
_ROWS = Prepared("rows", ROWS_UP_TO.format(group=":group", last=":last"))
# Of the files up to `last` but after `floor`: the ones not retired by the
# `pin`, and whether any is a stored sample.
_ACTIVE = Prepared(
    "active",
    f"""
    SELECT t.files - f.files - (
        SELECT count(*) FROM catalogfile
        WHERE agent_group = :group AND id > :floor AND id <= :last
            AND retired_ns IS NOT NULL AND coalesce(retired_ns <= :pin, true)
    ) AS files, t.stored > f.stored AS stored
    FROM ({ROWS_UP_TO.format(group=":group", last=":last")}) AS t,
        ({ROWS_UP_TO.format(group=":group", last=":floor")}) AS f
    """,
)
_KEEP_COUNT = text(
    "INSERT INTO catalogcount (agent_group, last_id, files, stored)"
    " SELECT :group, :last, files, stored FROM ("
    + ROWS_UP_TO.format(group=":group", last=":last")
    + ") AS counted WHERE :last - (SELECT coalesce(max(last_id), 0)"
    " FROM catalogcount WHERE agent_group = :group) >= :step"
)


def keep_count(session: Session, group: str, last: int) -> None:
    """Keep the count of the group's catalog rows up to `last`, its newest,
    unless one was kept shortly before. Call while holding the catalog lock
    exclusively: rows are never deleted and ids commit in order, so what is
    counted then stays true."""
    params = dict(group=group, last=last, step=COUNT_STEP)
    session.connection().execute(_KEEP_COUNT, params)


def retired_at(pinned_ns: Optional[int], table: Any = CatalogFile) -> Any:
    retired = col(table.retired_ns)
    if pinned_ns is None:
        return retired.is_not(None)
    return and_(retired.is_not(None), retired <= pinned_ns)


# SQL: the files of a group up to `last` that were retired by the `pin`, but
# for those that a newer row took the place of.
RETIRED = """
    SELECT count(*) FROM catalogfile
    WHERE agent_group = {group} AND id <= {last} AND retired_ns IS NOT NULL
        AND retired_ns <= {pin} AND superseded_by IS NULL
"""
_RETIRED = Prepared(
    "retired", RETIRED.format(group=":group", last=":tail", pin=":pin")
)


def retired_count(
    session: Session, group: str, tail_watermark: int, pinned_ns: int
) -> int:
    found = _RETIRED(session, group=group, tail=tail_watermark, pin=pinned_ns)
    return found.scalar_one()


# SQL: the last place taken in the closing order, by a range or a revocation.
LAST_PLACE = """greatest(
    (SELECT coalesce(max(closed_seq), 0) FROM huntrange),
    (SELECT coalesce(max(seq), 0) FROM huntrevocation)
)"""


def last_place() -> Any:
    return literal_column(LAST_PLACE, BigInteger)


def revoked(key: Tuple[Any, ...], group: Any, seq: Any = None) -> Any:
    """SQL condition: a canary miss revoked the plan, build, translator
    and salt of `key` on the `group`, at a place up to `seq` if given."""
    plan, build, translator, salt = key
    found = sa_select(col(HuntRevocation.seq)).where(
        col(HuntRevocation.plan_hash) == plan,
        col(HuntRevocation.engine_build_hash) == build,
        col(HuntRevocation.translator_key).is_not_distinct_from(translator),
        col(HuntRevocation.index_salt) == salt,
        col(HuntRevocation.agent_group) == group,
    )
    if seq is not None:
        found = found.where(col(HuntRevocation.seq) <= seq)
    return found.correlate_except(HuntRevocation).exists()


def closed_range(ledger: Tuple[Any, ...], salt: Optional[int] = None) -> Any:
    """SQL condition: the range is a closed one of the `ledger`, and no
    miss the search could see revoked it. Of the index `salt`, by default
    the running one."""
    if salt is None:
        from ..reuse import INDEX_SALT as salt
    plan, build, translator = ledger[:3]
    seq = ledger[3] if len(ledger) > 3 else None
    seen = [col(HuntRange.closed_seq) <= seq] if seq is not None else []
    return and_(
        col(HuntRange.closed),
        *seen,
        ~revoked((plan, build, translator, salt), HuntRange.agent_group, seq),
        col(HuntRange.plan_hash) == plan,
        col(HuntRange.engine_build_hash) == build,
        col(HuntRange.translator_key).is_not_distinct_from(translator),
        col(HuntRange.index_salt) == salt,
    )


def answering(ledger: Tuple[Any, ...], salt: Optional[int] = None) -> Any:
    """SQL condition: the closed range of the `ledger` covers the catalog
    file, a stored sample active at its pin."""
    return and_(
        closed_range(ledger, salt),
        col(HuntRange.agent_group) == CatalogFile.agent_group,
        col(CatalogFile.id) <= HuntRange.last_id,
        col(CatalogFile.source).is_not(None),
        ~retired_at(HuntRange.pinned_ns),
    )


def answered(ledger: Ledger, salt: Optional[int] = None) -> Any:
    """SQL condition: a closed range of the `ledger` has the file's
    verdict: a match row, or no row at all for no match."""
    if ledger is None:
        return literal(False)
    return sa_select(col(HuntRange.id)).where(answering(ledger, salt)).exists()


def to_scan(
    pinned_ns: Optional[int], ledger: Ledger = None, salt: Optional[int] = None
) -> Any:
    """SQL condition: the file is active at the pin and the `ledger`
    has no outcome for it that a search can take over."""
    return and_(~retired_at(pinned_ns), ~answered(ledger, salt))


@contextmanager
def _tried(session: Session, ms: Optional[int]) -> Iterator[Any]:
    """A savepoint for what a search does without, with `ms` for each of its
    statements: what Postgres fails in it is logged and undone."""
    try:
        with session.begin_nested() as attempt:
            if ms is not None:
                set_statement_timeout(session, ms)
            yield attempt
    except SQLAlchemyError as exc:
        logging.warning("Values of files: %s", type(exc).__name__)


def _may_have(
    session: Session,
    generation_id: Optional[int],
    asked: Optional[Dict[str, Any]],
    remaining_ms: Callable[[], Optional[int]],
) -> Optional[Set[int]]:
    """The indexed files that may have a value `asked` for (see
    learned.plan). None when they are more than half of the files, as a
    search does better to scan every file then, or can't be looked up."""
    if asked is None or generation_id is None:
        return None
    found = None
    with _tried(session, remaining_ms()) as attempt:
        gen = session.get_one(IndexGeneration, generation_id)
        most = gen.file_count // 2
        found = learned.may_have(
            session, gen.agent_group, gen.watermark, asked, most
        )
        attempt.rollback()  # Restores the statement timeout.
    return found


def narrowed(
    session: Session, pins: Dict[str, PinnedScope], ir: str, ms: int = TOLD_MS
) -> str:
    """The query `ir`: as it is when the values told of files narrow it in
    every group, else without what it asks of them."""
    asked, plain = learned.unwrap(ir)
    for _, generation_id, tail_watermark in pins.values():
        found = _may_have(session, generation_id, asked, lambda: ms)
        if found is None and tail_watermark is not None:
            return plain
    return ir


_GENERATION = Prepared(
    "generation",
    sa_select(
        col(IndexGeneration.agent_group),
        col(IndexGeneration.watermark),
        col(IndexGeneration.file_count),
        col(IndexGeneration.manifest),
        col(IndexGeneration.not_indexed),
    ).where(col(IndexGeneration.id) == bindparam("id")),
)


# The raw files of a group that are active at the pin. Each column is one
# value: a row a file takes longer to read than to look at the file.
_RAW = """
    SELECT array_agg(id), string_agg(path, decode('00', 'hex')),
        string_agg(coalesce(raw_stamp, ''), ' ')
    FROM catalogfile
    WHERE agent_group = :group AND source IS NULL
        AND (retired_ns IS NULL OR retired_ns > :pin) AND """


def _raw_files(
    session: Session,
    group: str,
    pin: Optional[int],
    ids: Sequence[int],
    size: int,
) -> Iterator[Tuple[List[int], bytes, str]]:
    """The ids, paths and stamps of the raw files with some `ids`, those of
    `size` ids at a time."""
    for at in range(0, len(ids), size):
        some, scope = ids[at : at + size], dict(group=group, pin=pin)
        if isinstance(some, range):
            which = "id BETWEEN :first AND :last"
            scope.update(first=some[0], last=some[-1])
        else:
            which = "id = ANY(CAST(:ids AS bigint[]))"
            scope.update(ids=learned.array(some))
        raw, paths, stamps = session.execute(text(_RAW + which), scope).one()
        if raw:
            yield raw, bytes(paths), stamps


def _selected(
    session: Session,
    group: str,
    generation_id: Optional[int],
    ir: str,
    remaining_ms: Callable[[], Optional[int]],
    estimate: bool = False,
    index_read: Callable[[int], None] = lambda size: None,
    floor: int = 0,
    found: Optional[Set[int]] = None,
    rewritten: Optional[Callable[..., Iterable[int]]] = None,
) -> Tuple[int, Optional[bytes], List[int]]:
    """The watermark, packed candidate ids and ids omitted from the index.
    None in place of the buffer means every id up to the watermark. An
    estimate skips the buffer on zero matches. The bytes of index read go to `index_read`. With a `floor`,
    the segments of a generation that ends at or below it are left out:
    they hold no id above it. `found` is what _may_have said, if the caller
    asked. Of the raw files that only their values leave out, the ones that
    are `rewritten` are candidates."""
    if generation_id is None:
        return 0, b"", []
    gen = _GENERATION(session, id=generation_id).first()
    if gen is None or gen.agent_group != group:
        raise BackendError(f"Pinned generation {generation_id} is gone")
    below = (
        floor
        and session.execute(
            sa_select(col(IndexGeneration.manifest))
            .where(col(IndexGeneration.agent_group) == group)
            .where(col(IndexGeneration.watermark) <= floor)
            .order_by(col(IndexGeneration.id).desc())
            .limit(1)
        ).scalar()
    )
    old = set(parse_manifest(below)) if below else set()
    segments = open_segments(
        [s for s in parse_manifest(gen.manifest) if s not in old]
    )

    def listed(ir: str) -> bytes:
        ids, complete, touched = call_ursadb(
            "select",
            lambda m: m.select_ids(
                segments, ir, remaining_ms(), with_bytes=True
            ),
        )
        index_read(touched)
        if not complete:
            raise BackendError("ursadb select ran out of time")
        return ids

    asked, ir = learned.unwrap(ir)
    if found is None:
        found = _may_have(session, generation_id, asked, remaining_ms)
    if asked is not None and found is not None:
        # The query's candidates that may have a value it asks for, or
        # match without one.
        if asked["left"] is not None:
            found.update(_ids(listed(json.dumps(asked["left"]))))
        others: Sequence[int] = range(floor + 1, gen.watermark + 1)
        if ir != ALL:
            wide = {*_ids(listed(ir))}
            found &= wide
            others = sorted(id for id in wide - found if id > floor)
        if rewritten:
            found.update(rewritten(asked["pin"], others, found))
        ids = pack(f"<{len(found)}Q", *sorted(found))
        return gen.watermark, ids, gen.not_indexed
    if ir == ALL:
        # The segments and omitted IDs cover the catalog up to the watermark.
        # Whether all it had is still there shows as its batches are read.
        held = _ROWS(session, group=group, last=gen.watermark).scalar_one()
        expected = gen.file_count + len(gen.not_indexed)
        if held != expected:
            raise BackendError(
                f"ursadb catalog is missing {expected - held} file(s)"
            )
        return gen.watermark, None, []
    if estimate:
        # Publishing verified that the segments have distinct catalog ids.
        count, complete = call_ursadb(
            "select count",
            lambda m: m.select_count(segments, ir, remaining_ms()),
        )
        if not complete:
            raise BackendError("ursadb select ran out of time")
        if not count:
            return gen.watermark, b"", gen.not_indexed
    return gen.watermark, listed(ir), gen.not_indexed


def _id_chunks(ids: bytes, omitted: List[int]) -> Iterator[List[int]]:
    if len(ids) % 8:
        raise BackendError("ursadb returned a truncated id buffer")
    if omitted:
        ordered = merge(
            map(itemgetter(0), iter_unpack("<Q", ids)), sorted(omitted)
        )
        distinct = (id for id, _ in groupby(ordered))
        while chunk := list(islice(distinct, ID_CHUNK)):
            yield chunk
    else:
        for offset in range(0, len(ids), ID_CHUNK * 8):
            count = min(ID_CHUNK, (len(ids) - offset) // 8)
            yield list(unpack_from(f"<{count}Q", ids, offset))


def _ids(packed: bytes) -> Iterator[int]:
    return chain.from_iterable(_id_chunks(packed, []))


# The ledger in a statement that is built once: `bound` has its values.
_LEDGER = ("plan", "build", "translator", "seq")
BOUND: Any = tuple(map(bindparam, _LEDGER))
BOUND_SALT: Any = bindparam("salt")


def bound(ledger: Ledger, **values: Any) -> Dict[str, Any]:
    from ..reuse import INDEX_SALT

    # Nothing has the plan "". Without a place, all closed by now.
    held = *(ledger or ("", "", None)), LAST_ID
    named = zip(_LEDGER, held, strict=False)
    return dict(named, salt=INDEX_SALT, **values)


# What candidate_rows reads of the files with some `ids`, and of the next ones
# up to the `tail`: whether they are active at the pin, and whether they match,
# or NULL, by what a range of the ledger has.
_match = (
    sa_select(col(HuntMatch.range_id))
    .where(col(HuntMatch.range_id) == HuntRange.id)
    .where(col(HuntMatch.catalog_file_id) == CatalogFile.id)
    .correlate(HuntRange, CatalogFile)
)
_files = (
    sa_select(
        col(CatalogFile.id),
        col(CatalogFile.size),
        ~retired_at(bindparam("pin")),  # type: ignore
        sa_select(func.bool_or(_match.exists()))
        .where(answering(BOUND, BOUND_SALT))
        .scalar_subquery(),
    )
    .where(col(CatalogFile.agent_group) == bindparam("group"))
    .order_by(col(CatalogFile.id))
)
_LISTED = Prepared(
    "listed",
    _files.where(
        col(CatalogFile.id) == any_(bindparam("ids", type_=ARRAY(BigInteger)))
    ),
    # Postgres thinks that a plan for each list would be worth its time.
    first=f"SET LOCAL plan_cache_mode = force_generic_plan; {BY_INDEX}",
)
_TAIL = Prepared(
    "tail",
    _files.where(
        col(CatalogFile.id).between(bindparam("after"), bindparam("tail"))
    ).limit(bindparam("most")),
    first=BY_INDEX,
)


def candidate_rows(
    session: Session,
    group: str,
    generation_id: Optional[int],
    tail_watermark: int,
    ir: str,
    pinned_ns: Optional[int],
    progress: Callable[[], None] = lambda: None,
    remaining_ms: Callable[[], Optional[int]] = lambda: None,
    ledger: Ledger = None,
    index_read: Callable[[int], None] = lambda size: None,
    reused: Callable[[int, List[int]], Any] = lambda count, ids: None,
    *,
    floor: int = 0,
    most: Optional[int] = None,
    found: Optional[Set[int]] = None,
) -> Iterator[Tuple[int, Optional[int]]]:
    """Yield the catalog ID and the size of each candidate in the pinned
    scope above `floor` that the `ledger` does not answer. The bytes of
    index the select read go to `index_read`, and the number of candidates
    the ledger answers, with the IDs of those that matched, to `reused`.
    With `most`, TooMany is raised when the select finds more candidates,
    or when a raw file is left out for a value (see `_selected`, which has
    `found` too): the web server may not see the files.
    """

    def rewritten(
        pin: Optional[int], others: Sequence[int], selected: Set[int]
    ) -> Iterator[int]:
        # A value only rules a file out while it has its registered stamp.
        # Already selected ids are harmless: the answer is a set.
        # All that is being looked at is one RAW_CHUNK, for slow disks.
        many = len(others) > RAW_CHUNK
        size = max(1, RAW_CHUNK // CHECKERS) if many else RAW_CHUNK
        pending = deque()
        for chunk in _raw_files(session, group, pin, others, size):
            if most is not None:
                if any(id not in selected for id in chunk[0]):
                    raise TooMany  # Only a worker sees the raw files.
                continue
            progress()
            if not many:
                yield from filerecord.changed_rows(*chunk)
                continue
            if len(pending) == CHECKERS:
                yield from pending.popleft().result()
            pending.append(_CHECKS.submit(filerecord.changed_rows, *chunk))
        for result in pending:
            yield from result.result()
            progress()

    watermark, ids, omitted = _selected(
        session,
        group,
        generation_id,
        ir,
        remaining_ms,
        index_read=index_read,
        floor=floor,
        found=found,
        rewritten=rewritten,
    )
    if ids is None:  # A search of every file is counted, not listed.
        raise BackendError("The values of files can't be looked up")
    if most is not None and len(ids) // 8 + len(omitted) > most:
        raise TooMany
    pin = LAST_ID if pinned_ns is None else pinned_ns
    scope = bound(ledger, group=group, pin=pin)

    def catalog_rows() -> Iterator[Any]:
        for every in _id_chunks(ids, omitted):
            if not (chunk := [id for id in every if id > floor]):
                continue
            rows = _LISTED(session, **scope, ids=chunk).all()
            if len(rows) != len(chunk):
                first = next(
                    id
                    for id, row in zip_longest(chunk, rows)
                    if row is None or row[0] != id
                )
                raise BackendError(
                    f"ursadb catalog is missing {len(chunk) - len(rows)} file(s), "
                    f"first id {first}"
                )
            progress()
            yield from rows
            del rows
        after = max(watermark, floor)
        while after < tail_watermark:
            rows = _TAIL(
                session,
                **scope,
                after=after + 1,
                tail=tail_watermark,
                most=ID_CHUNK,
            ).all()
            if not rows:
                break
            after = rows[-1][0]
            progress()
            yield from rows
            del rows

    known, matched = 0, []
    for id, size, active, match in catalog_rows():
        if active and match is None:
            yield id, size
        elif active:
            known += 1
            if match:
                matched.append(id)
    reused(known, matched)


def admits(
    session: Session,
    group: str,
    generation_id: Optional[int],
    ir: str,
    remaining_ms: Callable[[], Optional[int]] = lambda: None,
) -> Tuple[Callable[[int], bool], int]:
    """Whether a search with the IR `ir` pinned on the generation would
    select a catalog id, before retirements and the ledger: an index
    candidate, an id the generation omits, or one above its watermark
    (the tail). With the bytes of ids that answer holds. The values of
    files don't count: more may be known now than when it selected."""
    _, ir = learned.unwrap(ir)
    if ir == ALL:
        return (lambda id: True), 0
    watermark, ids, omitted = _selected(
        session, group, generation_id, ir, remaining_ms
    )
    assert ids is not None
    if len(ids) % 8:
        raise BackendError("ursadb returned a truncated id buffer")
    if sys.byteorder == "little":
        sorted_ids: Any = memoryview(ids).cast("Q")
    else:
        sorted_ids = array("Q", ids)
        sorted_ids.byteswap()
    extra = frozenset(omitted)

    def selected(id: int) -> bool:
        if id > watermark or id in extra:
            return True
        at = bisect_left(sorted_ids, id)
        return at < len(sorted_ids) and sorted_ids[at] == id

    return selected, len(ids)


def set_statement_timeout(session: Session, ms: int) -> None:
    session.execute(text("SET LOCAL statement_timeout = :ms"), {"ms": ms})


def candidate_count(
    session: Session,
    group: str,
    generation_id: Optional[int],
    tail_watermark: int,
    pinned_ns: Optional[int],
    remaining_ms: Callable[[], Optional[int]] = lambda: None,
    ledger: Ledger = None,
    floor: int = 0,
    *,
    submitting: bool = False,
) -> Tuple[int, int]:
    """How many files a search of every file scans, the catalog files of
    the active pinned scope, and how many of those the `ledger` answers
    instead. Counted in the database, so nothing is listed before the
    first batch is queued."""
    ms = remaining_ms()
    if ms is not None:
        set_statement_timeout(session, ms)
    _selected(session, group, generation_id, ALL, remaining_ms)
    active, stored = _ACTIVE(
        session, group=group, floor=floor, last=tail_watermark, pin=pinned_ns
    ).one()
    if not stored or ledger is None:
        return active, 0
    if submitting:
        # Counting and copying stored answers can take a whole select.
        could_answer = sa_select(col(HuntRange.id)).where(
            col(HuntRange.agent_group) == group, closed_range(ledger)
        )
        if session.scalar(could_answer.limit(1)) is not None:
            raise TooMany
        return active, 0
    known = session.execute(
        sa_select(func.count()).where(
            col(CatalogFile.agent_group) == group,
            col(CatalogFile.id).between(floor + 1, tail_watermark),
            ~retired_at(pinned_ns),
            answered(ledger),
        )
    ).scalar_one()
    return active - known, known


def candidate_bytes(
    session: Session,
    group: str,
    generation_id: Optional[int],
    tail_watermark: int,
    ir: str,
    pinned_ns: Optional[int],
    remaining_ms: Callable[[], int],
    ledger: Ledger = None,
    enough: Callable[[int], bool] = lambda total: False,
) -> int:
    """The total size of the files `candidate_rows` would list, summed in
    the database, or as much of it as it took for `enough` to hold."""
    watermark, ids, omitted = _selected(
        session, group, generation_id, ir, remaining_ms, estimate=True
    )
    if ids is None:
        ids, watermark = b"", 0  # Every file is in the range below.
    totals = sa_select(
        func.count(),
        func.coalesce(
            func.sum(CatalogFile.size).filter(to_scan(pinned_ns, ledger)), 0
        ),
    ).where(col(CatalogFile.agent_group) == group)
    total = 0
    tail = (None,) if tail_watermark > watermark else ()
    for chunk in chain(_id_chunks(ids, omitted), tail):
        if enough(total):
            break
        scope = (
            col(CatalogFile.id).between(watermark + 1, tail_watermark)
            if chunk is None
            else col(CatalogFile.id) == any_(literal(chunk, ARRAY(BigInteger)))
        )
        set_statement_timeout(session, remaining_ms())
        found, size = session.execute(totals.where(scope)).one()
        if chunk is not None and found != len(chunk):
            raise BackendError(
                f"ursadb catalog is missing {len(chunk) - found} file(s)"
            )
        total += int(size)
    return total


_SEARCH_LEDGER = Prepared(
    "search_ledger",
    sa_select(
        col(Job.reuse_key),
        col(YaraxJob.engine_build_hash),
        col(YaraxJob.translator_key),
        col(Job.reuse_seq),
        col(JobAgent.blind),
    )
    .join(JobAgent, col(JobAgent.job_id) == col(Job.internal_id))
    .outerjoin(YaraxJob, col(YaraxJob.job_id) == col(Job.internal_id))
    .where(col(JobAgent.id) == bindparam("binding")),
)


def search_ledger(session: Session, job: Job, job_agent_id: int) -> Ledger:
    """The plan, build and translator a search reuses ranges of in the
    group of `job_agent_id`, if any, and the closing order its selects
    began at (None before they did). A group whose select ran on a worker
    whose filters change bytes (see begin_select) reuses nothing: its
    count, its batches and the matches it takes over all go without."""
    if not job.reuse_key:
        return None
    found = _SEARCH_LEDGER(session, binding=job_agent_id).one()
    plan, build, translator, seq, blind = found
    if blind or not build:
        return None
    # A search not yet selecting may use no range closed later.
    return plan, build, translator, seq or 0


_TRY = text("SAVEPOINT tried; SET LOCAL statement_timeout = :ms")
_TRIED = text("ROLLBACK TO SAVEPOINT tried; RELEASE SAVEPOINT tried")


class Selected(NamedTuple):
    """The candidates of a group, found while the search is submitted."""

    ids: List[int]
    sizes: List[Optional[int]]
    lookup_ns: int
    index_bytes: int
    reused: int
    matched: List[int]
    stream: int = 0

    @property
    def expected(self) -> int:
        return self.stream or len(self.ids)


def select_small(
    session: Session,
    group: str,
    scope: PinnedScope,
    ir: str,
    pinned_ns: int,
    ledger: Ledger,
    most: int,
) -> Optional[Selected]:
    """List up to `most` candidates, or count a full scan to stream, within
    ADMIT_MS. None leaves the select to a worker, whatever the reason."""
    started = monotonic_ns()
    # Import hashes are those of a YARA-X build: a worker knows its own.
    if scope.tail_watermark is None or most < 0 or '"imphash ' in ir:
        return None
    index_bytes: List[int] = []
    reused: List[int] = []
    matched: List[int] = []

    def remaining_ms() -> int:
        ms = ADMIT_MS - (monotonic_ns() - started) // 1_000_000
        if ms <= 0:
            raise TooMany
        return ms

    session.execute(_TRY, {"ms": ADMIT_MS})
    try:
        if ir == ALL:
            # Only a worker may wait for a certificate (see await_close)
            # or copy an unbounded number of stored matches.
            if (
                ledger is not None
                and session.scalar(text(_UNCERTIFIED), {"plan": ledger[0]})
                is not None
            ):
                return None
            count, _ = candidate_count(
                session,
                group,
                scope.generation_id,
                scope.tail_watermark,
                pinned_ns,
                remaining_ms,
                ledger,
                submitting=True,
            )
            remaining_ms()
            if not count:
                return None
            return Selected([], [], monotonic_ns() - started, 0, 0, [], count)
        found = candidate_rows(
            session,
            group,
            scope.generation_id,
            scope.tail_watermark,
            ir,
            pinned_ns,
            remaining_ms=remaining_ms,
            ledger=ledger,
            index_read=index_bytes.append,
            reused=lambda count, ids: (
                reused.append(count),
                matched.extend(ids),
            ),
            most=most,
        )
        files = list(islice(found, most + 1))
    except TooMany:
        return None
    except Exception as exc:
        # Out of time, most often: the worker says so if it is an error.
        logging.info("Leaving a select to a worker: %s", type(exc).__name__)
        return None
    finally:
        session.execute(_TRIED)  # Restores the statement timeout.
    if len(files) > most:
        return None
    return Selected(
        [id for id, _ in files],
        [size for _, size in files],
        monotonic_ns() - started,
        sum(index_bytes),
        sum(reused),
        matched,
    )


# The last search of the plan that scanned files and finished without a
# certificate so far: if its row is locked, it is about to get it, and to
# close its ranges. Only one: to hold a row and wait for the next could
# deadlock with a certifier of both.
_UNCERTIFIED = (
    "SELECT internal_id FROM job WHERE reuse_key = :plan AND status = 'done'"
    " AND certificate IS NULL AND bytes_scanned > 0 ORDER BY finished DESC LIMIT 1"
)
_CLOSING = Prepared(
    "closing",
    # Chosen first: with a LIMIT here, one that has its certificate after the
    # wait would stay locked while Postgres goes on to the next.
    f"SELECT 1 FROM job WHERE internal_id = ({_UNCERTIFIED}) FOR KEY SHARE",
    first="SELECT set_config('lock_timeout', :wait, true);",
)


def await_close(session: Session, job: Job, seconds: float) -> None:
    """Before a search of every file fixes what it takes over: wait, not
    longer than some `seconds`, for the ranges of its plan that are about to
    close (see Database._certify). To scan the files again takes longer, for
    this search and for others."""
    if job.reuse_key and job.reuse_seq is None:
        try:
            _CLOSING(session, plan=job.reuse_key, wait=f"{seconds}s")
        except OperationalError:
            logging.info("Not waiting any longer for a range to close")
        session.rollback()


# Its worker may be of a release with another index than the one that took the
# search in. Only the first select reads the closing order. Closes and
# revocations are serialized and each commits its place before the next takes
# one, so every place up to the committed maximum is committed; the shared
# lock waits out a close in flight anyway.
_BEGIN = Prepared(
    "begin_select",
    update(Job)
    .where(col(Job.internal_id) == bindparam("job"))
    .values(reuse_seq=func.coalesce(col(Job.reuse_seq), last_place()))
    .add_cte(
        update(JobAgent)
        .where(col(JobAgent.id) == bindparam("binding"))
        .values(blind=func.nullif(bindparam("unread"), False))
        .cte("marked"),
        delete(HuntRange)
        .where(col(HuntRange.job_id) == bindparam("job"))
        .where(
            col(HuntRange.agent_group)
            == sa_select(col(AgentGroup.name))
            .join(JobAgent, col(JobAgent.agent_id) == col(AgentGroup.id))
            .where(col(JobAgent.id) == bindparam("binding"))
            .scalar_subquery()
        )
        .where(~col(HuntRange.closed))
        .where(
            bindparam("unread")
            | (col(HuntRange.index_salt) != bindparam("salt"))
        )
        .cte("dropped"),
    ),
    first=f"SELECT pg_advisory_xact_lock_shared({CLOSE_LOCK}) FROM job"
    " WHERE internal_id = :job AND reuse_seq IS NULL;",
)


def begin_select(
    session: Session, db: Any, claim: Any, job_agent_id: int, blind: bool
) -> bool:
    """Fix which closed ranges the search takes over, at its first
    select: the ones closed by now. Later selects, the take-over of
    matches and the certificate all use the same set. A `blind` select
    (its worker's filters change bytes, so it scans every file) marks its
    group to reuse nothing, and the group's own range will not close:
    what it scanned is not what the index read.

    False, and nothing written, when the select no longer holds its
    lease: a late select must not change the flag of the one that took
    its place. The search stays locked until the commit, so the lease
    can't change hands in between."""
    from ..reuse import INDEX_SALT

    job = claim.job
    if not db.holds_select(session, job.id, claim.token):
        return False
    _BEGIN(
        session,
        job=job.internal_id,
        binding=job_agent_id,
        unread=blind,
        salt=INDEX_SALT,
    )
    session.commit()
    return True


def select_dataset(
    agent: Any, claim: Any, renew: Callable[[], None], pop_size: int
) -> None:
    """Select the candidates of the pinned generation and tail, and queue
    them in batches. Stored samples a closed range of the search's plan
    answers have their outcome already, and are left out.
    A worker whose filters scan other bytes than the index read selects
    every file: the index can't narrow what it never saw. A search of
    every file only counts them here; its batches are read from the
    catalog, in id order, as the queue takes them."""
    job = claim.job
    if claim.part != SELECT_PART:
        raise RuntimeError("Not a dataset select")
    if claim.tail_watermark is None:
        raise BackendError("The search was not pinned on an ursadb index")
    deadline = monotonic() + claim.timeout  # As the lease has it.
    goes_on = agent.db.deadline_keeper(claim.token, claim.timeout, renew)

    def progress() -> None:
        # Restart the step's timeout, here and in the database, and know
        # when it runs out.
        nonlocal deadline
        deadline = monotonic() + claim.timeout
        goes_on(claim.timeout)

    def remaining_ms() -> Optional[int]:
        # ursadb blocks in Rust, past the step's alarm.
        if claim.timeout <= 0:
            return None
        ms = int((deadline - monotonic()) * 1000)
        if ms <= 0:
            raise BackendError("No time left for the ursadb select")
        return ms

    started = monotonic_ns()
    index_bytes: List[int] = []
    reused: List[int] = []
    matched: List[int] = []
    group = agent.group_id
    blind = agent.plugins.changes_bytes
    staging_ns = 0
    with agent.db.session() as session:
        yarax_job = session.exec(
            select(YaraxJob).where(YaraxJob.job_id == job.internal_id)
        ).first()
        ir = ALL if blind else resolve_ursadb_ir(job, yarax_job)
        binding, floor = session.exec(
            select(JobDataset.job_agent_id, JobAgent.reuse_floor)
            .join(JobAgent)
            .where(JobDataset.id == claim.dataset_pk)
        ).one()
        floor = floor or 0
        if ir == ALL and not blind:
            await_close(session, job, min(30, claim.timeout / 2))
        if not begin_select(session, agent.db, claim, binding, blind):
            return
        ledger = search_ledger(session, job, binding)
        more = bool(job.learns) and not blind
        while more:
            more = False
            ms = remaining_ms()
            with _tried(session, ms and ms // 20):
                more = learned.advance(
                    session, group, job.learns, claim.tail_watermark
                )
            session.commit()
            if more:
                progress()
        asked, plain = learned.unwrap(ir)
        found = _may_have(session, claim.generation_id, asked, lambda: TOLD_MS)
        if found is None:
            ir = plain
        if ir == ALL:
            expected, known = candidate_count(
                session,
                group,
                claim.generation_id,
                claim.tail_watermark,
                job.pinned_ns,
                remaining_ms,
                ledger,
                floor,
            )
            reused.append(known)
        else:
            candidates = candidate_rows(
                session,
                group,
                claim.generation_id,
                claim.tail_watermark,
                ir,
                job.pinned_ns,
                progress,
                remaining_ms,
                ledger,
                index_bytes.append,
                lambda count, ids: (reused.append(count), matched.extend(ids)),
                floor=floor,
                found=found,
            )
            expected = parts = 0
            while chunk := list(islice(candidates, pop_size)):
                staging_started = monotonic_ns()
                staged = agent.db.stage_batches(
                    job.id, claim.token, parts, expected, chunk
                )
                if not staged:
                    return
                parts += staged
                expected += len(chunk)
                renew()
                staging_ns += monotonic_ns() - staging_started
    lookup_ns = monotonic_ns() - started - staging_ns
    if ir == ALL:
        agent.db.open_stream(
            job.id, claim.token, expected, lookup_ns, sum(reused)
        )
        return
    agent.db.record_select(
        job.id,
        claim.token,
        expected,
        lookup_ns,
        sum(index_bytes),
        sum(reused),
        matched,
    )
