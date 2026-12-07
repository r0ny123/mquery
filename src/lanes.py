"""Lanes and the cost guard.

A search goes to one of three lanes when it is submitted:

- interactive: its candidates are a small share of the indexed bytes, so
  it should come back in seconds. Workers take these steps first.
- batch: more than that, but still worth reading through the index.
- sweep: broad enough to wait for the shared sweep, which reads every
  file once and scans it for all the waiting rules together. A sweep
  starts once the waiting rules would together read as much as the whole
  index, or the first of them has waited lanes.sweep_interval.

The cost guard reads candidate sizes from the pinned stage-2 catalog.
For ursadb v6 it tries the search's query on the pilot:
the largest indexed files and a seeded random sample of the others,
indexed a second time in datasets of their own (marked with PILOT_TAINT,
built by mquery-pilot) and kept out of every search. Each pilot file
stands for a number of indexed files (its weight). The candidates'
weighted bytes, as a share of all the pilot's weighted bytes, estimate
the share of the whole index the search will read, within the taints it
asks for. The lane boundaries are such shares, and so are the byte
budgets: a search that scans more than its lane allows is moved to
the next lane instead of finishing where it is.

A query that selects every file goes straight to the sweep unless it can
reuse an earlier search, as does any search past the batch boundary.
"""

import logging
from time import monotonic
from typing import TYPE_CHECKING, Any, Dict, List, NamedTuple, Optional

from sqlalchemy import and_, func, select as sa_select
from sqlmodel import Session, col, select

from .config import app_config
from .lib import indexbackend
from .lib.ursadb import PILOT_TAINT, UrsaDb
from .models.generation import CatalogFile
from .models.pilotfile import PilotFile

if TYPE_CHECKING:
    from .db import Database
    from .models.agentgroup import AgentGroup

INTERACTIVE = "interactive"
BATCH = "batch"
SWEEP = "sweep"
# Queue priority of each lane. Workers take the lowest number first.
PRIORITY = {INTERACTIVE: 0, BATCH: 1, SWEEP: 2}
LAST_LANE = PRIORITY[SWEEP]
# Files of the sweep a member's own scan may time out on before it
# leaves the sweep and ends incomplete on its own.
SWEEP_TIMEOUTS = 3
# Seconds a queued sweep step waits before it moves up to the batch lane.
LANE_AGE = 60
# Where a search goes when it overruns its lane's budget.
NEXT_LANE = {INTERACTIVE: BATCH, BATCH: SWEEP}
# How long a stage-2 estimate may take before the search goes to batch.
S2_ESTIMATE_SECONDS = 2

EVERY_FILE = "{}"
# Names popped from a pilot iterator at a time.
PILOT_POP = 4096


def enabled() -> bool:
    return app_config.lanes.enabled


def reserved_workers(scale: int) -> int:
    """How many of a daemon's `scale` workers take interactive steps
    only, so a selective search never waits behind broad ones: by default
    half of them. It counts per daemon process, and one worker of each
    always takes every lane."""
    if not enabled():
        return 0
    wanted = app_config.lanes.reserved_workers
    if wanted < 0:
        wanted = max(1, scale // 2)
    return max(0, min(wanted, scale - 1))


def lane_for(share: float) -> str:
    """The lane for a search expected to read `share` of the index."""
    if share < app_config.lanes.interactive:
        return INTERACTIVE
    if share < app_config.lanes.batch:
        return BATCH
    return SWEEP


def budget(lane: str, corpus_bytes: Optional[int]) -> int:
    """Bytes a search may scan in `lane` (0: no limit)."""
    if not corpus_bytes or lane not in NEXT_LANE:
        return 0
    return max(1, int(corpus_bytes * getattr(app_config.lanes, lane)))


class Estimate(NamedTuple):
    """The expected cost of one query."""

    share: float
    """Estimated share of the indexed bytes that are candidates."""
    candidate_bytes: int
    """The same, in bytes of the whole index."""
    corpus_bytes: int
    """Bytes in the eligible corpus, estimated for v6."""
    pilot_files: int
    pilot_candidates: int


class Route(NamedTuple):
    lane: str
    reason: Optional[str]
    byte_budget: int
    estimate: Optional[Dict[str, Any]]


class S2Scope(NamedTuple):
    session: Session
    pins: Dict[str, indexbackend.PinnedScope]
    ir: str
    reuse_floors: Optional[Dict[int, int]] = None


def pilot_candidates(ursa: UrsaDb, query: str, taints: List[str]) -> List[str]:
    """Every name the query selects in the pilot datasets that carry
    `taints`."""
    result = ursa.query(query, taints=[PILOT_TAINT, *taints])
    if "error" in result:
        raise RuntimeError(result["error"])
    iterator, total = result["iterator"], result["file_count"]
    if not total:
        ursa.drop_empty_iterator(iterator)
    names: List[str] = []
    while len(names) < total:
        pop = ursa.pop(iterator, min(PILOT_POP, total - len(names)))
        if pop.was_locked:
            raise RuntimeError("The pilot iterator was locked")
        if pop.total_files != total or pop.iterator_pos != len(names) + len(
            pop.files
        ):
            raise RuntimeError("Inconsistent pilot iterator")
        names.extend(pop.files)
    return names


def estimate_one(
    db: "Database", backend: str, query: str, taints: List[str]
) -> Optional[Estimate]:
    """Try `query` on the pilot of one ursadb, over the part of the index
    that carries `taints`. None without a pilot there."""
    ursa = UrsaDb(backend)
    pilot, corpus_files = False, 0
    for metadata in ursa.topology()["datasets"].values():
        carried = metadata.get("taints", [])
        if not set(taints).issubset(carried):
            continue
        if PILOT_TAINT in carried:
            pilot = True
        else:
            corpus_files += int(metadata.get("file_count", 0))
    if not corpus_files:
        return Estimate(0.0, 0, 0, 0, 0)  # nothing there to read
    if not pilot:
        return None
    mine = and_(
        col(PilotFile.backend) == backend,
        col(PilotFile.taints).contains(taints),
    )
    with db.session() as session:
        pilot_files, files_meant, bytes_meant = session.execute(
            select(  # type: ignore
                func.count(),
                func.coalesce(func.sum(PilotFile.weight), 0),
                func.coalesce(func.sum(PilotFile.weight * PilotFile.size), 0),
            ).where(mine)
        ).one()
    if not pilot_files or not bytes_meant:
        return None
    names = pilot_candidates(ursa, query, taints)
    # The bytes each candidate stands for: its size times its weight.
    meant: Dict[str, float] = {}
    with db.session() as session:
        for start in range(0, len(names), 10_000):
            chunk = names[start : start + 10_000]
            meant.update(
                session.execute(
                    select(PilotFile.name, PilotFile.weight * PilotFile.size)
                    .where(mine)
                    .where(col(PilotFile.name).in_(chunk))
                ).all()
            )
    # A candidate the table doesn't know (the pilot is being rebuilt)
    # counts as an average pilot file.
    average = bytes_meant / pilot_files
    candidate_bytes = sum(meant.get(name, average) for name in names)
    share = min(1.0, candidate_bytes / bytes_meant)
    # The index may have grown since the pilot was chosen: scale by the
    # files indexed now.
    corpus_bytes = int(corpus_files * bytes_meant / files_meant)
    return Estimate(
        share=share,
        candidate_bytes=int(share * corpus_bytes),
        corpus_bytes=corpus_bytes,
        pilot_files=pilot_files,
        pilot_candidates=len(names),
    )


def estimate(
    db: "Database",
    agents: Dict[str, "AgentGroup"],
    query: str,
    taints: List[str],
    *,
    s2: Optional[S2Scope] = None,
) -> Optional[Estimate]:
    """Estimate the query across every worker group with coverage."""
    found = []
    v6 = set()
    for group, agent in agents.items():
        backend = agent.ursadb_url
        if not indexbackend.is_s2(app_config.mquery.index_backend, backend):
            v6.add(backend)
            continue
        if s2 is None:
            return None
        try:
            floor = 0
            if s2.reuse_floors and agent.id is not None:
                floor = s2.reuse_floors.get(agent.id, 0)
            with s2.session.begin_nested() as attempt:
                one = estimate_s2(
                    s2.session,
                    group,
                    s2.pins[group],
                    s2.ir,
                    taints,
                    floor=floor,
                )
                # Restore the outer transaction's statement timeout.
                attempt.rollback()
        except Exception:
            logging.exception(
                "Cost guard: no estimate from s2 group %s", group
            )
            return None
        if one is None:
            return None
        found.append(one)
    for backend in sorted(v6):
        try:
            one = estimate_one(db, backend, query, taints)
        except Exception:
            logging.exception("Cost guard: no estimate from %s", backend)
            return None
        if one is None:
            return None
        found.append(one)
    if not found:
        return None
    corpus = sum(one.corpus_bytes for one in found)
    candidates = sum(one.candidate_bytes for one in found)
    return Estimate(
        share=candidates / corpus if corpus else 0.0,
        candidate_bytes=candidates,
        corpus_bytes=corpus,
        pilot_files=sum(one.pilot_files for one in found),
        pilot_candidates=sum(one.pilot_candidates for one in found),
    )


def estimate_s2(
    session: Session,
    group: str,
    pin: indexbackend.PinnedScope,
    ir: str,
    taints: List[str],
    floor: int = 0,
) -> Optional[Estimate]:
    """Measure candidate bytes against the eligible, pinned catalog,
    within S2_ESTIMATE_SECONDS."""
    if pin.tail_watermark is None:
        return Estimate(0.0, 0, 0, 0, 0)
    deadline = monotonic() + S2_ESTIMATE_SECONDS

    def remaining_ms() -> int:
        ms = int((deadline - monotonic()) * 1000)
        if ms <= 0:
            raise indexbackend.BackendError("No time left for the estimate")
        return ms

    indexbackend.set_statement_timeout(session, remaining_ms())
    total, sized, corpus_bytes = session.execute(
        sa_select(
            func.count(),
            func.count(CatalogFile.size),
            func.coalesce(func.sum(CatalogFile.size), 0),
        )
        .where(CatalogFile.agent_group == group)
        .where(col(CatalogFile.id) <= pin.tail_watermark)
        .where(indexbackend.carries(taints))
    ).one()
    if total != sized:
        return None
    corpus_bytes = int(corpus_bytes)
    candidates = indexbackend.candidate_bytes(
        session,
        group,
        pin.generation_id,
        pin.tail_watermark,
        ir,
        taints,
        remaining_ms,
        floor,
    )
    if candidates is None:
        return None
    return Estimate(
        candidates / corpus_bytes if corpus_bytes else 0.0,
        candidates,
        corpus_bytes,
        0,
        0,
    )


def route(
    db: "Database",
    agents: Dict[str, "AgentGroup"],
    query: str,
    taints: List[str],
    files_limit: int = 0,
    *,
    s2: Optional[S2Scope] = None,
) -> Route:
    """Pick the lane of a new search and its byte budget there. A search
    with a file limit (or under a YARA scan limit) is never sweepable:
    the sweep reads every file.
    """
    if not enabled():
        return Route(BATCH, None, 0, None)
    if app_config.lanes.interactive > app_config.lanes.batch:
        raise ValueError("lanes.interactive must not be above lanes.batch")
    limited = bool(files_limit or app_config.mquery.yara_limit)
    record: Dict[str, Any] = {"sweepable": not limited}
    if query.strip() == EVERY_FILE and not (s2 and s2.reuse_floors):
        lane: str = SWEEP
        reason = (
            "The index cannot narrow this rule down: every file is a candidate"
        )
        found = None
    else:
        found = estimate(db, agents, query, taints, s2=s2)
        if found is None:
            return Route(
                BATCH,
                "Candidate bytes are unavailable"
                if s2 and s2.pins
                else "No pilot sample to estimate the cost with",
                0,
                record,
            )
        record.update(found._asdict())
        lane = lane_for(found.share)
        if s2 and s2.pins and not found.pilot_files:
            reason = f"Candidates cover {found.share:.4%} of the indexed bytes"
        else:
            reason = (
                f"Candidates estimated at {found.share:.4%} of the indexed bytes "
                f"({found.pilot_candidates} of {found.pilot_files} pilot files)"
            )
    if lane == SWEEP and limited:
        return Route(
            BATCH,
            f"{reason}. The shared sweep reads every file, past this "
            "search's file or YARA scan limit, so it runs in the batch lane",
            0,
            record,
        )
    corpus = found.corpus_bytes if found is not None else None
    return Route(lane, reason, budget(lane, corpus), record)
