"""Lanes and the cost guard.

A search goes to one of three lanes when it is submitted:

- interactive: its candidates are a small share of the indexed bytes, so
  it should come back in seconds. Workers take these steps first.
- batch: more than that, but still worth reading through the index.
- sweep: broad enough to wait for the shared sweep, which reads every
  file once and scans it for all the waiting rules together. A sweep
  starts once the waiting rules would together read as much as the whole
  index, or the first of them has waited lanes.sweep_interval.

The cost guard measures the candidates' bytes on the pinned s2 index, as
a share of the indexed bytes within the taints the search asks for. The
lane boundaries are such shares, and so are the byte budgets: a search
that scans more than its lane allows is moved to the next lane instead of
finishing where it is.

A query that selects every file goes straight to the sweep unless it can
reuse an earlier search, as does any search past the batch boundary.
"""

import logging
from time import monotonic
from typing import TYPE_CHECKING, Any, Dict, List, NamedTuple, Optional

from sqlalchemy import func, select as sa_select
from sqlmodel import Session, col

from .config import app_config
from .lib import indexbackend
from .models.generation import CatalogFile

if TYPE_CHECKING:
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
    """Bytes in the eligible corpus."""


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


def estimate(
    agents: Dict[str, "AgentGroup"], taints: List[str], s2: S2Scope
) -> Optional[Estimate]:
    """Estimate the query across every worker group with coverage."""
    found = []
    for group, agent in agents.items():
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
    if not found:
        return None
    corpus = sum(one.corpus_bytes for one in found)
    candidates = sum(one.candidate_bytes for one in found)
    return Estimate(
        share=candidates / corpus if corpus else 0.0,
        candidate_bytes=candidates,
        corpus_bytes=corpus,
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
        return Estimate(0.0, 0, 0)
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
    )


def route(
    agents: Dict[str, "AgentGroup"],
    query: str,
    taints: List[str],
    files_limit: int = 0,
    *,
    s2: S2Scope,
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
    if query.strip() == EVERY_FILE and not s2.reuse_floors:
        lane: str = SWEEP
        reason = (
            "The index cannot narrow this rule down: every file is a candidate"
        )
        found = None
    else:
        found = estimate(agents, taints, s2)
        if found is None:
            return Route(BATCH, "Candidate bytes are unavailable", 0, record)
        record.update(found._asdict())
        lane = lane_for(found.share)
        reason = f"Candidates cover {found.share:.4%} of the indexed bytes"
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
