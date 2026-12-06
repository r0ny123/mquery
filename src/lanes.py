"""Lanes and the cost guard.

A search goes to one of three lanes when it is submitted:

- interactive: its candidates are a small share of the indexed bytes, so
  it should come back in seconds. Workers take these steps first.
- batch: more than that, but still worth reading through the index.
- sweep: broad enough to wait for the shared sweep, which reads every
  file once and scans it for all the waiting rules together. A sweep
  starts once the waiting rules would together read as much as the whole
  index, or the first of them has waited lanes.sweep_interval.

The cost guard decides by trying the search's ursadb query on the pilot:
the largest indexed files and a seeded random sample of the others,
indexed a second time in datasets of their own (marked with PILOT_TAINT,
built by mquery-pilot) and kept out of every search. Each pilot file
stands for a number of indexed files (its weight). The candidates'
weighted bytes, as a share of all the pilot's weighted bytes, estimate
the share of the whole index the search will read, within the taints it
asks for. The lane boundaries are such shares, and so are the byte
budgets: a search that scans more than its lane allows is moved to
the next lane instead of finishing where it is.

A query that selects every file has no plan worth the name, so it goes
straight to the sweep (with the reason recorded), and so does any search
the pilot puts past the batch boundary. Only a rule YARA-X compiles can
join the sweep, which scans with YARA-X; any other stays in the batch
lane without a budget.
"""

import logging
from typing import TYPE_CHECKING, Any, Dict, List, NamedTuple, Optional

from sqlalchemy import and_, func
from sqlmodel import col, select

from .config import app_config
from .lib.ursadb import PILOT_TAINT, UrsaDb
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
    if not corpus_bytes:
        return 0
    if lane == INTERACTIVE:
        return max(1, int(corpus_bytes * app_config.lanes.interactive))
    if lane == BATCH:
        return max(1, int(corpus_bytes * app_config.lanes.batch))
    return 0


class Estimate(NamedTuple):
    """What the pilot says about one query."""

    share: float
    """Estimated share of the indexed bytes that are candidates."""
    candidate_bytes: int
    """The same, in bytes of the whole index."""
    corpus_bytes: int
    """Estimated bytes in the whole index (the mean size of the files
    the pilot stands for, times the number of indexed files)."""
    pilot_files: int
    pilot_candidates: int


class Route(NamedTuple):
    lane: str
    reason: Optional[str]
    byte_budget: int
    estimate: Optional[Dict[str, Any]]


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
) -> Optional[Estimate]:
    """Try the query on the pilot of every worker group's ursadb. None
    when any of them has no pilot or can't answer: a guess from part of
    the index is no estimate of the whole."""
    found = []
    for backend in sorted({agent.ursadb_url for agent in agents.values()}):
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


def sweepable(
    raw_yara: str, ruleset_id: Optional[int], rejected: bool
) -> bool:
    """Can the shared sweep take this rule? It scans with YARA-X. The
    rule's admission says, when YARA-X saw it there; otherwise it is
    compiled here, in the bounded child."""
    if ruleset_id is not None:
        return True
    if rejected:
        return False
    from .lib import yarax

    config = app_config.yarax
    try:
        yarax.compile_isolated(
            raw_yara,
            yarax.Options(
                legacy_regex=config.legacy_regex,
                externals=yarax.parse_externals(config.externals),
            ),
            timeout=config.compile_timeout,
            memory=config.compile_memory,
        )
    except (yarax.RuleRejected, yarax.CompileUnavailable):
        return False
    return True


def route(
    db: "Database",
    agents: Dict[str, "AgentGroup"],
    query: str,
    no_plan: bool,
    sweepable: bool,
    taints: List[str],
    files_limit: int = 0,
) -> Route:
    """Pick the lane of a new search and its byte budget there.

    `no_plan`: the old parser found no part of a rule that the index can
    narrow down. `sweepable`: YARA-X compiles the rule, so the shared
    sweep can take it. A search with a file limit (or under a YARA scan
    limit) is never sweepable: the sweep reads every file.
    """
    if not enabled():
        return Route(BATCH, None, 0, None)
    if app_config.lanes.interactive > app_config.lanes.batch:
        raise ValueError("lanes.interactive must not be above lanes.batch")
    limited = bool(files_limit or app_config.mquery.yara_limit)
    record: Dict[str, Any] = {"sweepable": sweepable and not limited}
    if no_plan or query.strip() == EVERY_FILE:
        lane: str = SWEEP
        reason = (
            "The index cannot narrow this rule down: every file is a candidate"
        )
        found = None
    else:
        found = estimate(db, agents, query, taints)
        if found is None:
            return Route(
                BATCH,
                "No pilot sample to estimate the cost with",
                0,
                record,
            )
        record.update(found._asdict())
        lane = lane_for(found.share)
        reason = (
            f"Candidates estimated at {found.share:.4%} of the indexed bytes "
            f"({found.pilot_candidates} of {found.pilot_files} pilot files)"
        )
    if lane == SWEEP and not record["sweepable"]:
        why = (
            "reads every file, past this search's file or YARA scan limit"
            if limited
            else "scans with YARA-X, which does not take this rule"
        )
        return Route(
            BATCH,
            f"{reason}. The shared sweep {why}, so it runs in the batch lane",
            0,
            record,
        )
    corpus = found.corpus_bytes if found is not None else None
    return Route(lane, reason, budget(lane, corpus), record)
