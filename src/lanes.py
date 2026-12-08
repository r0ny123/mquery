"""Lanes and the cost guard.

A search goes to one of three lanes when it is submitted:

- interactive: its candidates are a small share of the indexed bytes, so
  it should come back in seconds. Workers take these steps first.
- batch: more than that, but still worth reading through the index.
- sweep: broad enough to wait for the shared sweep, which reads every
  file once and scans it for all the waiting rules together. A sweep
  starts once the waiting rules would together read as much as the whole
  index, or the first of them has waited lanes.sweep_interval. Searches
  whose rules are slow to scan wait for a sweep of their own kind (see
  sweep_members), so they don't slow the shared one down.

The cost guard measures the candidates' bytes on the pinned s2 index, as
a share of the indexed bytes within the taints the search asks for. The
lane boundaries are such shares, and so are the byte budgets: a search
that scans more than its lane allows is moved to the next lane instead of
finishing where it is.

A query that selects every file goes straight to the sweep unless it can
reuse an earlier search, as does any search past the batch boundary.
"""

import logging
import re
from bisect import bisect_right
from functools import partial
from itertools import accumulate
from time import monotonic
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    FrozenSet,
    List,
    NamedTuple,
    Optional,
    Tuple,
    TypeVar,
)

from sqlalchemy import func, select as sa_select
from sqlmodel import Session, col

from .config import app_config
from .lib import indexbackend
from .models.generation import CatalogFile, IndexGeneration

if TYPE_CHECKING:
    from .models.agentgroup import AgentGroup
    from .models.job import Job
    from .models.yarax import YaraxRuleset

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
RULE = re.compile(r"\brule\s+\w+\s*(?::[\w\s]*)?\{")
SLOW_REASON = "Its rules are slow to scan: a sweep of such searches"
T = TypeVar("T")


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


def sweep_samples() -> List[str]:
    paths = app_config.lanes.sweep_samples.split(",")
    return [path.strip() for path in paths if path.strip()]


def rule_count(source: str) -> int:
    return max(1, len(RULE.findall(source)))


def sweep_members(
    waiting: List[Tuple["Job", Optional["YaraxRuleset"]]],
    now: int,
) -> Tuple[List["Job"], bool]:
    """The searches of the next shared sweep, if one is ready, and whether
    it is the slow one, from those waiting with their rulesets (oldest
    first). A sweep takes the taints of the oldest; others wait.

    With lanes.sweep_samples, a search over sweep_max_rules rules, or
    over sweep_rule_budget per rule (Database.measure_sweeps), is slow.
    Slow searches share a sweep of their own, of up to sweep_max_rules
    rules (or one search). A search waits until its rules are timed; if
    they could not be, it is not slow. Either sweep starts once its
    searches would read the whole index together, or the first waited
    lanes.sweep_interval; if both can, the one with the oldest search."""
    config, interval = app_config.lanes, app_config.lanes.sweep_interval
    timed = bool(sweep_samples())
    taints = sorted(waiting[0][0].taints or []) if waiting else []
    waiting = [row for row in waiting if sorted(row[0].taints or []) == taints]
    kinds: Dict[bool, List["Job"]] = {False: [], True: []}
    for job, ruleset in waiting:
        if not timed or ruleset is None:
            kinds[False].append(job)
        elif ruleset.sweep_sample is not None:
            rules, cost = rule_count(job.raw_yara), ruleset.sweep_cost
            kinds[
                rules > config.sweep_max_rules
                or (cost or 0) > config.sweep_rule_budget * rules
            ].append(job)
    # A search with no estimate (one the index can't narrow) reads
    # everything anyway.
    ready = [
        jobs
        for jobs in kinds.values()
        if jobs
        and (
            sum((job.estimate or {}).get("share", 1.0) for job in jobs) >= 1
            or now >= min(job.last_progress or 0 for job in jobs) + interval
        )
    ]
    if not ready:
        return [], False
    members = min(ready, key=lambda jobs: jobs[0].internal_id)
    slow = members is kinds[True]
    if slow:
        rules = list(accumulate(rule_count(job.raw_yara) for job in members))
        members = members[
            : max(1, bisect_right(rules, config.sweep_max_rules))
        ]
    return members, slow


def budget(lane: str, corpus_bytes: Optional[int]) -> int:
    """Bytes a search may scan in `lane` (0: no limit)."""
    if not corpus_bytes or lane not in NEXT_LANE:
        return 0
    return max(1, int(corpus_bytes * getattr(app_config.lanes, lane)))


class Estimate(NamedTuple):
    """The expected cost of one query."""

    share: float
    """Estimated share of the indexed bytes that are candidates. Past the
    batch boundary only a lower bound: pricing stops there, as the search
    goes to the sweep either way. The sweep adds these shares up to start
    at once, so it may start later than an exact count would let it, at
    most lanes.sweep_interval later."""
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


# Per (group, taints), the eligible catalog files up to a generation
# watermark: (watermark, files with no recorded size, their bytes).
# Catalog rows up to a published watermark never change (see
# Database.publish_generation), so each process counts them once and a
# later watermark only adds the rows above the one counted. Emptied when
# it reaches CORPUS_ENTRIES, as taint sets come from the searches.
_corpus: Dict[Tuple[str, FrozenSet[str]], Tuple[int, int, int]] = {}
CORPUS_ENTRIES = 64


def _sizes(
    session: Session, group: str, taints: List[str], after: int, upto: int
) -> Tuple[int, int]:
    """Files with no recorded size, and the bytes of the rest, of the
    catalog files with `taints` and an id in (after, upto]."""
    if upto <= after:
        return 0, 0
    total, sized, size = session.execute(
        sa_select(
            func.count(),
            func.count(CatalogFile.size),
            func.coalesce(func.sum(CatalogFile.size), 0),
        )
        .where(CatalogFile.agent_group == group)
        .where(col(CatalogFile.id) > after)
        .where(col(CatalogFile.id) <= upto)
        .where(indexbackend.carries(taints))
    ).one()
    return total - sized, int(size)


def eligible_bytes(
    session: Session,
    group: str,
    pin: indexbackend.PinnedScope,
    taints: List[str],
) -> Optional[int]:
    """Bytes of the files with `taints` in the pinned scope, or None when
    one of them has no recorded size."""
    if pin.tail_watermark is None:
        return 0
    watermark = 0
    if pin.generation_id is not None:
        gen = session.get(IndexGeneration, pin.generation_id)
        watermark = gen.watermark if gen is not None else 0
    key = (group, frozenset(taints))
    cached = _corpus.get(key)
    # A pin on an older generation than the one counted counts afresh.
    seen, unsized, size = (
        cached if cached and cached[0] <= watermark else (0, 0, 0)
    )
    if seen < watermark:
        more = _sizes(session, group, taints, seen, watermark)
        unsized, size = unsized + more[0], size + more[1]
        if cached is None or cached[0] < watermark:
            if len(_corpus) >= CORPUS_ENTRIES:
                _corpus.clear()
            _corpus[key] = (watermark, unsized, size)
    tail = _sizes(session, group, taints, watermark, pin.tail_watermark)
    if unsized or tail[0]:
        return None
    return size + tail[1]


def _time_left(seconds: float) -> Callable[[], int]:
    """Milliseconds left of `seconds` from now, raising when none are."""
    deadline = monotonic() + seconds

    def remaining_ms() -> int:
        ms = int((deadline - monotonic()) * 1000)
        if ms <= 0:
            raise indexbackend.BackendError("No time left for the estimate")
        return ms

    return remaining_ms


def _bounded(
    session: Session, remaining_ms: Callable[[], int], call: Callable[[], T]
) -> Optional[T]:
    """`call()` in a savepoint, its statements cut off when no time is
    left. None when it fails."""
    try:
        with session.begin_nested() as attempt:
            indexbackend.set_statement_timeout(session, remaining_ms())
            result = call()
            # Restore the outer transaction's statement timeout.
            attempt.rollback()
        return result
    except Exception:
        logging.exception("Cost guard: no estimate from s2")
        return None


def estimate(
    agents: Dict[str, "AgentGroup"], taints: List[str], s2: S2Scope
) -> Tuple[Optional[int], Optional[Estimate]]:
    """The eligible bytes across every worker group with coverage, and
    the estimate of the query on them, all within one window of
    S2_ESTIMATE_SECONDS. The bytes are None when a file has no recorded
    size or they can't be counted, the estimate when the candidates
    can't be priced. Pricing stops once the search is past the batch
    boundary, as more candidates can't change its lane."""
    left = _time_left(S2_ESTIMATE_SECONDS)
    total = 0
    for group in agents:
        if s2.pins[group].tail_watermark is None:
            continue
        size = _bounded(
            s2.session,
            left,
            partial(eligible_bytes, s2.session, group, s2.pins[group], taints),
        )
        if size is None:
            return None, None
        total += size
    candidates = 0

    def settled(more: int) -> bool:
        return bool(total) and lane_for((candidates + more) / total) == SWEEP

    for group, agent in agents.items():
        pin = s2.pins[group]
        if pin.tail_watermark is None:
            continue
        if settled(0):
            break
        floor = 0
        if s2.reuse_floors and agent.id is not None:
            floor = s2.reuse_floors.get(agent.id, 0)
        found = _bounded(
            s2.session,
            left,
            partial(
                indexbackend.candidate_bytes,
                s2.session,
                group,
                pin.generation_id,
                pin.tail_watermark,
                s2.ir,
                taints,
                left,
                floor,
                settled,
            ),
        )
        if found is None:
            return total, None
        candidates += found
    return total, Estimate(
        candidates / total if total else 0.0, candidates, total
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
    from .plugins import changes_bytes, load_plugins, parse_plugin_list

    # A filter that changes bytes makes the worker scan every file.
    blind = changes_bytes(
        load_plugins(parse_plugin_list(app_config.mquery.plugins))
    )
    if (query.strip() == EVERY_FILE or blind) and not s2.reuse_floors:
        lane: str = SWEEP
        reason = (
            "The index cannot narrow this rule down: every file is a candidate"
        )
        corpus = None
    else:
        corpus, found = estimate(agents, taints, s2)
        if found is None:
            # Unpriced, a search still gets the batch lane's budget when
            # the corpus is known, so a broad one moves on to the sweep.
            record["corpus_bytes"] = corpus
            return Route(
                BATCH,
                "Candidate bytes are unavailable",
                budget(BATCH, corpus),
                record,
            )
        record.update(found._asdict())
        lane = lane_for(found.share)
        # Past the batch boundary the share is a lower bound.
        least = "at least " if lane == SWEEP else ""
        reason = (
            f"Candidates cover {least}{found.share:.4%} of the indexed bytes"
        )
    if lane == SWEEP and limited:
        return Route(
            BATCH,
            f"{reason}. The shared sweep reads every file, past this "
            "search's file or YARA scan limit, so it runs in the batch lane",
            0,
            record,
        )
    return Route(lane, reason, budget(lane, corpus), record)
