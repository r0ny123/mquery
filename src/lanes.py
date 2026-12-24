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

The cost guard measures the candidates' bytes on the pinned ursadb index as
a share of the active corpus bytes. Lane boundaries and byte budgets use
those shares. A search that exceeds its budget moves to the next lane.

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
    List,
    NamedTuple,
    Optional,
    Tuple,
    TypeVar,
)

from sqlalchemy import func, select as sa_select
from sqlmodel import Session, col, select

from .config import app_config
from .lib import indexbackend
from .models.generation import CatalogFile, IndexGeneration
from .models.huntrange import HuntRange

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
# How long a estimate may take before the search goes to batch.
URSADB_ESTIMATE_SECONDS = 2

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
    first).

    With lanes.sweep_samples, a search over sweep_max_rules rules, or
    over sweep_rule_budget per rule (Database.measure_sweeps), is slow.
    Slow searches share a sweep of their own, of up to sweep_max_rules
    rules (or one search). A search waits until its rules are timed; if
    they could not be, it is not slow. Either sweep starts once its
    searches would read the whole index together, or the first waited
    lanes.sweep_interval. Of the sweeps that can start, the one with the
    oldest search goes first."""
    config, interval = app_config.lanes, app_config.lanes.sweep_interval
    timed = bool(sweep_samples())
    kinds: Dict[bool, List["Job"]] = {}
    for job, ruleset in waiting:
        if not timed or ruleset is None:
            kinds.setdefault(False, []).append(job)
        elif ruleset.sweep_sample is not None:
            rules, cost = rule_count(job.raw_yara), ruleset.sweep_cost
            slow = (
                rules > config.sweep_max_rules
                or (cost or 0) > config.sweep_rule_budget * rules
            )
            kinds.setdefault(slow, []).append(job)
    # A search with no estimate (one the index can't narrow) reads
    # everything anyway.
    ready = [
        (kind, jobs)
        for kind, jobs in kinds.items()
        if sum((job.estimate or {}).get("share", 1.0) for job in jobs) >= 1
        or now >= min(job.last_progress or 0 for job in jobs) + interval
    ]
    if not ready:
        return [], False
    slow, members = min(ready, key=lambda kind: kind[1][0].internal_id)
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


class UrsadbScope(NamedTuple):
    session: Session
    pins: Dict[str, indexbackend.PinnedScope]
    ir: str
    ledger: indexbackend.Ledger = None
    pinned_ns: Optional[int] = None


# Per group, the catalog files up to a generation
# watermark: (watermark, files with no recorded size, their bytes).
# File sizes up to a published watermark stay fixed, so a later watermark
# only adds the rows above the one counted. Retirements are subtracted
# separately using the search's pin.
_corpus: Dict[str, Tuple[int, int, int]] = {}
CORPUS_ENTRIES = 64
CORPUS_STEP = 500_000


def _sizes(
    session: Session, group: str, after: int, upto: int, condition: Any = None
) -> Tuple[int, int]:
    """Files with no recorded size, and the bytes of the rest, of the
    catalog files with an id in (after, upto]."""
    if upto <= after:
        return 0, 0
    query = (
        sa_select(
            func.count(),
            func.count(col(CatalogFile.size)),
            func.coalesce(func.sum(CatalogFile.size), 0),
        )
        .where(col(CatalogFile.agent_group) == group)
        .where(col(CatalogFile.id) > after)
        .where(col(CatalogFile.id) <= upto)
    )
    if condition is not None:
        query = query.where(condition)
    total, sized, size = session.execute(query).one()
    return total - sized, int(size)


def eligible_bytes(
    session: Session,
    group: str,
    pin: indexbackend.PinnedScope,
    pinned_ns: Optional[int],
    remaining_ms: Optional[Callable[[], int]] = None,
) -> Optional[int]:
    """Bytes of the active files in the pinned scope, or None when
    one of them has no recorded size. Each step of the count below the
    watermark gets what is left of `remaining_ms`, if given."""
    if pin.tail_watermark is None:
        return 0
    watermark = 0
    if pin.generation_id is not None:
        gen = session.get(IndexGeneration, pin.generation_id)
        watermark = gen.watermark if gen is not None else 0
    cached = _corpus.get(group)
    # A pin on an older generation than the one counted counts afresh.
    seen, unsized, size = (
        cached if cached and cached[0] <= watermark else (0, 0, 0)
    )
    # Counted CORPUS_STEP ids at a time, each step kept, so a count cut
    # off by its deadline goes on from there the next time.
    while seen < watermark:
        upto = min(seen + CORPUS_STEP, watermark)
        if remaining_ms is not None:
            indexbackend.set_statement_timeout(session, remaining_ms())
        more = _sizes(session, group, seen, upto)
        seen, unsized, size = upto, unsized + more[0], size + more[1]
        if cached is None or cached[0] < seen:
            if len(_corpus) >= CORPUS_ENTRIES:
                _corpus.clear()
            _corpus[group] = cached = (seen, unsized, size)
    tail = _sizes(session, group, watermark, pin.tail_watermark)
    retired = _sizes(
        session,
        group,
        0,
        pin.tail_watermark,
        indexbackend.retired_at(pinned_ns),
    )
    if unsized + tail[0] - retired[0]:
        return None
    return size + tail[1] - retired[1]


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
        logging.exception("Cost guard: no estimate from ursadb")
        return None


def estimate(
    agents: Dict[str, "AgentGroup"],
    ursadb: UrsadbScope,
    seconds: Optional[float] = None,
    every: bool = False,
) -> Tuple[Optional[int], Optional[Estimate]]:
    """The eligible bytes across every worker group with coverage, and
    the estimate of the query on them (`every` file: all of them), all
    within `seconds` (URSADB_ESTIMATE_SECONDS by default). The bytes are None when a file has no recorded
    size or they can't be counted, the estimate when the candidates
    can't be priced. Pricing stops once the search is past the batch
    boundary, as more candidates can't change its lane."""
    left = _time_left(URSADB_ESTIMATE_SECONDS if seconds is None else seconds)
    total = 0
    for group in agents:
        if ursadb.pins[group].tail_watermark is None:
            continue
        size = _bounded(
            ursadb.session,
            left,
            partial(
                eligible_bytes,
                ursadb.session,
                group,
                ursadb.pins[group],
                ursadb.pinned_ns,
                left,
            ),
        )
        if size is None:
            return None, None
        total += size
    if every:
        return total, Estimate(1.0, total, total)
    candidates = 0

    def settled(more: int) -> bool:
        return bool(total) and lane_for((candidates + more) / total) == SWEEP

    for group in agents:
        pin = ursadb.pins[group]
        if pin.tail_watermark is None:
            continue
        if settled(0):
            break
        found = _bounded(
            ursadb.session,
            left,
            partial(
                indexbackend.candidate_bytes,
                ursadb.session,
                group,
                pin.generation_id,
                pin.tail_watermark,
                ursadb.ir,
                ursadb.pinned_ns,
                left,
                ursadb.ledger,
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
    files_limit: int = 0,
    *,
    ursadb: UrsadbScope,
) -> Route:
    """Pick the lane of a new search and its byte budget there. A search
    with a file limit (or under a YARA scan limit) is never sweepable:
    the sweep reads every file.
    """
    if not enabled():
        return Route(BATCH, None, 0, None)
    limited = bool(files_limit or app_config.mquery.yara_limit)
    record: Dict[str, Any] = {"sweepable": not limited}
    from .plugins import changes_bytes, load_plugins, parse_plugin_list

    # A filter that changes bytes makes the worker scan every file.
    blind = changes_bytes(
        load_plugins(parse_plugin_list(app_config.mquery.plugins))
    )
    every = blind or (
        query.strip() == EVERY_FILE and ursadb.ir == indexbackend.ALL
    )
    if every and ursadb.ledger is not None:
        from .reuse import INDEX_SALT

        # A closed range of the search's ledger in one of its groups.
        key = (*ursadb.ledger[:3], INDEX_SALT)
        every = not ursadb.session.exec(
            select(HuntRange.id)
            .where(col(HuntRange.agent_group).in_(list(agents)))
            .where(col(HuntRange.plan_hash) == key[0])
            .where(col(HuntRange.engine_build_hash) == key[1])
            .where(col(HuntRange.translator_key).is_not_distinct_from(key[2]))
            .where(col(HuntRange.index_salt) == key[3])
            .where(col(HuntRange.closed))
            .where(~indexbackend.revoked(key, HuntRange.agent_group))
            .limit(1)
        ).first()
    if every:
        lane: str = SWEEP
        reason = (
            "The index cannot narrow this rule down: every file is a candidate"
        )
        corpus, found = estimate(agents, ursadb, every=True)
        record.update(found._asdict() if found else {})
    else:
        corpus, found = estimate(agents, ursadb)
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
