"""What a search will cost, said before it runs: the bytes it scans, the
CPU and wall time that takes, and its lane. With lanes on, each search
keeps the prediction (in Job.estimate, as the cost guard prices it) next
to what it took, and the last finished searches recalibrate the next
predictions. The editor's check predicts with lanes off too.

The bytes are the cost guard's count on the pinned index (see
lanes.estimate), or for the sweep the whole corpus, its most. Scan CPU is those
bytes times YARA-X's CPU seconds per GB: a floor every scan pays, plus
what the rules add, as Database.measure_sweeps timed it, or else from
the rule count by a curve fitted on held-out samples. Wall time is the
lane's fixed time plus that CPU spread over the workers that take it.

Recalibration takes medians over the last RECENT finished searches: of
their actual over predicted CPU, which scales the curve, and per lane of
the wall time their CPU does not explain, which is the lane's fixed time.
"""

import hashlib
import math
from time import monotonic
from typing import TYPE_CHECKING, Any, Dict, Optional, Tuple

from sqlalchemy import text
from sqlmodel import Session

from . import lanes
from .lib import indexbackend, learned

if TYPE_CHECKING:
    from .models.agentgroup import AgentGroup

# CPU seconds per GB of a scan: FLOOR + SLOPE * rules ** POWER.
FLOOR, SLOPE, POWER = 3.2, 0.038, 0.58
# A lane's fixed seconds (the queue, the selects, the end of the
# attempt) until it has FEWEST finished searches to tell.
START = 0.5
RECENT, FEWEST = 200, 5
# Finished searches looked at to find each lane's RECENT.
SCANNED = 20_000
CALIBRATION_SECONDS = 60
# How long the editor's check waits for a count of the candidates.
PREVIEW_SECONDS = 0.15
PREVIEW_ENTRIES = 256
# A count that failed is not tried again for this long.
PREVIEW_RETRY_SECONDS = 30
# Preparing a query this long takes the deadline by itself: the editor
# shows the corpus size for it instead.
PREVIEW_MAX_IR = 1 << 20
# The CPU scale stays within these bounds.
SCALE_BOUNDS = (0.25, 4.0)

# Per lane: the median of the wall time left over once the CPU is
# spread over the workers, and with no lane, the median of actual over
# predicted CPU, each over its last RECENT searches. A search in a shared
# sweep waited for the sweep and took its CPU, which counts for its lane's
# fixed time; the sweep's CPU is not its own, so it leaves the CPU scale.
CALIBRATION = text(
    """
    WITH finished AS (
        SELECT j.estimate->>'lane' AS lane,
            j.wall_ns / 1e9 AS wall,
            coalesce(s.scan_cpu_ns, j.scan_cpu_ns) / 1e9 AS cpu,
            (j.estimate->>'model_cpu_seconds')::float AS predicted,
            (j.estimate->>'workers')::float AS workers,
            j.sweep_id, j.internal_id
        FROM job j LEFT JOIN job s ON s.internal_id = j.sweep_id
        WHERE j.wall_ns IS NOT NULL
        AND (j.estimate->>'workers') IS NOT NULL
        ORDER BY j.internal_id DESC
        LIMIT :scanned
    ), lanes AS (
        SELECT *, row_number() OVER (
            PARTITION BY lane ORDER BY internal_id DESC
        ) AS n
        FROM finished
    ), priced AS (
        SELECT *, row_number() OVER (ORDER BY internal_id DESC) AS n
        FROM finished WHERE predicted > 0 AND sweep_id IS NULL
    )
    SELECT lane, percentile_cont(0.5) WITHIN GROUP (
        ORDER BY greatest(wall - cpu / workers, 0)
    ), count(*)
    FROM lanes WHERE n <= :recent GROUP BY lane
    UNION ALL
    SELECT NULL, percentile_cont(0.5) WITHIN GROUP (ORDER BY cpu / predicted),
        count(*)
    FROM priced WHERE n <= :recent
    """
)
_calibration: Tuple[float, Dict[Optional[str], float]] = (0.0, {})
# Counts the editor asked for: (query hash, pins) -> (until, corpus
# bytes, estimate), until forever for a count made.
_counts: Dict[Tuple[str, Any], Tuple[float, Optional[int], Any]] = {}


def forget() -> None:
    """Drop the calibration and the editor's counts kept so far."""
    global _calibration
    _calibration = (0.0, {})
    _counts.clear()


def calibration(session: Session) -> Dict[Optional[str], float]:
    """Each lane's fixed seconds, and under None the scale of the CPU
    curve, where enough searches tell. Read again every
    CALIBRATION_SECONDS."""
    global _calibration
    if monotonic() >= _calibration[0]:
        rows = session.execute(
            CALIBRATION, dict(recent=RECENT, scanned=SCANNED)
        ).all()
        found = {lane: value for lane, value, n in rows if n >= FEWEST}
        if None in found:
            found[None] = min(
                max(found[None], SCALE_BOUNDS[0]), SCALE_BOUNDS[1]
            )
        _calibration = (monotonic() + CALIBRATION_SECONDS, found)
    return _calibration[1]


def workers(
    db: Any, session: Session, agents: Dict[str, "AgentGroup"], lane: str
) -> int:
    """Workers that take steps of the lane, in the smallest group."""
    live = min(
        db._live_workers(session, agent.id) for agent in agents.values()
    )
    if lane == lanes.INTERACTIVE:
        return live
    return max(1, live - lanes.reserved_workers(live))


def predict(
    session: Session,
    estimate: Dict[str, Any],
    lane: str,
    rules: int,
    measured: Optional[float],
    workers: int,
) -> Dict[str, Any]:
    """The prediction for a search of `rules` rules, from the cost
    guard's estimate, that goes to `lane` and is scanned by `workers`."""
    size = estimate[
        "corpus_bytes" if lane == lanes.SWEEP else "candidate_bytes"
    ]
    added = SLOPE * rules**POWER if measured is None else measured
    model = size / 1e9 * (FLOOR + added)
    known = calibration(session)
    cpu = model * known.get(None, 1.0)
    return dict(
        lane=lane,
        bytes=size,
        model_cpu_seconds=model,
        cpu_seconds=cpu,
        workers=workers,
        seconds=known.get(lane, START) + cpu / max(1, workers),
    )


def _size(n: float) -> str:
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if n < 1000 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "bytes" else f"{n:.3g} {unit}"
        n /= 1000
    raise AssertionError


def _duration(seconds: float) -> str:
    if seconds < 90:
        return f"{max(1, round(seconds))} s"
    if seconds < 5400:
        return f"{round(seconds / 60)} min"
    return f"{seconds / 3600:.2g} h"


def preview(
    db: Any, raw_yara: str, query: str, ir: str
) -> Optional[Dict[str, Any]]:
    """The editor's line on what a search of the rule would cost now. A
    count that takes too long is replaced by the corpus size, an upper
    bound, and the line says it is an estimate."""
    agents = db.get_active_agents()
    if not agents:
        return None
    with db.session() as session:
        pins = {group: indexbackend.pin(session, group) for group in agents}
        ms = int(PREVIEW_SECONDS * 1000)
        ir = indexbackend.narrowed(session, pins, ir, ms)
        every = query.strip() == lanes.EVERY_FILE and ir == indexbackend.ALL
        key = (
            hashlib.sha256(ir.encode()).hexdigest(),
            tuple((g, p[1:]) for g, p in sorted(pins.items())),
        )
        cached = _counts.get(key)
        if cached is not None and monotonic() < cached[0]:
            _, corpus, found = cached
        else:
            big = len(ir) > PREVIEW_MAX_IR
            scope = lanes.UrsadbScope(session, pins, ir)
            corpus, found = lanes.estimate(
                agents, scope, PREVIEW_SECONDS, every=every or big
            )
            if big and not every:
                found = None  # The corpus only: an upper bound.
            # Without the corpus total yet, the next check counts on
            # from where this one stopped (see lanes.eligible_bytes).
            if corpus is not None:
                if len(_counts) >= PREVIEW_ENTRIES:
                    _counts.clear()
                # A search may tell the values of more files at any time.
                known = found is not None and not learned.unwrap(ir)[0]
                retry = math.inf if known else PREVIEW_RETRY_SECONDS
                _counts[key] = (monotonic() + retry, corpus, found)
        if corpus is None:
            return None
        # As lanes.route has it: unpriced, a search goes to the batch lane.
        if found is None or not lanes.enabled():
            lane = lanes.BATCH
        else:
            lane = lanes.SWEEP if every else lanes.lane_for(found.share)
        priced = found._asdict() if found else dict(candidate_bytes=corpus)
        result = predict(
            session,
            {**priced, "corpus_bytes": corpus},
            lane,
            lanes.rule_count(raw_yara),
            None,
            workers(db, session, agents, lane),
        )
    exact = found is not None
    size = _size(result["bytes"])
    if not exact:
        words = f"at most {size} (estimate)"
    elif lane == lanes.SWEEP:
        # A sweep reads only the files its members' queries select.
        words = f"up to {size}"
    else:
        words = f"about {size}"
    words += f", about {_duration(result['seconds'])}, {lane} lane"
    if lane == lanes.SWEEP:
        words += ", after the wait for the next shared sweep"
    return dict(result, exact=exact, text=words)
