"""Prometheus text exposition of hunt work, queues and live workers."""

import time
from typing import Any, List, Tuple

from sqlalchemy import text
from sqlmodel import Session

from . import lanes, webhooks

# Work of the retained hunt attempts and live workers, per worker group.
# A shared sweep holds the batches of its searches, so a file it scans
# for many of them counts once.
GROUPS = """
    SELECT g.name, coalesce(sum(d.count), 0),
        coalesce(sum(d.count - d.filtered) FILTER (WHERE d.state = 'done'), 0),
        coalesce(sum(d.scanned_bytes), 0),
        coalesce(sum(d.scan_cpu_ns), 0)::float8 / 1e9,
        (SELECT coalesce(sum(p.workers), 0) FROM workerpresence p
         WHERE p.agent_id = g.id
            AND p.expires > extract(epoch FROM statement_timestamp()))
    FROM agentgroup g
    LEFT JOIN jobdelivery d ON d.agent_id = g.id AND d.state <> 'staged'
    GROUP BY g.id, g.name ORDER BY g.name
"""

# Finished hunts within each bound, for their total and index lookup
# time. Computed from what is retained: gauges, not a histogram, since
# pruning old jobs lowers them.
PHASES = {"total": "finished - submitted", "lookup": "lookup_ns / 1e9"}
BOUNDS = (0.1, 1, 5, 30, 60, 300, 1800, 3600, 21600)
PAIRS = [(phase, bound) for phase in PHASES for bound in BOUNDS]
WITHIN = ", ".join(
    f"count(*) FILTER (WHERE {PHASES[phase]} <= {bound})"
    for phase, bound in PAIRS
)
DONE = f"""
    SELECT {WITHIN}, count(*) FROM job
    WHERE status = 'done' AND NOT shared_sweep AND NOT livehunt
"""

QUEUED = """
    SELECT d.lane, count(*) FROM jobdelivery d
    JOIN job j ON j.internal_id = d.job_id
    WHERE d.state IN ('queued', 'waiting') AND j.status = 'processing'
    GROUP BY d.lane
"""


def label(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def exposition(session: Session) -> str:
    lines: List[str] = []

    def gauge(name: str, about: str, samples) -> None:
        name = "mquery_" + name
        lines.extend((f"# HELP {name} {about}", f"# TYPE {name} gauge"))
        lines.extend(
            f"{name}{{{labels}}} {value}" for labels, value in samples
        )

    groups: List[Any] = list(session.execute(text(GROUPS)).all())
    for column, (name, about) in enumerate(
        (
            ("retained_candidates", "Candidates of retained hunt attempts."),
            ("retained_files_scanned", "Files scanned for retained attempts."),
            ("retained_bytes_scanned", "Bytes scanned for retained attempts."),
            (
                "retained_scan_cpu_seconds",
                "Scan CPU time of retained attempts.",
            ),
            ("live_workers", "Worker processes of live daemons."),
        ),
        start=1,
    ):
        gauge(
            name,
            about,
            [(f'group="{label(row[0])}"', row[column]) for row in groups],
        )
    *within, done = session.execute(text(DONE)).one()
    gauge(
        "retained_hunts_within_seconds",
        "Retained finished hunts whose total or index lookup time is at "
        "most le seconds.",
        [
            (f'phase="{phase}",le="{bound}"', count)
            for (phase, bound), count in zip(PAIRS, within, strict=True)
        ]
        + [(f'phase="{phase}",le="+Inf"', done) for phase in PHASES],
    )
    queued = dict(session.execute(text(QUEUED)).tuples().all())
    gauge(
        "queue_depth",
        "Queued and waiting steps by lane.",
        [
            (f'lane="{lane}"', queued.get(priority, 0))
            for lane, priority in lanes.PRIORITY.items()
        ],
    )
    posts = dict(session.execute(webhooks.COUNTS).tuples().all())
    gauge(
        "webhook_posts",
        "Webhook POSTs in the outbox: sent, pending or given up (failed).",
        [
            (f'state="{k}"', posts.get(k, 0))
            for k in ("sent", "pending", "failed")
        ],
    )
    return "\n".join(lines) + "\n"


CACHE_SECONDS = 5
_cache: Tuple[float, str] = (0.0, "")


def cached(db) -> str:
    """The exposition, rendered at most every CACHE_SECONDS: a scrape,
    public or not, reads whole tables."""
    global _cache
    now = time.monotonic()
    if now >= _cache[0]:
        with db.session() as session:
            _cache = (now + CACHE_SECONDS, exposition(session))
    return _cache[1]
