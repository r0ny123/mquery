"""The rule quality check: the files of a goodware set a rule matches
(false positives) and those of a known family it finds (recall). Each set
is one or more worker groups, searched the way a hunt is. The check waits
for its searches up to quality.timeout, reports what they found, and
removes them, all but a family search with misses: the user's latest one
is kept, so that /api/job/{id}/explain can say why."""

from threading import BoundedSemaphore
from time import sleep, time
from typing import Any, Dict, List, Optional

from fastapi import HTTPException
from sqlalchemy import and_, func, or_
from sqlalchemy.exc import NoResultFound
from sqlmodel import col, select

from . import lanes
from .config import app_config
from .db import QUALITY_CHECK, Database, SearchTopologyError
from .lib.paths import display_path
from .models.agentgroup import AgentGroup
from .models.generation import CatalogFile
from .models.job import Job, JobStatus
from .models.jobagent import JobAgent
from .models.match import Match

# Goodware hits and family misses listed by name.
SHOWN = 5
POLL_SECONDS = 0.5
# Seconds another user's kept family search stays for its explanations.
KEEP_SECONDS = 3600
# Checks waiting at once in one web process, each holding a thread of it.
_SLOTS = BoundedSemaphore(4)


def groups(setting: Optional[str]) -> List[str]:
    return [
        name.strip() for name in (setting or "").split(",") if name.strip()
    ]


def run(
    db: Database,
    author: str,
    raw_yara: str,
    plan: Any,
    ruleset_id: Optional[int],
    family_group: Optional[str] = None,
    keep: bool = True,
) -> Dict[str, Any]:
    """`family_group` picks among the groups of quality.family_group;
    `keep` (the user may ask for explanations) keeps a family search with
    misses."""
    config = app_config.quality
    families = groups(config.family_group)
    if not set(groups(family_group)) <= set(families):
        raise HTTPException(400, "Not a group of quality.family_group")
    sets = {
        "goodware": groups(config.goodware_group),
        "family": groups(family_group) or families,
    }
    if not any(sets.values()):
        return {"text": "No goodware or family set is configured."}
    agents = db.get_active_agents()
    answer: Dict[str, Any] = {}
    jobs: Dict[str, str] = {}
    started, timeout = time(), config.timeout
    if not _SLOTS.acquire(blocking=False):
        raise HTTPException(
            503, "Too many rule checks are running", {"Retry-After": "10"}
        )
    try:
        for kind, names in sets.items():
            title = _title(kind)
            unknown = ", ".join(sorted(set(names) - set(agents)))
            if not names:
                answer[kind] = {"text": f"{title}: no {kind} set configured."}
            elif unknown:
                answer[kind] = {
                    "text": f"{title}: no group {unknown}.",
                    "complete": False,
                }
            else:
                try:
                    # Only configured groups, small ones by intent: they
                    # run interactive, whatever share of the corpus.
                    jobs[kind] = db.create_search_task(
                        "quality check",
                        author,
                        raw_yara,
                        0,
                        QUALITY_CHECK,
                        {name: agents[name] for name in names},
                        plan.query,
                        [],
                        yarax_ruleset=ruleset_id,
                        yarax_translator=plan.columns,
                        lane=lanes.INTERACTIVE,
                        reuse_results=False,  # So it leaves no ledger.
                    )
                except SearchTopologyError as exc:
                    answer[kind] = {
                        "text": f"{title}: {exc}.",
                        "complete": False,
                    }
        created = list(jobs.values())
        while time() < started + timeout and any(
            _running(db, job) for job in created
        ):
            sleep(POLL_SECONDS)
        seconds = time() - started
        for kind, job_id in jobs.items():
            db.cancel_job(job_id)  # Stop one that ran out of time.
            answer[kind] = _summary(db, kind, sets[kind], job_id, seconds)
        if keep and answer.get("family", {}).get("misses"):
            answer["family"]["job"] = jobs.pop("family")
    finally:
        _SLOTS.release()
        for job_id in jobs.values():
            _remove(db, job_id)
    _prune(db, author, created, started)
    return answer


def _title(kind: str) -> str:
    return "False positives" if kind == "goodware" else "Recall"


def _remove(db: Database, job_id: str) -> None:
    db.cancel_job(job_id)
    db.remove_query(job_id)


def _running(db: Database, job_id: str) -> bool:
    try:
        return db.get_job(job_id).finished is None
    except NoResultFound:  # Removed: nothing to wait for.
        return False


def _prune(
    db: Database, author: str, current: List[str], started: float
) -> None:
    """Remove the user's searches of checks that ended before this one
    started (not those of a check still running), searches of checks that
    never ended (their web process died), and anyone's kept ones after
    KEEP_SECONDS."""
    dead = started - app_config.quality.timeout - 60
    with db.session() as session:
        for job_id in session.exec(
            select(Job.id).where(
                Job.reference == QUALITY_CHECK,
                col(Job.id).not_in(current),
                or_(
                    and_(  # Its time is in seconds, rounded down.
                        col(Job.rule_author) == author,
                        col(Job.finished) < started - 1,
                    ),
                    and_(
                        col(Job.finished).is_(None), col(Job.submitted) < dead
                    ),
                    col(Job.submitted) < dead - KEEP_SECONDS,
                ),
            )
        ).all():
            _remove(db, job_id)


def _summary(
    db: Database, kind: str, names: List[str], job_id: str, seconds: float
) -> Dict[str, Any]:
    """The files of the groups in the search's pin, those it matched and
    how many each rule matched: with the first few hits of a goodware
    set, or the first few misses of a family (None if not complete)."""
    try:
        job = db.get_job(job_id)
    except NoResultFound:  # Removed while it ran: by an admin, for one.
        return {
            "groups": names,
            "complete": False,
            "text": f"{_title(kind)}: the search was removed before it ended",
        }
    complete = job.status == JobStatus.done
    with db.session() as session:
        tails = session.exec(
            select(AgentGroup.name, JobAgent.tail_watermark)
            .join(AgentGroup)
            .where(JobAgent.job_id == job.internal_id)
        ).all()
        pinned = select(CatalogFile).where(
            or_(
                *(
                    and_(
                        col(CatalogFile.agent_group) == name,
                        col(CatalogFile.id) <= (tail or 0),
                    )
                    for name, tail in tails
                )
            ),
            or_(
                col(CatalogFile.retired_ns).is_(None),
                col(CatalogFile.retired_ns) > (job.pinned_ns or 0),
            ),
        )
        count = select(func.count()).select_from
        files = session.exec(count(pinned.subquery())).one()
        matches = select(Match.catalog_file_id).where(
            Match.job_id == job.internal_id
        )
        found = session.exec(count(matches.subquery())).one()
        rule = (
            select(func.unnest(Match.matches).label("rule"))
            .where(Match.job_id == job.internal_id)
            .subquery()
        ).c.rule
        rules = dict(
            session.exec(
                select(rule, func.count()).group_by(rule).order_by(rule)
            ).all()
        )
        named: Optional[List[Any]] = None
        if kind == "goodware":
            named = [
                {
                    "path": _name(row) if row else display_path(path),
                    "sha256": meta["sha256"]["display_text"],
                    "rules": matched,
                }
                for meta, path, matched, row in session.exec(
                    select(Match.meta, Match.file, Match.matches, CatalogFile)
                    .join(CatalogFile, isouter=True)
                    .where(Match.job_id == job.internal_id)
                    .order_by(col(Match.id))
                    .limit(SHOWN)
                ).all()
            ]
        elif complete:  # Files not scanned yet are not misses.
            missed = pinned.where(
                col(CatalogFile.id).not_in(
                    matches.where(col(Match.catalog_file_id).is_not(None))
                )
            )
            named = [
                _name(row)
                for row in session.exec(
                    missed.order_by(col(CatalogFile.id)).limit(SHOWN)
                ).all()
            ]
    some = "" if complete else "at least "
    took = f"{seconds:.1f} s" if complete else f"stopped after {seconds:.0f} s"
    return {
        "groups": names,
        "files": files,
        "matched": found,
        "rules": rules,
        "complete": complete,
        "text": f"{_title(kind)}: {some}{found} of {files} files of "
        f"{', '.join(names)} match ({took})",
        "hits" if kind == "goodware" else "misses": named,
    }


def _name(row: CatalogFile) -> str:
    """A stored sample by the name it was added as, a raw file by path."""
    return display_path(row.source or row.path)
