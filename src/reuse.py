"""Rule-level result reuse through the coverage ledger.

A done search of a plan (see plan_hash) on the ursadb index closes one range
per worker group: the catalog ids up to its pinned tail, with a row for
each match and each file without a plain verdict. Catalog ids commit in
order and a stored sample is written once, so any other stored sample of
the range that was active at the pin has no match for the plan and
engine build, and a later search of them neither selects nor scans it
again. A raw path can be written over, so a later search still queues it,
and its worker takes the range's verdict only if the file has the stamp it
was registered with, then and now (see earlier).
"""

import hashlib
import json
import os
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Sequence, Tuple

from sqlmodel import Session, col, func, select

from .config import app_config
from .lib import filerecord, indexbackend, yarax
from .lib.paths import fs_path
from .metadata import changed_since
from .models.configentry import ConfigEntry
from .models.huntrange import HuntMatch, HuntRange
from .models.job import Job
from .models.jobdataset import JobDataset
from .models.match import kept_row
from .models.yarax import YaraxJob, YaraxRuleset

# Bump when an index fix can change which files it selects as candidates.
INDEX_SALT = 1


# Only modules whose answers are fixed by the file and scan inputs.
DETERMINISTIC_MODULES = frozenset(
    {
        "crx",
        "dex",
        "dotnet",
        "elf",
        "hash",
        "lnk",
        "macho",
        "math",
        "pe",
        "string",
        "zip",
    }
)


def _deterministic(imports: Optional[Sequence[str]]) -> bool:
    return imports is not None and DETERMINISTIC_MODULES.issuperset(imports)


def _verdict_settings(
    session: Session, required_plugins: Sequence[str]
) -> Dict[str, Any]:
    from .db import MQUERY_PLUGIN_NAME

    config, mquery = app_config.yarax, app_config.mquery
    plugin_config = session.exec(
        select(ConfigEntry.plugin, ConfigEntry.key, ConfigEntry.value).where(
            ConfigEntry.plugin != MQUERY_PLUGIN_NAME
        )
    ).all()
    return {
        "scan": [
            config.scan_timeout,
            config.max_file_size,
            config.match_cap_limit,
        ],
        "match_limit": mquery.match_limit,
        "required_plugins": sorted(set(required_plugins)),
        "plugins": mquery.plugins,
        "plugin_config": sorted(list(row) for row in plugin_config),
    }


def _hash(parts: Dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(parts, sort_keys=True).encode()
    ).hexdigest()


def plan_hash(
    session: Session,
    compiled_sha256: Optional[str],
    imports: Optional[Sequence[str]],
    options: str,
    author: str,
    *,
    files_limit: int = 0,
    required_plugins: Sequence[str] = (),
) -> Optional[str]:
    """Identify one admitted member. A missing plan keeps it run-local."""
    from .plugins import parse_plugin_list

    if (
        not compiled_sha256
        or not _deterministic(imports)
        # A fallback to a full scan can exhaust a candidate limit.
        or files_limit
        or app_config.mquery.yara_limit
        or parse_plugin_list(app_config.mquery.plugins)
    ):
        return None
    settings = _verdict_settings(session, required_plugins)
    return _hash(
        {
            **settings,
            "rules": compiled_sha256,
            "options": options,
            "author": author,
            "hard_timeout": app_config.yarax.hard_timeout,
        }
    )


def vouches(session: Session, job: Job) -> bool:
    """Whether this worker scans `job` with the plan and engine build it
    was admitted with, so the search's ranges can close."""
    from .admission import options

    if job.internal_id is None:
        return False
    row = session.exec(
        select(
            YaraxJob.engine_build_hash,
            YaraxRuleset.compiled_sha256,
            YaraxRuleset.imports,
        )
        .join(YaraxRuleset, col(YaraxRuleset.id) == YaraxJob.ruleset_id)
        .where(YaraxJob.job_id == job.internal_id)
    ).first()
    if row is None:
        return False
    engine_build_hash, compiled_sha256, imports = row
    return engine_build_hash == yarax.engine_build_hash() and (
        job.reuse_key
        == plan_hash(
            session,
            compiled_sha256,
            imports,
            options().key(),
            job.rule_author,
            files_limit=job.files_limit,
            required_plugins=job.required_plugins,
        )
    )


def raw_ranges(job: Job, ledger: Tuple[Any, ...], group: str) -> List[Any]:
    """SQL conditions: a closed range of the `ledger` that has verdicts of
    the group's raw files too."""
    return [
        indexbackend.closed_range(ledger),
        col(HuntRange.agent_group) == group,
        col(HuntRange.raw),
        # Files retired in between are none of this search's.
        col(HuntRange.pinned_ns) <= job.pinned_ns,
    ]


def raw_reach(
    session: Session, job: Job, ledger: indexbackend.Ledger, group: str
) -> Optional[int]:
    """The last catalog id that a raw range covers, if there is one."""
    if ledger is None or job.pinned_ns is None:
        return None
    return session.exec(
        select(func.max(HuntRange.last_id)).where(
            *raw_ranges(job, ledger, group)
        )
    ).one()


# The latest searches that no raw range answers, by dataset and place in the
# closing order. One that closes later is none of theirs, so their other
# batches need not ask.
_unanswered: Deque[Tuple[str, int, Optional[int]]] = deque(maxlen=16)


def earlier(
    agent: Any, claim: Any, files: List[str]
) -> Dict[str, Tuple[Optional[yarax.Outcome], Optional[str]]]:
    """What scans of earlier searches of the plan found in the raw files
    of a batch that have not changed since: an outcome and the row of a
    match, by name. A file has not changed when it has the stamp it was
    registered with, as it had for those searches, and got it well before
    the first of them began: a later write would have moved its ctime.
    The first, because any of them may be the one that scanned it. Any
    other file is scanned."""
    if not (claim.job.reuse_key and claim.ids and claim.known):
        return {}
    stamps = claim.known[1]
    if not stamps:
        return {}
    search = claim.job.id, claim.dataset_pk, claim.job.reuse_seq
    if search in _unanswered:
        return {}
    first, last = min(claim.ids), max(claim.ids)
    with agent.db.session() as session:
        dataset = session.get_one(JobDataset, claim.dataset_pk)
        ledger = indexbackend.search_ledger(
            session, claim.job, dataset.job_agent_id
        )
        reach = raw_reach(session, claim.job, ledger, agent.group_id)
        if ledger is None or reach is None:
            _unanswered.append(search)
            return {}
        if reach < first:
            return {}
        if not vouches(session, claim.job):
            return {}
        ranges = raw_ranges(claim.job, ledger, agent.group_id)
        pins = session.exec(
            select(HuntRange.last_id, func.min(HuntRange.pinned_ns))
            .where(*ranges, col(HuntRange.last_id) >= first)
            .group_by(col(HuntRange.last_id))
            .order_by(col(HuntRange.last_id).desc())
        ).all()
        # The widest range and those below its floor have every match.
        widest = (
            select(HuntRange.job_id)
            .where(*ranges)
            .order_by(col(HuntRange.last_id).desc(), col(HuntRange.id))
            .limit(1)
        )
        rows = session.exec(
            select(
                HuntMatch.range_id, func.array_agg(HuntMatch.catalog_file_id)
            )
            .join(HuntRange, col(HuntRange.id) == HuntMatch.range_id)
            .where(*ranges)
            .where(HuntRange.job_id == widest.scalar_subquery())
            .where(col(HuntMatch.catalog_file_id).between(first, last))
            .group_by(col(HuntMatch.range_id))
        ).all()
    matches: Dict[int, Tuple[Optional[yarax.Outcome], Optional[str]]] = {}
    for range_id, ids in rows:
        match = yarax.Outcome(yarax.MATCH), kept_row(range_id)
        matches.update(dict.fromkeys(ids, match))
    no_match = yarax.Outcome(yarax.NO_MATCH), None
    kept: Dict[str, Tuple[Optional[yarax.Outcome], Optional[str]]] = {}
    pin, wider = None, iter([*pins, (0, 0)])
    last_id, pinned_ns = next(wider)
    # From the last id down, as each range covers all ids up to its last.
    for id, name in sorted(zip(claim.ids, files, strict=True), reverse=True):
        while id <= last_id:
            pin = pinned_ns if pin is None else min(pin, pinned_ns)
            last_id, pinned_ns = next(wider)
        if pin is None or name not in stamps:
            continue
        try:
            info = os.stat(fs_path(name))
        except OSError:
            continue  # The scan says what is wrong with it.
        if filerecord.stamp(info) != stamps[name] or changed_since(
            info.st_ctime_ns, pin
        ):
            continue
        kept[name] = matches.get(id, no_match)
    return kept
