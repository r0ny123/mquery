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
from typing import Any, Dict, List, Optional, Sequence, Tuple

from sqlalchemy import Row, and_, bindparam, func, text
from sqlalchemy import select as sa_select
from sqlalchemy.dialects.postgresql import aggregate_order_by
from sqlmodel import Session, col

from .config import app_config
from .lib import filerecord, indexbackend, yarax
from .lib.paths import fs_path
from .lib.prepared import Prepared
from .metadata import changed_since
from .models.configentry import ConfigEntry
from .models.huntrange import HuntMatch, HuntRange
from .models.job import Job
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


# The settings of all plugins, as one value: a list of [plugin, key, value].
_PLUGIN_CONFIG = sa_select(
    func.coalesce(
        func.json_agg(
            func.json_build_array(
                ConfigEntry.plugin, ConfigEntry.key, ConfigEntry.value
            )
        ),
        text("'[]'"),
    )
).where(col(ConfigEntry.plugin) != "Mquery")
_RULESET = Prepared(
    "ruleset",
    sa_select(
        col(YaraxRuleset.engine_build_hash),
        col(YaraxRuleset.compiled_sha256),
        col(YaraxRuleset.imports),
        col(YaraxRuleset.options),
        col(YaraxRuleset.sweep_cost),
        _PLUGIN_CONFIG.scalar_subquery().label("plugin_config"),
    ).where(col(YaraxRuleset.id) == bindparam("id")),
)


def ruleset(session: Session, id: Optional[int]) -> Optional[Row]:
    """What the plan of a search takes from the ruleset it was admitted
    with, and the plugin settings, for plan_hash."""
    if id is None:
        return None
    return _RULESET(session, id=id).first()


def _verdict_settings(
    session: Session,
    required_plugins: Sequence[str],
    plugin_config: Optional[List[List[str]]],
) -> Dict[str, Any]:
    config, mquery = app_config.yarax, app_config.mquery
    if plugin_config is None:
        plugin_config = session.execute(_PLUGIN_CONFIG).scalar_one()
    return {
        "scan": [
            config.scan_timeout,
            config.max_file_size,
            config.match_cap_limit,
        ],
        "match_limit": mquery.match_limit,
        "required_plugins": sorted(set(required_plugins)),
        "plugins": mquery.plugins,
        "plugin_config": sorted(plugin_config),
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
    plugin_config: Optional[List[List[str]]] = None,
) -> Optional[str]:
    """Identify one admitted member. A missing plan keeps it run-local.
    `plugin_config` is what `session` would read, if it is known."""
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
    settings = _verdict_settings(session, required_plugins, plugin_config)
    return _hash(
        {
            **settings,
            "rules": compiled_sha256,
            "options": options,
            "author": author,
            "hard_timeout": app_config.yarax.hard_timeout,
        }
    )


# What a search was admitted with, and the plugin settings now.
_admitted = (
    sa_select(
        col(YaraxJob.engine_build_hash),
        col(YaraxRuleset.compiled_sha256),
        col(YaraxRuleset.imports),
        _PLUGIN_CONFIG.scalar_subquery().label("plugin_config"),
    )
    .join(YaraxRuleset, col(YaraxRuleset.id) == YaraxJob.ruleset_id)
    .where(col(YaraxJob.job_id) == bindparam("job"))
)
_ADMITTED = Prepared("admitted", _admitted)


def vouches(
    session: Session, job: Job, admitted: Optional[Row] = None
) -> bool:
    """Whether this worker scans `job` with the plan and engine build it
    was `admitted` with (as `earlier` read them, or read here), so the
    search's ranges can close. Of a batch, ask it after the scan."""
    from .admission import options

    if admitted is None:
        admitted = _ADMITTED(session, job=job.internal_id).first()
    if admitted is None or yarax.engine_replaced():
        return False
    return admitted.engine_build_hash == yarax.engine_build_hash() and (
        job.reuse_key
        == plan_hash(
            session,
            admitted.compiled_sha256,
            admitted.imports,
            options().key(),
            job.rule_author,
            files_limit=job.files_limit,
            required_plugins=job.required_plugins,
            plugin_config=admitted.plugin_config,
        )
    )


def _raw(ledger: Any, pin: Any) -> Any:
    """SQL condition: a closed range of the `ledger` that has verdicts of raw
    files too, for a search with the `pin`."""
    return and_(
        indexbackend.closed_range(ledger, indexbackend.BOUND_SALT),
        col(HuntRange.raw).is_(True),
        # Files retired in between are none of a search pinned before.
        col(HuntRange.pinned_ns) <= pin,
    )


def reach(ledger: Any, pin: Any) -> Any:
    """SQL: the last catalog id that a raw range covers in the `:group`."""
    return (
        sa_select(func.max(HuntRange.last_id))
        .where(_raw(ledger, pin))
        .where(col(HuntRange.agent_group) == bindparam("group"))
        .scalar_subquery()
    )


_BOUND_RAW = _raw(indexbackend.BOUND, bindparam("pin"))
_reach = (
    sa_select(
        col(HuntRange.agent_group), func.max(HuntRange.last_id).label("last")
    )
    .where(_BOUND_RAW)
    .group_by(col(HuntRange.agent_group))
    .subquery()
)
_CLOSED = Prepared(
    "closed",
    sa_select(
        indexbackend.last_place(),
        sa_select(
            func.json_object_agg(_reach.c.agent_group, _reach.c.last)
        ).scalar_subquery(),
    ),
    # Waits out a close in flight, and doesn't keep the next one waiting
    # until the search commits.
    first="SAVEPOINT closing;"
    f" SELECT pg_advisory_xact_lock_shared({indexbackend.CLOSE_LOCK});"
    " ROLLBACK TO SAVEPOINT closing; RELEASE SAVEPOINT closing;",
)


def closed_by_now(
    session: Session, ledger: indexbackend.Ledger, pinned_ns: int
) -> Tuple[int, Dict[str, int]]:
    """The last place taken in the closing order, once no close is on its
    way, and how far the raw ranges of the `ledger` reach in each group.
    Each close commits its place before the next takes one, so all places
    up to it are committed."""
    params = indexbackend.bound(ledger, pin=pinned_ns)
    place, reach = _CLOSED(session, **params).one()
    return place, reach or {}


_RAW_REACH = Prepared(
    "raw_reach", sa_select(reach(indexbackend.BOUND, bindparam("pin")))
)


def raw_reach(
    session: Session, job: Job, ledger: indexbackend.Ledger, group: str
) -> Optional[int]:
    """See reach."""
    if ledger is None or job.pinned_ns is None:
        return None
    params = indexbackend.bound(ledger, group=group, pin=job.pinned_ns)
    return _RAW_REACH(session, **params).scalar()


def _earlier() -> Any:
    """SQL: with what a search was admitted with (see vouches), what its raw
    ranges say of the files from `first` to `last`: the pins of those that
    reach these files, by their last ids, and the matches."""
    ranges = (
        sa_select(
            col(HuntRange.id),
            col(HuntRange.job_id),
            col(HuntRange.last_id),
            col(HuntRange.pinned_ns),
        )
        .where(_BOUND_RAW)
        .where(col(HuntRange.agent_group) == bindparam("group"))
        .cte("ranges")
    )
    first, last = bindparam("first"), bindparam("last")
    pins = (
        sa_select(
            ranges.c.last_id, func.min(ranges.c.pinned_ns).label("pinned_ns")
        )
        .where(ranges.c.last_id >= first)
        .group_by(ranges.c.last_id)
        .subquery()
    )
    pin = func.json_build_array(pins.c.last_id, pins.c.pinned_ns)
    # The widest range and those below its floor have every match.
    widest = (
        sa_select(ranges.c.job_id)
        .order_by(ranges.c.last_id.desc(), ranges.c.id)
        .limit(1)
    )
    file = col(HuntMatch.catalog_file_id)
    matches = (
        sa_select(ranges.c.id, func.json_agg(file).label("files"))
        .join(HuntMatch, col(HuntMatch.range_id) == ranges.c.id)
        .where(ranges.c.job_id == widest.scalar_subquery())
        .where(file.between(first, last))
        .group_by(ranges.c.id)
        .subquery()
    )
    match = func.json_build_array(matches.c.id, matches.c.files)
    by_last = aggregate_order_by(pin, pins.c.last_id.desc())
    return _admitted.add_columns(
        sa_select(func.json_agg(by_last)).scalar_subquery().label("pins"),
        sa_select(func.json_agg(match)).scalar_subquery().label("matches"),
    )


_EARLIER = Prepared("earlier", _earlier())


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
    job, stamps = claim.job, claim.known and claim.known[1]
    if not stamps or not claim.ids or (claim.reach or 0) < min(claim.ids):
        return {}
    first, last = min(claim.ids), max(claim.ids)
    params = indexbackend.bound(
        claim.ledger,
        job=job.internal_id,
        group=agent.group_id,
        pin=job.pinned_ns,
        first=first,
        last=last,
    )
    with agent.db.session() as session:
        found = _EARLIER(session, **params).first()
        if not (found and found.pins and vouches(session, job, found)):
            return {}
        pins, rows = found.pins, found.matches or ()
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
