"""Rule-level result reuse.

A search on the s2 index that ran to the end has a final outcome for
every catalog file up to its pinned tail watermark, in each worker group:
the files in its match table matched, every other one did not. Catalog
ids commit in order, catalog rows are kept and a
stored sample is written once, so a later search by the same user of the
same compiled rules, with the same options and limits, can take those
outcomes over and select and scan only the files added since. A raw path
can be written over, so it is selected and scanned again, as if nothing
were reused.

Only a search that is done takes part: one with errors, timeouts, a cap
or a cancel ends incomplete or cancelled, and one that waited for a
shared sweep has no pins of its own.
"""

import hashlib
import json
from typing import AbstractSet, Any, Dict, List, NamedTuple, Optional, Sequence

from sqlalchemy import or_, select as sa_select, text
from sqlalchemy.orm import aliased
from sqlmodel import Session, col, select

from . import lanes
from .config import app_config
from .lib import indexbackend
from .models.configentry import ConfigEntry
from .models.agentgroup import AgentGroup
from .models.generation import CatalogFile
from .models.job import Job, JobStatus
from .models.jobagent import JobAgent
from .models.yarax import YaraxRuleset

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
        "index": INDEX_SALT,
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
    translator_key: Optional[str],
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
            "translator": translator_key,
            "author": author,
            "hard_timeout": app_config.yarax.hard_timeout,
        }
    )


def key(
    session: Session,
    ruleset_id: Optional[int],
    translator_key: Optional[str],
    *,
    files_limit: int,
    required_plugins: List[str],
) -> Optional[str]:
    """What the outcome of a search depends on besides the files: the
    compiled rules (their serialized form, so imports and includes are
    in), the engine and its compile options, the translator and its
    options, the scan settings that can change a verdict (scan_timeout,
    max_file_size, match_cap_limit), match_limit and the plugins.
    None when the rules have no compiled hash, import a module outside the
    deterministic allowlist (or were compiled before their imports were kept),
    or when files_limit or yara_limit is set: those count candidates,
    and the index selects fewer of the files an earlier run found in the
    tail, and when a filter plugin scans other bytes than the index read.

    Workers scan with their own configuration, which the web server
    can't see, so these settings are the web server's: keep them the
    same everywhere."""
    from .plugins import changes_bytes, load_plugins, parse_plugin_list

    ruleset = session.get(YaraxRuleset, ruleset_id) if ruleset_id else None
    if ruleset is None or not ruleset.compiled_sha256:
        return None
    if files_limit or app_config.mquery.yara_limit:
        return None
    if not _deterministic(ruleset.imports):
        return None
    if changes_bytes(
        load_plugins(parse_plugin_list(app_config.mquery.plugins))
    ):
        return None  # Every search scans every file (see select_dataset).
    return _hash(
        {
            **_verdict_settings(session, required_plugins),
            "rules": ruleset.compiled_sha256,
            "engine": ruleset.engine_version,
            "options": ruleset.options,
            "translator": translator_key,
        }
    )


class Plan(NamedTuple):
    source: Job
    floors: Dict[int, int]


def plan(
    session: Session,
    reuse_key: Optional[str],
    author: str,
    agent_ids: AbstractSet[Optional[int]],
    pinned_ns: Optional[int],
    job_id: Optional[str] = None,
) -> Optional[Plan]:
    """Find a clean source with the same key and groups. Lock it until
    its matches are copied, so pricing and scanning use the same floors."""
    if reuse_key is None:
        return None
    query = select(Job).where(
        Job.reuse_key == reuse_key,
        Job.rule_author == author,
        Job.status == JobStatus.done,
        Job.files_filtered == 0,
        Job.lane != lanes.SWEEP,
        col(Job.sweep_id).is_(None),
    )
    if job_id is not None:
        query = query.where(Job.id == job_id)
    earlier = session.exec(
        query.order_by(col(Job.internal_id).desc())
        .limit(1)
        .with_for_update(read=True)
    ).first()
    if earlier is None:
        return None
    covered = session.exec(
        select(JobAgent.agent_id, JobAgent.tail_watermark).where(
            JobAgent.job_id == earlier.internal_id
        )
    ).all()
    floors = {agent: watermark or 0 for agent, watermark in covered}
    if floors.keys() != agent_ids:
        return None
    # A retirement in the reused scope can invalidate a copied match. A
    # superseded raw row can't while a newer row of its path is active:
    # that row is scanned again and its old match isn't copied. Once the
    # path is retired too, the superseded row counts as its retirement.
    newer = aliased(CatalogFile)
    replaced = (
        select(newer.id)
        .where(
            newer.agent_group == CatalogFile.agent_group,
            col(newer.source).is_(None),
            newer.path == CatalogFile.path,
            col(newer.id) > CatalogFile.id,
            ~indexbackend.retired_at(pinned_ns, newer),
        )
        .exists()
    )
    retired = (
        select(CatalogFile.id)
        .join(AgentGroup, col(AgentGroup.name) == CatalogFile.agent_group)
        .join(JobAgent, col(JobAgent.agent_id) == AgentGroup.id)
        .where(
            JobAgent.job_id == earlier.internal_id,
            col(CatalogFile.id) <= col(JobAgent.tail_watermark),
            col(CatalogFile.retired_ns) > (earlier.pinned_ns or 0),
            or_(col(CatalogFile.superseded_by).is_(None), ~replaced),
        )
    )
    if pinned_ns is not None:
        retired = retired.where(col(CatalogFile.retired_ns) <= pinned_ns)
    if session.connection().execute(sa_select(retired.exists())).scalar_one():
        return None
    return Plan(earlier, floors)


def take_over(
    session: Session,
    job: Job,
    bindings: List[JobAgent],
    planned: Optional[Plan],
) -> None:
    """Copy the source's matches and keep its watermarks on the bindings."""
    earlier = planned.source if planned else None
    for binding in bindings:
        binding.reuse_floor = (
            planned.floors[binding.agent_id] if planned else None
        )
    job.reused_from = earlier.id if earlier else None
    job.candidates_reused = 0
    if earlier is None:
        return
    # A stored sample is written once (the index relies on that too): it
    # keeps its bytes as long as it keeps its id, so the earlier outcome
    # for an id still holds. A raw path, or a path added again under a
    # newer id that this search scans (see indexbackend.to_scan), is
    # scanned again: its old match is not copied.
    job.candidates_reused = earlier.total_files + earlier.candidates_reused
    session.flush()
    copied = session.connection().execute(
        text(
            """
            INSERT INTO match (job_id, file, meta, matches, context)
            SELECT :job, m.file, m.meta, m.matches, m.context FROM match m
            WHERE m.job_id = :earlier AND NOT EXISTS (
                SELECT 1 FROM jobagent b
                JOIN agentgroup g ON g.id = b.agent_id
                JOIN catalogfile c ON c.agent_group = g.name
                    AND (c.id > b.reuse_floor OR c.source IS NULL)
                    AND c.id <= b.tail_watermark
                    AND (c.retired_ns IS NULL OR c.retired_ns > :pinned_ns)
                WHERE b.job_id = :job AND c.path = m.file
            )
            ON CONFLICT (job_id, md5(file)) WHERE catalog_file_id IS NULL DO NOTHING
            """
        ),
        {
            "job": job.internal_id,
            "earlier": earlier.internal_id,
            "pinned_ns": job.pinned_ns,
        },
    )
    job.files_matched += copied.rowcount
