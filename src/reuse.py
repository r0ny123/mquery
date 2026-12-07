"""Rule-level result reuse.

A search on the s2 index that ran to the end has a final outcome for
every catalog file up to its pinned tail watermark, in each worker group:
the files in its match table matched, every other one did not. Catalog
ids commit in order, catalog rows are never changed or deleted and the
files are written once, so a later search by the same user of the same
compiled rules, with the same options and limits, can take those
outcomes over and select and scan only the files added since.

Only a search that is done takes part: one with errors, timeouts, a cap
or a cancel ends incomplete or cancelled, and one that waited for a
shared sweep has no pins of its own.
"""

import hashlib
import json
from typing import Dict, List, Optional

from sqlalchemy import text
from sqlmodel import Session, col, select

from . import lanes
from .config import app_config
from .models.configentry import ConfigEntry
from .models.job import Job, JobStatus
from .models.jobagent import JobAgent
from .models.yarax import YaraxRuleset


def key(
    session: Session,
    job: Job,
    ruleset_id: Optional[int],
    translator_key: Optional[str],
) -> Optional[str]:
    """What the outcome of a search depends on besides the files: the
    compiled rules (their serialized form, so imports and includes are
    in), the engine and its compile options, the translator and its
    options, the scan settings that can change a verdict (scan_timeout,
    max_file_size, match_cap_limit), match_limit, the search's taints
    and the plugins. None when the rules have no compiled hash, or when
    files_limit or yara_limit is set: those count candidates, and the
    index selects fewer of the files an earlier run found in the tail.

    Workers scan with their own configuration, which the web server
    can't see, so these settings are the web server's: keep them the
    same everywhere."""
    from .db import MQUERY_PLUGIN_NAME

    ruleset = session.get(YaraxRuleset, ruleset_id) if ruleset_id else None
    if ruleset is None or not ruleset.compiled_sha256:
        return None
    if job.files_limit or app_config.mquery.yara_limit:
        return None
    config, mquery = app_config.yarax, app_config.mquery
    plugin_config = session.exec(
        select(ConfigEntry.plugin, ConfigEntry.key, ConfigEntry.value).where(
            ConfigEntry.plugin != MQUERY_PLUGIN_NAME
        )
    ).all()
    parts = {
        "rules": ruleset.compiled_sha256,
        "engine": ruleset.engine_version,
        "options": ruleset.options,
        "translator": translator_key,
        "scan": [
            config.scan_timeout,
            config.max_file_size,
            config.match_cap_limit,
        ],
        "match_limit": mquery.match_limit,
        "taints": sorted(set(job.taints)),
        "required_plugins": sorted(set(job.required_plugins)),
        "plugins": mquery.plugins,
        "plugin_config": sorted(list(row) for row in plugin_config),
    }
    blob = json.dumps(parts, sort_keys=True).encode()
    return hashlib.sha256(blob).hexdigest()


def source(
    session: Session, job: Job, job_id: Optional[str] = None
) -> Optional[Job]:
    """The newest finished search of the same user with `job`'s key (or
    the one named `job_id`) whose outcomes can be taken over, locked so
    that it is not deleted while they are copied. A done search with a
    key had no errors and was not a shared sweep or a livehunt; one that
    moved to the sweep lane or had files filtered out did not scan every
    file itself."""
    query = select(Job).where(
        Job.reuse_key == job.reuse_key,
        Job.rule_author == job.rule_author,
        Job.status == JobStatus.done,
        Job.files_filtered == 0,
        Job.lane != lanes.SWEEP,
        col(Job.sweep_id).is_(None),
    )
    if job_id is not None:
        query = query.where(Job.id == job_id)
    return session.exec(
        query.order_by(col(Job.internal_id).desc())
        .limit(1)
        .with_for_update(read=True)
    ).first()


def take_over(
    session: Session,
    job: Job,
    bindings: List[JobAgent],
    job_id: Optional[str] = None,
) -> None:
    """Start `job` from the outcomes of the newest search it can reuse
    (or of the one named `job_id`): copy its matches, and keep the
    catalog ids it covered in each group as the bindings' reuse floors,
    so that the selects skip them. Without one, `job` covers every file
    itself."""
    earlier = source(session, job, job_id) if job.reuse_key else None
    covered: Dict[int, int] = {}
    if earlier is not None:
        covered = dict(
            session.exec(
                select(JobAgent.agent_id, JobAgent.tail_watermark).where(
                    JobAgent.job_id == earlier.internal_id
                )
            ).all()
        )
    if earlier is None or set(covered) != {b.agent_id for b in bindings}:
        # The groups changed: matches of a group that is gone must not be
        # carried over, and one that is new has nothing to reuse.
        earlier = None
    for binding in bindings:
        binding.reuse_floor = (
            (covered[binding.agent_id] or 0) if earlier else None
        )
    job.reused_from = earlier.id if earlier else None
    job.candidates_reused = 0
    if earlier is None:
        return
    # Catalog files are written once (the index relies on that too): a
    # file keeps its bytes as long as it keeps its id, so the earlier
    # outcome for an id still holds. A path added again under a newer id
    # is scanned again by this search, so its old match is not copied.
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
                    AND c.id > b.reuse_floor AND c.id <= b.tail_watermark
                WHERE b.job_id = :job AND c.path = m.file
            )
            ON CONFLICT (job_id, md5(file)) DO NOTHING
            """
        ),
        {"job": job.internal_id, "earlier": earlier.internal_id},
    )
    job.files_matched += copied.rowcount
