"""Rule-level result reuse through the coverage ledger.

A done search of a plan (see plan_hash) on the ursadb index closes one range
per worker group: the catalog ids up to its pinned tail, with a row for
each match and each file without a plain verdict. Catalog ids commit in
order and a stored sample is written once, so any other stored sample of
the range that was active at the pin has no match for the plan and
engine build, and a later search of them neither selects nor scans it
again. A raw path can be written over, so it is always scanned.
"""

import hashlib
import json
from typing import Any, Dict, Optional, Sequence

from sqlmodel import Session, col, select

from .config import app_config
from .lib import yarax
from .models.configentry import ConfigEntry
from .models.job import Job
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
