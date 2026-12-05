"""The yx2ursa translator in the submission path.

yx2ursa turns a rule into an ursadb query using YARA-X's own parser. It
is only asked about rules YARA-X has compiled, in the same bounded child
process as that compile (see shadow.admit). This module decides what to
do with its answer.

In shadow mode the answer is stored with the job next to the query the
old parser (yaraparse) made, and ursadb still gets yaraparse's. In on
mode ursadb gets the translator's query, when there is one that can be
trusted and that constrains anything. Every other case sends yaraparse's
query, the one that would have been sent without any of this: no answer,
a version mismatch, a query over the size limit, or "every file". A
query is used whole or not at all, nothing is ever cut down to fit.
"""

import json
import logging
import re
from typing import Any, Dict, List, Optional, Set

from rq.timeouts import JobTimeoutException
from sqlmodel import select

from .config import app_config
from .db import Database
from .lib import yarax
from .lib.yaraparse import combine_rules
from .models.job import Job
from .models.yarax import YaraxJob

OFF = "off"
SHADOW = "shadow"
ON = "on"

# ursadb's spelling of "no constraint".
EVERY_FILE = "{}"

# Everything a translator query is made of: hex literals, brackets,
# & and |, "min N of (a, b)" and "filesize < N". The query goes into an
# ursadb command as it is, so anything else (a quote, a semicolon) means
# it is not one of ours and it is not sent.
_QUERY_TEXT = re.compile(r"[0-9a-z{}()&|,<= ]+")

_warned: Set[str] = set()


def _warn_once(message: str) -> None:
    if message not in _warned:
        _warned.add(message)
        logging.warning("%s", message)


def mode() -> str:
    """The translator mode in effect, which is not always the one asked
    for: without the YARA-X compile or the yx2ursa package it is off."""
    wanted = app_config.yarax.translator
    if wanted == OFF:
        return OFF
    if app_config.yarax.mode != "shadow":
        _warn_once(
            f"yarax.translator = {wanted} needs yarax.mode = shadow, "
            "the translator stays off"
        )
        return OFF
    if yarax.translator_build() is None:
        _warn_once(
            f"yarax.translator = {wanted} but the yx2ursa package is not "
            "installed (or too old to say which build it is), the "
            "translator stays off"
        )
        return OFF
    return wanted


def request(options: yarax.Options) -> Optional[yarax.TranslateRequest]:
    """What to ask the translator for a rule compiled with `options`,
    or None when the translator is off."""
    if mode() == OFF:
        return None
    return yarax.TranslateRequest(
        relaxed_re=options.legacy_regex,
        filesize=app_config.yarax.translator_filesize,
        max_query=max(0, app_config.yarax.translator_max_query),
        build=yarax.translator_build(),
    )


def request_key(wanted: yarax.TranslateRequest) -> str:
    """Everything besides the ruleset that decides a translation. That
    includes the exact translator build: a translation made by another
    build, even one with the same version number, is never reused."""
    return json.dumps(wanted._asdict(), sort_keys=True)


def usable_query(translation: Optional[yarax.Translation]) -> Optional[str]:
    """The query of a translation that may be sent to ursadb, if any."""
    if translation is None or translation.result is None:
        return None
    combined = translation.result.get("combined")
    if not isinstance(combined, str) or combined == EVERY_FILE:
        return None
    if not _QUERY_TEXT.fullmatch(combined):
        return None
    return combined


def _note(admission: Any) -> Optional[str]:
    """Why there is no translator query to use, in a sentence."""
    translation = admission.translation
    if translation is None:
        if admission.error:
            return "YARA-X rejected the rule"
        if admission.unavailable:
            return f"YARA-X gave no answer ({admission.unavailable})"
        return "the rule was not translated"
    if translation.result is None:
        return translation.error or "the translator gave no answer"
    dropped = translation.result.get("combined_dropped")
    if dropped:
        return str(dropped)
    if translation.result.get("combined") == EVERY_FILE:
        return "the translator has no constraint for this rule"
    if usable_query(translation) is None:
        return "the translator's query is not in the form expected"
    return None


def plan(admission: Any, rules: List[Any]) -> Optional[Dict[str, Any]]:
    """What to store with a new job about its translation: the YaraxJob
    columns, or None with the translator off.

    `rules` are yaraparse's parsed rules. Never raises: the submission
    was fine before the translator existed and has to stay that way.
    """
    try:
        current = mode()
        if current == OFF:
            return None
        try:
            old_query = combine_rules(rules).query
        except Exception:
            # What prefilter_yara makes of it later, too.
            old_query = EVERY_FILE
        translation = admission.translation
        query = usable_query(translation)
        return dict(
            translator_mode=current,
            translator_key=admission.translator_key,
            translation=translation.result if translation else None,
            translator_note=_note(admission),
            yaraparse_query=old_query,
            translator_query=query if current == ON else None,
        )
    except Exception:
        logging.exception("Could not plan the translation of a rule")
        return None


def job_query(db: Database, job: Job, fallback: str) -> str:
    """The query to send to ursadb for a job: the translator's if the
    job was admitted with one, `fallback` (yaraparse's) otherwise.

    The choice was made when the job was submitted and is read back
    here, so a job never changes its query halfway. Never raises, apart
    from the queue's own job timeout.
    """
    try:
        with db.session() as session:
            row = session.exec(
                select(YaraxJob).where(YaraxJob.job_id == job.internal_id)
            ).first()
        if row is not None and row.translator_query:
            return row.translator_query
    except JobTimeoutException:
        raise
    except Exception:
        logging.exception("Could not read the translator query of a job")
    return fallback


def fallback_query(db: Database, job: Job, rejected: str) -> Optional[str]:
    """The old parser's query for a job whose translator query ursadb
    just refused, or None when `rejected` was not the translator's (or
    there is nothing else to send). Never raises, like job_query."""
    try:
        with db.session() as session:
            row = session.exec(
                select(YaraxJob).where(YaraxJob.job_id == job.internal_id)
            ).first()
        if (
            row is not None
            and row.translator_query == rejected
            and row.yaraparse_query
            and row.yaraparse_query != rejected
        ):
            return row.yaraparse_query
    except JobTimeoutException:
        raise
    except Exception:
        logging.exception("Could not read the fallback query of a job")
    return None


def report(db: Database, job_id: str) -> Dict[str, Any]:
    """What the translator made of a job's rule, and what was sent."""
    with db.session() as session:
        job = session.exec(select(Job).where(Job.id == job_id)).one()
        row = session.exec(
            select(YaraxJob).where(YaraxJob.job_id == job.internal_id)
        ).first()
    if row is None or row.translator_mode is None:
        return {"mode": OFF}
    result = row.translation or {}
    return {
        "mode": row.translator_mode,
        "used": "yx2ursa" if row.translator_query else "yaraparse",
        "note": row.translator_note,
        "yaraparse_query": row.yaraparse_query,
        "yx2ursa_query": result.get("combined"),
        "rules": result.get("rules", []),
        "includes": result.get("includes", 0),
        "options": row.translator_key and json.loads(row.translator_key),
    }
