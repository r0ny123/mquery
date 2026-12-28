"""The yx2ursa translator in the submission path.

yx2ursa turns a rule into an ursadb query using YARA-X's own parser. It
is only asked about rules YARA-X has compiled, in the same bounded child
process as that compile (see admission.admit). This module decides what
to do with its answer.

ursadb gets the translator's query when there is one that can be trusted
and that constrains anything. In every other case (no answer, a version
mismatch, a query over the size limit, or "every file") the rule has no
plan: it needs a full scan, which goes through the slow-query approval
and the lanes like any rule the index can't narrow down. A query is used
whole or not at all, nothing is ever cut down to fit.
"""

import json
import re
from typing import Any, Dict, List, NamedTuple, Optional

from sqlmodel import select

from .config import app_config
from .db import Database
from .lib import learned, yarax
from .models.job import Job
from .models.yarax import YaraxJob

# ursadb's spelling of "no constraint".
EVERY_FILE = "{}"

# Everything a translator query is made of: hex literals, brackets,
# & and |, "min N of (a, b)" and filesize bounds. The query goes into an
# ursadb command as it is, so anything else (a quote, a semicolon) means
# it is not one of ours and it is not sent.
_QUERY_TEXT = re.compile(r"[0-9a-z{}()&|,<>= ]+")


def unavailable() -> Optional[str]:
    """Why the translator can plan no rule at all, if it can't: then
    every search needs a full scan."""
    try:
        return yarax.parser_mismatch(yarax._load_translator())
    except yarax.TranslationUnavailable as exc:
        return str(exc)


def request(options: yarax.Options) -> yarax.TranslateRequest:
    """What to ask the translator for a rule compiled with `options`."""
    return yarax.TranslateRequest(
        relaxed_re=options.legacy_regex,
        filesize=True,
        max_query=max(0, app_config.yarax.translator_max_query),
        build=yarax.translator_build(),
        near=app_config.yarax.translator_near or None,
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


def _note(translation: Optional[yarax.Translation]) -> Optional[str]:
    """Why there is no translator query to use, in a sentence."""
    if translation is None:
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


# Parts of a condition the index can't use, by the translator's name for
# them (see yx2ursa's cond.rs). Any other name is a rule it gave up on.
_UNUSABLE = {
    "comparison": "a comparison",
    "not": "`not`",
    "no string requirement": "a test it has no data for",
    "of: quantifier without lower bound": "the count of an `of`",
    "for..of: quantifier without lower bound": "a loop",
    "for..in: quantifier without lower bound": "a loop",
    "identifier": "a rule or variable it refers to",
}
# Rules, and patterns of a rule, named in one piece of advice.
NAMED = 3


def _weakness(rule: Dict[str, Any]) -> Optional[str]:
    """What the index can't use of a rule it can't look up. None when it
    can, or when the translation doesn't tell."""
    patterns = rule.get("patterns")
    if patterns is None or yarax.has_literal(rule.get("query")):
        return None
    if not patterns:
        return "it has no text, hex or regex pattern of its own"
    weak = [p["id"] for p in patterns if not yarax.has_literal(p["query"])]
    weak = list(dict.fromkeys(weak))
    parts = [_UNUSABLE[name] for name in rule["fallbacks"]]
    if weak:
        more = len(weak) - NAMED
        named = ", ".join(weak[:NAMED]) + (f" and {more} more" * (more > 0))
        parts.insert(
            0, f"{named} (under 3 fixed bytes in a row, or too many variants)"
        )
    if not parts:
        return "its condition may be true without any of its patterns"
    return f"the index can't use {', '.join(dict.fromkeys(parts))}"


class Plan(NamedTuple):
    """How a new search narrows down its candidates."""

    # The ursadb query: every file when there is nothing better.
    query: str
    # The translator's view of each rule (rule, query, global, private,
    # and `all` when the index can't narrow it down). Empty without one.
    rules: List[Dict[str, Any]]
    # The YaraxJob columns that record the translation.
    columns: Dict[str, Any]

    def slow_rules(self) -> List[str]:
        """The rules that make the search a full scan, if it is one: a
        reported rule whose query has no byte literal, size bounds only
        or nothing, selects nearly every file."""
        public = [rule for rule in self.rules if not rule.get("private")]
        if yarax.has_literal(self.query):
            return [
                rule["rule"]
                for rule in public
                if not rule.get("has_literal")
                and not yarax.has_literal(rule.get("query"))
            ]
        slow = [rule["rule"] for rule in public if rule.get("all")]
        return slow or [rule["rule"] for rule in public] or ["all of them"]

    def advice(self) -> Optional[str]:
        """Why the index can't narrow the search, rule by rule, and what
        to change. None when it can, when nothing tells why (as when the
        translator gave up on a rule), and for a rule about values that
        the first search for them stores."""
        reasons = {f for r in self.rules for f in r.get("fallbacks") or []}
        if (
            learned.names(self.columns["translation"])
            or not reasons <= _UNUSABLE.keys()
        ):
            return None
        slow = set(self.slow_rules())
        whys = [
            f"Rule {rule['rule']}: {why}."
            for rule in self.rules
            if rule["rule"] in slow
            and not rule.get("private")
            and (why := _weakness(rule))
        ]
        if not whys:
            return None
        if len(whys) > NAMED:
            whys[NAMED:] = [f"Rules not shown: {len(whys) - NAMED}."]
        return (
            f"The index can't narrow this search by content. {' '.join(whys)} "
            "Make every way the condition can be true need a fixed text or "
            "byte sequence, the longer the better."
        )


def plan(admission: Any) -> Plan:
    """The plan of a rule YARA-X has compiled. A rule the translator
    can't plan is a full scan."""
    translation = admission.translation
    result = translation.result if translation else None
    return Plan(
        usable_query(translation) or EVERY_FILE,
        list((result or {}).get("rules") or []),
        dict(
            translator_key=admission.translator_key,
            translation=result,
            translator_note=_note(translation),
        ),
    )


def report(db: Database, job_id: str) -> Dict[str, Any]:
    """What the translator made of a job's rule, and the query sent."""
    with db.session() as session:
        job = session.exec(select(Job).where(Job.id == job_id)).one()
        row = session.exec(
            select(YaraxJob).where(YaraxJob.job_id == job.internal_id)
        ).first()
    result = (row.translation if row else None) or {}
    return {
        "query": job.ursadb_query,
        "note": row.translator_note if row else None,
        "rules": result.get("rules", []),
        "includes": result.get("includes", 0),
        # Only whether: the reason can hold server details, and the
        # server logs it at startup.
        "unavailable": (
            "The translator can't be used here; the server log says why"
            if unavailable()
            else None
        ),
        "options": json.loads(row.translator_key)
        if row and row.translator_key
        else None,
    }
