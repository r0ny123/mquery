"""Admission: YARA-X compiles every submitted rule once, and the yx2ursa
translator turns it into the ursadb query the search runs on.

Both run in a bounded child process. A rule YARA-X rejects is refused,
and so, for now, is one it gave no answer for (busy, timed out, crashed).
"""

import logging
import re
import threading
from time import monotonic
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from sqlalchemy.exc import IntegrityError
from sqlmodel import col, select, update

from . import translator
from .config import app_config
from .db import Database
from .lib import yarax
from .models.yarax import YaraxJob, YaraxRuleset


def options() -> yarax.Options:
    return yarax.Options(
        legacy_regex=app_config.yarax.legacy_regex,
        externals=yarax.parse_externals(app_config.yarax.externals),
    )


class Admission(NamedTuple):
    """What YARA-X made of a submitted rule."""

    ruleset_id: Optional[int] = None
    error: Optional[str] = None
    # Set instead of the above when YARA-X gave no verdict at all (the
    # compile crashed, or too many compiles were running). Nothing is
    # stored for it, a later submission tries again.
    unavailable: Optional[str] = None
    # The translator's ursadb queries for the rule, or why it has none.
    # Only for a rule YARA-X compiled.
    translation: Optional[yarax.Translation] = None
    # Translator version and options the above was asked with.
    translator_key: Optional[str] = None
    # Set instead when the compile ran out of yarax.compile_timeout: not
    # stored either, as it depends on the setting, but not worth retrying.
    too_slow: Optional[str] = None


BUSY = "too many YARA-X compiles are running"

# Rules the translator recently gave no answer for: key -> (until, message).
_unavailable_until: Dict[Tuple[str, str, str], Tuple[float, str]] = {}
_compile_slots: Optional[threading.BoundedSemaphore] = None
_compile_slots_size = 0
_compile_slots_lock = threading.Lock()


def compile_slots() -> threading.BoundedSemaphore:
    """The semaphore limiting compiles running at once in this process."""
    global _compile_slots, _compile_slots_size
    size = max(1, app_config.yarax.compile_concurrency)
    with _compile_slots_lock:
        if _compile_slots is None or _compile_slots_size != size:
            _compile_slots = threading.BoundedSemaphore(size)
            _compile_slots_size = size
        return _compile_slots


# The editor's live checks get one slot of their own per process, apart
# from the ones searches and livehunt saves compile in: typing never
# takes a slot a submission needs.
_check_slot = threading.BoundedSemaphore(1)


def compile_bounded(
    source: str,
    slots: Optional[threading.BoundedSemaphore] = None,
    keep_blob: bool = True,
    *,
    opts: Optional[yarax.Options] = None,
) -> yarax.Compiled:
    """Compile a rule as a search or a livehunt save does, storing
    nothing: in a child process, within compile_timeout, in one of
    `slots` (the compile slots unless told otherwise)."""
    slots = slots or compile_slots()
    if not slots.acquire(blocking=False):
        raise yarax.CompileUnavailable(BUSY)
    try:
        return yarax.compile_isolated(
            source,
            opts if opts is not None else options(),
            timeout=app_config.yarax.compile_timeout,
            memory=app_config.yarax.compile_memory,
            keep_blob=keep_blob,
        )
    finally:
        slots.release()


def _ruleset_key(raw_yara: str, opts: yarax.Options) -> Dict[str, str]:
    return dict(
        source_sha256=yarax.source_sha256(raw_yara),
        engine_version=yarax.engine_version(),
        engine_build_hash=yarax.engine_build_hash(),
        options=opts.key(),
    )


def _known(db: Database, key: Dict[str, str]) -> Optional[YaraxRuleset]:
    # An old verdict can still admit a search without a ledger identity.
    build = col(YaraxRuleset.engine_build_hash)
    with db.session() as session:
        return session.exec(
            select(YaraxRuleset)
            .filter_by(
                source_sha256=key["source_sha256"],
                engine_version=key["engine_version"],
                options=key["options"],
            )
            .where((build == key["engine_build_hash"]) | build.is_(None))
            .order_by(build.is_(None))
        ).first()


# What may come before the first rule: blanks, comments, imports and
# includes. Only imports up there are linted, so one inside a comment or
# a string is never taken for a real one.
_HEADER = re.compile(r'\s+|//[^\n]*|(import|include)\s*"([^"\\\n]*)"')


def unused_imports(raw_yara: str) -> List[str]:
    """Warnings for modules a compiled rule set imports and never uses.
    YARA-X still runs them on every scanned file. A module counts as
    used when its name appears anywhere after the imports, even inside a
    string or a comment, so a doubtful case is never reported."""
    imported: List[str] = []
    pos = 0
    while True:
        if raw_yara.startswith("/*", pos):
            end = raw_yara.find("*/", pos + 2)
            if end < 0:
                break
            pos = end + 2
            continue
        match = _HEADER.match(raw_yara, pos)
        if match is None:
            break
        if match.group(1) == "include":
            return []
        if match.group(1) and match.group(2) not in imported:
            imported.append(match.group(2))
        pos = match.end()
    body = raw_yara[pos:]
    return [
        f'Module "{module}" is imported but no rule uses it. YARA-X still '
        "runs it on every file, so removing the import saves time."
        for module in imported
        if not re.search(rf"\b{re.escape(module)}\b", body)
    ]


def check(db: Database, raw_yara: str) -> Dict[str, Any]:
    """Return diagnostics from the stored verdict or the check slot."""
    known = _known(db, _ruleset_key(raw_yara, options()))
    if known is not None:
        if known.error is None:
            return {"errors": []}
        if known.diagnostics is not None:
            return known.diagnostics
        # Older verdicts only kept the rendered error, without byte spans.
    try:
        compile_bounded(raw_yara, _check_slot, keep_blob=False)
    except yarax.RuleRejected as exc:
        return exc.diagnostics()
    return {"errors": []}


def _backfill_imports(
    db: Database, raw_yara: str, ruleset_id: Optional[int]
) -> None:
    """Rules compiled before their imports were kept have None, which
    turns result reuse off for them: compile them once more and keep
    the imports, when a compile slot is free (or on a later submit)."""
    try:
        compiled = compile_bounded(raw_yara, keep_blob=False)
    except (
        yarax.RuleRejected,
        yarax.CompileUnavailable,
        yarax.CompileTimeout,
    ):
        return
    with db.session() as session:
        session.execute(
            update(YaraxRuleset)
            .where(
                col(YaraxRuleset.id) == ruleset_id,
                col(YaraxRuleset.imports).is_(None),
            )
            .values(imports=list(compiled.imports))
        )
        session.commit()


def admit(db: Database, raw_yara: str) -> Admission:
    """Compile a submitted rule with YARA-X, once, remember the result,
    and translate it.

    Returns the ruleset row to tie the job to, and YARA-X's message if it
    rejects the rule. Only a verdict of the compiler itself is
    remembered: when it cannot be reached or is busy, `unavailable` says
    so and nothing is stored.
    """
    opts = options()
    key = _ruleset_key(raw_yara, opts)
    now = monotonic()
    for stale in [k for k, (t, _) in _unavailable_until.items() if t <= now]:
        _unavailable_until.pop(stale, None)
    wanted = translator.request(opts)
    tkey = translator.request_key(wanted)
    known = _known(db, key)
    if known is not None:
        translation = None
        if known.status == "compiled" and known.imports is None:
            _backfill_imports(db, raw_yara, known.id)
        if known.status == "compiled":
            translation = translate_known(db, raw_yara, opts, wanted, known)
            if translation is None:
                return Admission(unavailable=BUSY)
        return Admission(known.id, known.error, None, translation, tkey)
    slots = compile_slots()
    if not slots.acquire(blocking=False):
        return Admission(unavailable=BUSY)
    try:
        compiled = yarax.compile_isolated(
            raw_yara,
            opts,
            timeout=app_config.yarax.compile_timeout,
            memory=app_config.yarax.compile_memory,
            translate=wanted,
        )
        translation = compiled.translation
        if translation is not None:
            _remember_translation(key, wanted, translation)
        row = YaraxRuleset(
            status="compiled",
            warnings=compiled.warnings,
            compiled_sha256=compiled.sha256,
            imports=list(compiled.imports),
            compile_seconds=compiled.seconds,
            **key,  # type: ignore
        )
    except yarax.RuleRejected as exc:
        translation = None
        row = YaraxRuleset(
            status="rejected",
            error=str(exc),
            diagnostics=exc.diagnostics(),
            **key,
        )
    except yarax.CompileTimeout as exc:
        return Admission(too_slow=str(exc))
    except yarax.CompileUnavailable as exc:
        # Not remembered: the client is told to try again shortly.
        logging.warning("YARA-X compile gave no answer: %s", exc)
        return Admission(unavailable=str(exc))
    finally:
        slots.release()
    error = row.error
    with db.session() as session:
        session.add(row)
        try:
            session.commit()
            return Admission(row.id, error, None, translation, tkey)
        except IntegrityError:
            # Someone submitted the same rule at the same moment.
            session.rollback()
        known = session.exec(select(YaraxRuleset).filter_by(**key)).one()
        return Admission(known.id, known.error, None, translation, tkey)


def _translation_memo(
    key: Dict[str, str], wanted: yarax.TranslateRequest
) -> Tuple[str, str, str]:
    return (
        key["source_sha256"],
        key["engine_build_hash"],
        f"translate:{key['options']}:{translator.request_key(wanted)}",
    )


def _remember_translation(
    key: Dict[str, str],
    wanted: yarax.TranslateRequest,
    translation: yarax.Translation,
) -> None:
    """Don't ask the translator again for a while about a rule it just
    gave no answer for (it timed out, crashed, or is the wrong build)."""
    if translation.result is None:
        _unavailable_until[_translation_memo(key, wanted)] = (
            monotonic() + app_config.yarax.compile_retry_after,
            translation.error or "the translator gave no answer",
        )


def translate_known(
    db: Database,
    raw_yara: str,
    opts: yarax.Options,
    wanted: yarax.TranslateRequest,
    ruleset: YaraxRuleset,
) -> Optional[yarax.Translation]:
    """Translation of a rule that YARA-X compiled on an earlier submit,
    or None when too many compiles are running to ask for one.

    An earlier job of the same ruleset, translated the same way, already
    has it. Otherwise the translator runs in the compile child, under
    the same limits and the same cap on children running at once.
    """
    with db.session() as session:
        earlier = session.exec(
            select(YaraxJob)
            .where(YaraxJob.ruleset_id == ruleset.id)
            .where(YaraxJob.translator_key == translator.request_key(wanted))
            .where(col(YaraxJob.translation).is_not(None))
            .order_by(col(YaraxJob.job_id).desc())
        ).first()
    if (
        earlier is not None
        and (
            earlier.translation.get("combined") is None
            or "combined_ir" in earlier.translation
        )
        and all(
            not rule.get("omitted") or "has_literal" in rule
            for rule in earlier.translation.get("rules", [])
        )
    ):
        return yarax.Translation(result=earlier.translation)
    key = dict(
        source_sha256=ruleset.source_sha256,
        engine_build_hash=ruleset.engine_build_hash or "",
        options=ruleset.options,
    )
    memo = _translation_memo(key, wanted)
    if memo in _unavailable_until:
        return yarax.Translation(error=_unavailable_until[memo][1])
    slots = compile_slots()
    if not slots.acquire(blocking=False):
        return None
    try:
        translation = yarax.translate_isolated(
            raw_yara,
            wanted,
            opts,
            timeout=app_config.yarax.compile_timeout,
            memory=app_config.yarax.compile_memory,
        )
    finally:
        slots.release()
    _remember_translation(key, wanted, translation)
    return translation


def admit_quietly(db: Database, raw_yara: str) -> Admission:
    """admit(), for the submission path: anything that goes wrong in
    there, a panic in the binding included, is no answer."""
    try:
        return admit(db, raw_yara)
    except Exception:
        logging.exception("YARA-X admission failed")
    except BaseException as exc:
        if not yarax._is_binding_panic(exc):
            raise
        logging.exception("YARA-X panicked during admission")
    return Admission(unavailable="YARA-X admission failed")
