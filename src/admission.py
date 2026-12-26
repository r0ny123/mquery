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

from sqlalchemy import bindparam
from sqlmodel import col, select, update

from . import translator
from .config import app_config
from .db import Database
from .lib import rulespeed, yarax
from .lib.prepared import Prepared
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
    # Why parts of the rule are slow, YARA-X's warnings with the reason.
    slow: Tuple[str, ...] = ()
    # The ruleset, if it is not stored yet.
    new: Optional[YaraxRuleset] = None


def _slow(ruleset: YaraxRuleset) -> Tuple[str, ...]:
    warnings = (ruleset.diagnostics or {}).get("warnings") or []
    return tuple(
        w["message"].replace("\n", ": ", 1).replace("\n", ". ")
        for w in warnings
    )


BUSY = "too many YARA-X compiles are running"
# Seconds a submission waits for its turn to compile, which mostly takes
# milliseconds. It holds a request thread meanwhile.
SLOT_WAIT = 2.0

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
    translate: Optional[yarax.TranslateRequest] = None,
) -> yarax.Compiled:
    """Compile a rule as a search or a livehunt save does, storing
    nothing: in a child process, within compile_timeout, in one of
    `slots` (the compile slots unless told otherwise)."""
    wait = 0 if slots else SLOT_WAIT
    slots = slots or compile_slots()
    if not slots.acquire(timeout=wait):
        raise yarax.CompileUnavailable(BUSY)
    try:
        return yarax.compile_isolated(
            source,
            opts if opts is not None else options(),
            timeout=app_config.yarax.compile_timeout,
            memory=app_config.yarax.compile_memory,
            keep_blob=keep_blob,
            translate=translate,
        )
    finally:
        slots.release()


def _ruleset_key(raw_yara: str, opts: yarax.Options) -> Dict[str, Any]:
    return dict(
        source_sha256=yarax.source_sha256(raw_yara),
        engine_version=yarax.engine_version(),
        engine_build_hash=yarax.engine_build_hash(),
        options=opts.key(),
    )


# The verdict on a rule, and its translation by the latest search that has
# one. An old verdict can still admit a search without a ledger identity.
_build = col(YaraxRuleset.engine_build_hash)
_KNOWN = Prepared(
    "known",
    select(
        YaraxRuleset,
        select(YaraxJob.translation)
        .where(YaraxJob.ruleset_id == YaraxRuleset.id)
        .where(YaraxJob.translator_key == bindparam("translator"))
        .where(col(YaraxJob.translation).is_not(None))
        .order_by(col(YaraxJob.job_id).desc())
        .limit(1)
        .label("translation"),
    )
    .where(YaraxRuleset.source_sha256 == bindparam("source_sha256"))
    .where(YaraxRuleset.engine_version == bindparam("engine_version"))
    .where(YaraxRuleset.options == bindparam("options"))
    .where((_build == bindparam("engine_build_hash")) | _build.is_(None))
    .order_by(_build.is_(None))
    .limit(1),
)


def _known(
    db: Database, key: Dict[str, str], wanted: yarax.TranslateRequest
) -> Tuple[Optional[YaraxRuleset], Any]:
    params = dict(key, translator=translator.request_key(wanted))
    found = _KNOWN.read(db.engine, **params)
    if found is None:
        return None, None
    return YaraxRuleset(**found), found["translation"]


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


Checked = Tuple[Dict[str, Any], Optional[yarax.Translation]]


def check(db: Database, raw_yara: str) -> Checked:
    """Return diagnostics from the stored verdict or the check slot, and
    the translation of a rule that compiles, if there is one in time."""
    opts = options()
    wanted = translator.request(opts)
    known, earlier = _known(db, _ruleset_key(raw_yara, opts), wanted)

    def translated() -> Optional[yarax.Translation]:
        if known is None or known.status != "compiled":
            return None
        return translate_known(
            raw_yara, opts, wanted, known, earlier, _check_slot
        )

    if known is not None and _explained(known):
        return _shown(known.diagnostics or {}), translated()
    # Older verdicts kept neither the errors' byte spans nor the reasons
    # why patterns and loops are slow, or older reasons: compile once
    # more, and keep what this compile says for the next check. That is
    # a refresh only: when the check slot is busy, or the compile timed
    # out (it is not tried again for this verdict until the next
    # rulespeed.VERSION), the stored answer is served.
    stored = _stored_answer(known)
    if stored is not None and _refresh_skipped(known):
        return stored, translated()
    try:
        compiled = compile_bounded(
            raw_yara, _check_slot, keep_blob=_refused(known), translate=wanted
        )
    except yarax.RuleRejected as exc:
        _update_verdict(db, known, "rejected", str(exc), exc.diagnostics())
        return exc.diagnostics(), None
    except yarax.CompileUnavailable as exc:
        if stored is None or known is None:
            raise
        if isinstance(exc, yarax.CompileTimeout):
            _refresh_timeouts[_refresh_key(known)] = rulespeed.VERSION
            if len(_refresh_timeouts) > _REFRESH_TIMEOUTS_MAX:
                _refresh_timeouts.clear()
        return stored, None
    diagnostics = _compiled_diagnostics(compiled)
    _update_verdict(
        db, known, "compiled", None, diagnostics, list(compiled.imports)
    )
    return diagnostics, compiled.translation


# Stored verdicts (id -> rulespeed.VERSION) whose refresh timed out in
# this process: they are not compiled again by a check.
_refresh_timeouts: Dict[Tuple[Optional[int], str], int] = {}
_REFRESH_TIMEOUTS_MAX = 4096


def _refresh_key(known: YaraxRuleset) -> Tuple[Optional[int], str]:
    return (known.id, known.source_sha256)


def _refresh_skipped(known: Optional[YaraxRuleset]) -> bool:
    return (
        known is not None
        and _refresh_timeouts.get(_refresh_key(known)) == rulespeed.VERSION
    )


def _stored_answer(known: Optional[YaraxRuleset]) -> Optional[Dict[str, Any]]:
    """What a check answers from a stored verdict alone, if it can: a
    compiled verdict has no errors, a refused one answers with the
    diagnostics it kept (older ones kept only the rendered error)."""
    if known is None:
        return None
    if known.error is None:
        return {"errors": [], **_shown(known.diagnostics or {})}
    if known.diagnostics is not None:
        return _shown(known.diagnostics)
    return None


def _compiled_diagnostics(compiled: yarax.Compiled) -> Dict[str, Any]:
    if not compiled.slow:
        return {"errors": []}
    return {"errors": [], "warnings": list(compiled.slow)}


# Kept in a stored verdict's diagnostics: the rulespeed.VERSION its
# reasons come from. Never shown.
_EXPLAINED = "explained"


def _stored(diagnostics: Dict[str, Any]) -> Dict[str, Any]:
    return {**diagnostics, _EXPLAINED: rulespeed.VERSION}


def _shown(diagnostics: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in diagnostics.items() if k != _EXPLAINED}


def _explained(ruleset: YaraxRuleset) -> bool:
    """Whether a stored verdict's reasons are the current ones."""
    # A newer marker, from a replica running a newer version, is fresh.
    marker = (ruleset.diagnostics or {}).get(_EXPLAINED)
    return (
        isinstance(marker, int)
        and not isinstance(marker, bool)
        and marker >= rulespeed.VERSION
    )


def _refused(known: Optional[YaraxRuleset]) -> bool:
    """Whether a compile for this stored verdict should bring back the
    refusal's whole message, to keep: only a compile that keeps the blob
    does (there is none for a refused rule)."""
    return known is not None and known.status == "rejected"


def _update_verdict(
    db: Database,
    known: Optional[YaraxRuleset],
    status: str,
    error: Optional[str],
    diagnostics: Dict[str, Any],
    imports: Optional[List[str]] = None,
) -> Optional[YaraxRuleset]:
    """Keep what a new compile of a stored verdict's rule said: its
    reasons, the message a refusal gives, and the imports when the row
    has none. The verdict itself never changes here."""
    if known is None or known.status != status:
        return known
    values: Dict[str, Any] = {"diagnostics": _stored(diagnostics)}
    if status == "rejected":
        values["error"] = error
    if imports is not None and known.imports is None:
        values["imports"] = imports
    with db.session() as session:
        session.execute(
            update(YaraxRuleset)
            .where(
                col(YaraxRuleset.id) == known.id,
                col(YaraxRuleset.status) == status,
            )
            .values(**values)
        )
        session.commit()
    for name, value in values.items():
        setattr(known, name, value)
    return known


def _backfill(db: Database, raw_yara: str, known: YaraxRuleset) -> None:
    """Rules compiled before their imports were kept have None, which
    turns result reuse off for them, and verdicts stored before the
    current reasons give older ones or none: compile them once more and
    keep what is missing, when a compile slot is free (or on a later
    submit)."""
    try:
        compiled = compile_bounded(raw_yara, keep_blob=_refused(known))
    except yarax.RuleRejected as exc:
        _update_verdict(db, known, "rejected", str(exc), exc.diagnostics())
        return
    except (yarax.CompileUnavailable, yarax.CompileTimeout):
        return
    _update_verdict(
        db,
        known,
        "compiled",
        None,
        _compiled_diagnostics(compiled),
        list(compiled.imports),
    )


def admit(db: Database, raw_yara: str, store: bool = True) -> Admission:
    """Compile a submitted rule with YARA-X, once, remember the result,
    and translate it. Without `store`, the caller does so if the rule is
    fine, with stored() or with the search that it adds.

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
    known, earlier = _known(db, key, wanted)
    if known is not None:
        translation = None
        stale = known.status == "compiled" and known.imports is None
        if stale or not _explained(known):
            _backfill(db, raw_yara, known)
        if known.status == "compiled":
            translation = translate_known(
                raw_yara, opts, wanted, known, earlier
            )
            if translation is None:
                return Admission(unavailable=BUSY)
        return Admission(
            known.id, known.error, None, translation, tkey, slow=_slow(known)
        )
    slots = compile_slots()
    if not slots.acquire(timeout=SLOT_WAIT):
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
        row = YaraxRuleset.model_construct(
            status="compiled",
            warnings=compiled.warnings,
            compiled_sha256=compiled.sha256,
            imports=list(compiled.imports),
            compile_seconds=compiled.seconds,
            diagnostics=_stored(_compiled_diagnostics(compiled)),
            **key,
        )
    except yarax.RuleRejected as exc:
        translation = None
        row = YaraxRuleset.model_construct(
            status="rejected",
            error=str(exc),
            diagnostics=_stored(exc.diagnostics()),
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
    admitted = Admission(
        None, row.error, None, translation, tkey, slow=_slow(row), new=row
    )
    return stored(db, admitted) if store or row.error else admitted


def stored(db: Database, admitted: Admission) -> Admission:
    """The same with its ruleset in the database."""
    if admitted.new is None:
        return admitted
    return admitted._replace(ruleset_id=db.add_ruleset(admitted.new), new=None)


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
    raw_yara: str,
    opts: yarax.Options,
    wanted: yarax.TranslateRequest,
    ruleset: YaraxRuleset,
    earlier: Any,
    slots: Optional[threading.BoundedSemaphore] = None,
) -> Optional[yarax.Translation]:
    """Translation of a rule that YARA-X compiled on an earlier submit,
    or None when too many compiles are running to ask for one.

    An `earlier` job of the same ruleset, translated the same way, may
    already have it. Otherwise the translator runs in the compile child,
    under the same limits and the same cap on children running at once.
    """
    if (
        earlier is not None
        and (earlier.get("combined") is None or "combined_ir" in earlier)
        and all(
            not rule.get("omitted") or "has_literal" in rule
            for rule in earlier.get("rules", [])
        )
    ):
        return yarax.Translation(result=earlier)
    key = dict(
        source_sha256=ruleset.source_sha256,
        engine_build_hash=ruleset.engine_build_hash or "",
        options=ruleset.options,
    )
    memo = _translation_memo(key, wanted)
    if memo in _unavailable_until:
        return yarax.Translation(error=_unavailable_until[memo][1])
    wait = 0 if slots else SLOT_WAIT
    slots = slots or compile_slots()
    if not slots.acquire(timeout=wait):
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


def admit_quietly(
    db: Database, raw_yara: str, store: bool = True
) -> Admission:
    """admit(), for the submission path: anything that goes wrong in
    there, a panic in the binding included, is no answer."""
    try:
        return admit(db, raw_yara, store)
    except Exception:
        logging.exception("YARA-X admission failed")
    except BaseException as exc:
        if not yarax._is_binding_panic(exc):
            raise
        logging.exception("YARA-X panicked during admission")
    return Admission(unavailable="YARA-X admission failed")
