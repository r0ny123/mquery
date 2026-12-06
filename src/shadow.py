"""Shadow mode: YARA-X re-checks what libyara scanned, on the side.

libyara stays in charge of every result a user sees. This module only
compiles the submitted rule with YARA-X, hands each scanned batch to the
YARA-X workers together with libyara's verdicts, and keeps the books on
what came back. Nothing in here may fail a search, so the hooks called
from the submission and libyara paths swallow and log their own errors.
"""

import hashlib
import logging
import threading
from time import monotonic, time
from typing import (
    Any,
    Dict,
    Iterable,
    List,
    NamedTuple,
    Optional,
    Tuple,
    Union,
)

from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlmodel import select, update, col

from . import translator
from .config import app_config
from .db import CLAIM_MARGIN, Database
from .jobqueue import StepTimeout
from .lib import yarax
from .models.job import Job, JobStatus
from .models.yarax import YaraxBatch, YaraxJob, YaraxOutcome, YaraxRuleset

# libyara's side of the comparison, as it travels with a batch. Files it
# scanned without a hit are simply left out.
LIBYARA_ERROR = "error"
LIBYARA_FILTERED = "filtered"
LibyaraVerdicts = Dict[str, Union[List[str], str]]

QUEUED = "queued"
COMMITTED = "committed"
ABORTED = "aborted"


def enabled() -> bool:
    return app_config.yarax.mode == "shadow"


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
    # compile timed out or crashed, or too many compiles were running).
    # Nothing is stored for it, a later submission tries again.
    unavailable: Optional[str] = None
    # The translator's ursadb queries for the rule, or why it has none.
    # Only for a rule YARA-X compiled, with the translator setting on.
    translation: Optional[yarax.Translation] = None
    # Translator version and options the above was asked with.
    translator_key: Optional[str] = None


# Rules whose compile recently gave no answer: key -> (until, message).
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


def admit(db: Database, raw_yara: str) -> Admission:
    """Compile a submitted rule with YARA-X, once, and remember the result.

    Returns the ruleset row to tie the job to, and YARA-X's message if it
    rejects the rule. The caller decides whether a rejection stops the
    submission. With shadow mode off this does nothing. Only a verdict
    of the compiler itself is remembered: when it cannot be reached or
    is busy, `unavailable` says so and nothing is stored.
    """
    if not enabled():
        return Admission()
    opts = options()
    key = dict(
        source_sha256=yarax.source_sha256(raw_yara),
        engine_version=yarax.engine_version(),
        options=opts.key(),
    )
    now = monotonic()
    for stale in [k for k, (t, _) in _unavailable_until.items() if t <= now]:
        _unavailable_until.pop(stale, None)
    wanted = translator.request(opts)
    tkey = translator.request_key(wanted) if wanted is not None else None
    with db.session() as session:
        known = session.exec(select(YaraxRuleset).filter_by(**key)).first()
    if known is not None:
        translation = None
        if wanted is not None and known.status == "compiled":
            translation = translate_known(db, raw_yara, opts, wanted, known)
        return Admission(known.id, known.error, None, translation, tkey)
    memo = (key["source_sha256"], key["engine_version"], key["options"])
    if memo in _unavailable_until:
        return Admission(unavailable=_unavailable_until[memo][1])
    slots = compile_slots()
    if not slots.acquire(blocking=False):
        return Admission(unavailable="too many YARA-X compiles are running")
    try:
        compiled = yarax.compile_isolated(
            raw_yara,
            opts,
            timeout=app_config.yarax.compile_timeout,
            memory=app_config.yarax.compile_memory,
            translate=wanted,
        )
        translation = compiled.translation
        if wanted is not None and translation is not None:
            _remember_translation(key, wanted, translation)
        row = YaraxRuleset(
            status="compiled",
            warnings=compiled.warnings,
            compiled_sha256=compiled.sha256,
            compile_seconds=compiled.seconds,
            **key,
        )
        secret = app_config.yarax.artifact_key
        if secret:
            # Only keep the artifact when workers can check it is ours.
            row.compiled = compiled.blob
            row.compiled_mac = yarax.artifact_mac(
                secret, *key.values(), compiled.blob
            )
    except yarax.RuleRejected as exc:
        translation = None
        row = YaraxRuleset(status="rejected", error=str(exc), **key)
    except yarax.CompileUnavailable as exc:
        logging.warning("YARA-X compile gave no answer: %s", exc)
        _unavailable_until[memo] = (
            monotonic() + app_config.yarax.compile_retry_after,
            str(exc),
        )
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
        key["engine_version"],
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
) -> yarax.Translation:
    """Translation of a rule that YARA-X compiled on an earlier submit.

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
    if earlier is not None:
        return yarax.Translation(result=earlier.translation)
    key = dict(
        source_sha256=ruleset.source_sha256,
        engine_version=ruleset.engine_version,
        options=ruleset.options,
    )
    memo = _translation_memo(key, wanted)
    if memo in _unavailable_until:
        return yarax.Translation(error=_unavailable_until[memo][1])
    slots = compile_slots()
    if not slots.acquire(blocking=False):
        return yarax.Translation(error="too many YARA-X compiles are running")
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
    """admit(), for the submission path: never raises.

    That includes a panic in the binding, which arrives as a
    BaseException and would otherwise sail past `except Exception` and
    fail a submission libyara is perfectly happy with.
    """
    try:
        return admit(db, raw_yara)
    except Exception:
        logging.exception("YARA-X admission failed")
        return Admission(unavailable="YARA-X admission failed")
    except BaseException as exc:
        if not yarax._is_binding_panic(exc):
            raise
        logging.exception("YARA-X panicked during admission")
    return Admission()


def manifest_digest(files: List[str]) -> str:
    digest = hashlib.sha256()
    for name in files:
        digest.update(name.encode("utf-8", "surrogateescape") + b"\0")
    return digest.hexdigest()


def job_ruleset(db: Database, job: Job) -> Optional[YaraxRuleset]:
    """The ruleset this job was admitted with, if any."""
    with db.session() as session:
        return session.exec(
            select(YaraxRuleset)
            .join(YaraxJob, YaraxJob.ruleset_id == YaraxRuleset.id)
            .where(YaraxJob.job_id == job.internal_id)
        ).first()


def queue_batch(
    db: Database,
    group_id: str,
    job_internal_id: int,
    ruleset_id: int,
    batch_key: str,
    files: List[str],
    verdicts: LibyaraVerdicts,
    attempt: int = 1,
) -> Optional[int]:
    """Queue a batch for the YARA-X workers of a group: the row is the
    queue entry, with the names and libyara's verdicts it needs. If no
    worker ever takes it, the row stays `queued` and the job's shadow
    coverage says so. Returns None when this batch was queued before."""
    with db.session() as session:
        batch = YaraxBatch(
            job_id=job_internal_id,
            ruleset_id=ruleset_id,
            attempt=attempt,
            batch_key=batch_key,
            files=len(files),
            manifest_sha256=manifest_digest(files),
            group_id=group_id,
            payload={"files": files, "verdicts": verdicts},
        )
        session.add(batch)
        db._notify(session)
        try:
            session.commit()
        except IntegrityError:
            return None
        return batch.id


def waiting(db: Database, group_id: str) -> int:
    """Batches of a group no YARA-X worker has closed yet."""
    with db.session() as session:
        return session.execute(
            select(func.count()).where(  # type: ignore
                YaraxBatch.group_id == group_id,
                YaraxBatch.state == QUEUED,
            )
        ).scalar_one()


def lease_batch(
    db: Database, group_id: str
) -> Optional[Tuple[int, List[str], LibyaraVerdicts]]:
    """Take the oldest batch of the group that no worker holds. A worker
    holds a batch until it closes it, or for queue.job_timeout and a
    margin: a batch whose worker went away with its daemon is taken
    again after that. Closing happens once (see `commit`), so a batch
    run twice still counts once."""
    with db.session() as session:
        now = db._clock(session)
        free = or_(
            col(YaraxBatch.lease_until).is_(None),
            col(YaraxBatch.lease_until) <= now,
        )
        pick = (
            select(YaraxBatch)
            .where(YaraxBatch.group_id == group_id)
            .where(YaraxBatch.state == QUEUED)
            .where(free)
            .order_by(col(YaraxBatch.id))
            .limit(1)
        )
        if db.engine.dialect.name == "postgresql":
            pick = pick.with_for_update(skip_locked=True)
        batch = session.exec(pick).first()
        if batch is None or not batch.payload:
            return None
        taken = session.execute(
            update(YaraxBatch)
            .where(col(YaraxBatch.id) == batch.id)
            .where(col(YaraxBatch.state) == QUEUED)
            .where(free)
            .values(
                lease_until=now + app_config.queue.job_timeout + CLAIM_MARGIN
            )
        )
        if taken.rowcount != 1:
            session.rollback()
            return None
        payload = batch.payload
        session.commit()
        assert batch.id is not None
        return batch.id, payload["files"], payload["verdicts"]


def hand_over(
    db: Database,
    group_id: str,
    job: Job,
    batch_key: str,
    files: List[str],
    verdicts: LibyaraVerdicts,
    attempt: int = 1,
) -> None:
    """Queue a batch libyara has just scanned for the YARA-X workers.

    Called on the libyara path, so it never raises (apart from the
    step's own timeout, which is aimed at the caller). When the YARA-X
    workers are too far behind the batch is not handed over at all, and
    counts as such in the job's shadow report.
    """
    if not enabled() or not files:
        return
    try:
        ruleset = job_ruleset(db, job)
        if ruleset is None or ruleset.status != "compiled":
            return
        backlog = waiting(db, group_id)
        if backlog >= app_config.yarax.max_queued_batches:
            logging.warning(
                "YARA-X queue has %s batches, not adding %s",
                backlog,
                batch_key,
            )
            return
        queue_batch(
            db,
            group_id,
            job.internal_id,  # type: ignore
            ruleset.id,  # type: ignore
            batch_key,
            files,
            verdicts,
            attempt,
        )
    except StepTimeout:
        raise
    except Exception:
        logging.exception("Could not hand batch %s to YARA-X", batch_key)


def libyara_side(
    name: str, verdicts: LibyaraVerdicts
) -> Tuple[str, List[str]]:
    """Unpack what libyara said about one file."""
    verdict = verdicts.get(name)
    if verdict is None:
        return yarax.NO_MATCH, []
    if isinstance(verdict, str):
        return verdict, []
    return yarax.MATCH, sorted(verdict)


def compare(
    libyara: str, libyara_rules: List[str], outcome: yarax.Outcome
) -> Optional[str]:
    """Name the disagreement between the two engines, if there is one.

    An unresolved YARA-X outcome is not a verdict, so it can't disagree
    with anything. It is reported through the outcome counts instead.
    """
    if not outcome.is_verdict:
        return None
    if libyara == LIBYARA_ERROR:
        return "libyara_error"
    if libyara == LIBYARA_FILTERED:
        return "libyara_filtered"
    if libyara != outcome.kind:
        return "verdict"
    if list(outcome.rules) != libyara_rules:
        return "rules"
    return None


class BatchResult:
    """Outcomes of one batch, gathered in memory until the commit."""

    def __init__(self, files: int) -> None:
        self.files = files
        self.counts = {kind: 0 for kind in yarax.OUTCOMES}
        self.excluded = 0
        self.disagreements = 0
        self.bytes_scanned = 0
        self.rows: List[Dict[str, Any]] = []

    @property
    def recorded(self) -> int:
        return sum(self.counts.values())

    def add(
        self,
        name: str,
        outcome: yarax.Outcome,
        libyara: str,
        libyara_rules: List[str],
        sha256: Optional[str] = None,
    ) -> Optional[str]:
        """Record the final outcome of one file."""
        self.counts[outcome.kind] += 1
        if outcome.reason == "excluded_by_filter":
            self.excluded += 1
        if outcome.is_verdict:
            self.bytes_scanned += max(outcome.size, 0)
        disagreement = compare(libyara, libyara_rules, outcome)
        if disagreement:
            self.disagreements += 1
        if outcome.kind == yarax.NO_MATCH and libyara == yarax.NO_MATCH:
            return None
        self.rows.append(
            dict(
                file=name,
                outcome=outcome.kind,
                reason=outcome.reason,
                rules=list(outcome.rules),
                size=outcome.size,
                sha256=sha256,
                libyara=libyara,
                libyara_rules=libyara_rules,
                disagreement=disagreement,
                context=outcome.context or {},
            )
        )
        return disagreement


def commit(
    db: Database,
    batch_id: int,
    result: BatchResult,
    state: str = COMMITTED,
    reason: Optional[str] = None,
    cpu_seconds: float = 0.0,
) -> bool:
    """Close a batch, once. Returns False if it was closed already.

    Counts and per-file rows go in together or not at all. Files of an
    aborted batch that never got an outcome are counted as incomplete, so
    the batch always accounts for every file it was given.
    """
    left_over = result.files - result.recorded
    if left_over < 0 or (left_over and state == COMMITTED):
        raise ValueError("batch outcomes do not add up to its files")
    with db.session() as session:
        job_id = session.exec(
            select(YaraxBatch.job_id).where(YaraxBatch.id == batch_id)
        ).first()
        claimed = session.execute(
            update(YaraxBatch)
            .where(col(YaraxBatch.id) == batch_id)
            .where(col(YaraxBatch.state) == QUEUED)
            .values(
                state=state,
                reason=reason,
                payload=None,
                lease_until=None,
                files=result.files,
                n_match=result.counts[yarax.MATCH],
                n_no_match=result.counts[yarax.NO_MATCH],
                n_error=result.counts[yarax.ERROR],
                n_timeout=result.counts[yarax.TIMEOUT],
                n_incomplete=result.counts[yarax.INCOMPLETE] + left_over,
                n_excluded=result.excluded,
                n_disagree=result.disagreements,
                bytes_scanned=result.bytes_scanned,
                cpu_seconds=cpu_seconds,
                finished_at=int(time()),
            )
        )
        if claimed.rowcount != 1:
            session.rollback()
            return False
        if result.rows:
            session.bulk_insert_mappings(
                YaraxOutcome,
                [
                    dict(row, batch_id=batch_id, job_id=job_id)
                    for row in result.rows
                ],
            )
        session.commit()
        return True


def coverage(
    total_files: int, job_running: bool, batches: Iterable[YaraxBatch]
) -> Dict[str, Any]:
    """Add up a job's batches into the contract's accounting.

    total = pending + match + no_match + error + timeout + incomplete.
    The shadow run is `complete` only when every candidate of the job got
    a YARA-X verdict; anything else that has stopped moving is
    `incomplete`, never quietly done.
    """
    out: Dict[str, Any] = {kind: 0 for kind in yarax.OUTCOMES}
    out.update(
        handed_over=0,
        pending=0,
        excluded=0,
        disagreements=0,
        aborted_batches=0,
        bytes_scanned=0,
        cpu_seconds=0.0,
    )
    for batch in batches:
        out["handed_over"] += batch.files
        if batch.state == QUEUED:
            out["pending"] += batch.files
            continue
        if batch.state == ABORTED:
            out["aborted_batches"] += 1
        out[yarax.MATCH] += batch.n_match
        out[yarax.NO_MATCH] += batch.n_no_match
        out[yarax.ERROR] += batch.n_error
        out[yarax.TIMEOUT] += batch.n_timeout
        out[yarax.INCOMPLETE] += batch.n_incomplete
        out["excluded"] += batch.n_excluded
        out["disagreements"] += batch.n_disagree
        out["bytes_scanned"] += batch.bytes_scanned
        out["cpu_seconds"] += batch.cpu_seconds
    out["total_files"] = total_files
    out["never_handed_over"] = max(total_files - out["handed_over"], 0)
    verdicts = out[yarax.MATCH] + out[yarax.NO_MATCH]
    if job_running:
        out["status"] = "running"
    elif (
        verdicts == out["handed_over"] == total_files
        and not out["aborted_batches"]
    ):
        out["status"] = "complete"
    else:
        out["status"] = "incomplete"
    return out


def report(db: Database, job_id: str, limit: int = 200) -> Dict[str, Any]:
    """Everything the shadow run knows about one job."""
    with db.session() as session:
        job = session.exec(select(Job).where(Job.id == job_id)).one()
        ruleset = session.exec(
            select(YaraxRuleset)
            .join(YaraxJob, YaraxJob.ruleset_id == YaraxRuleset.id)
            .where(YaraxJob.job_id == job.internal_id)
        ).first()
        # Batches of an attempt that was given up are not part of the
        # search's result. Searches from before attempts existed have 0.
        batches = session.exec(
            select(YaraxBatch)
            .where(YaraxBatch.job_id == job.internal_id)
            .where(YaraxBatch.attempt == max(job.attempt_no, 1))
        ).all()
        out = coverage(
            job.total_files,
            job.status in (JobStatus.new, JobStatus.processing)
            or job.retry_at is not None,
            batches,
        )
        pin = session.exec(
            select(YaraxJob).where(YaraxJob.job_id == job.internal_id)
        ).first()
        out["unavailable"] = pin.unavailable if pin else None
        if ruleset is None and out["unavailable"]:
            # YARA-X gave no answer for the rule: no coverage, and not
            # the same thing as shadow mode being off.
            out["status"] = "unavailable"
        elif ruleset is None:
            out["status"] = "off"
        elif ruleset.status == "rejected":
            out["status"] = "rejected"
        out["ruleset"] = ruleset and dict(
            status=ruleset.status,
            error=ruleset.error,
            engine_version=ruleset.engine_version,
            options=ruleset.options,
            warnings=ruleset.warnings,
            compile_seconds=ruleset.compile_seconds,
            stored=ruleset.compiled is not None,
        )
        rows = session.exec(
            select(YaraxOutcome)
            .where(YaraxOutcome.job_id == job.internal_id)
            .where(
                col(YaraxOutcome.disagreement).is_not(None)
                | col(YaraxOutcome.outcome).not_in(yarax.VERDICTS)
            )
            .order_by(col(YaraxOutcome.id))
            .limit(limit)
        ).all()
        out["review"] = [
            row.dict(exclude={"id", "batch_id", "job_id", "context"})
            for row in rows
        ]
        return out
