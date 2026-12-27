"""Why a search matched a file, or the first step that left it out: from
what the search keeps, the index it pinned, and one bounded scan of the
file for details. Bytes are shown only for the search's matches, the
files /api/download serves."""

import json
import logging
import re
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from sqlalchemy import BigInteger, and_, any_, func, literal, or_, true
from sqlmodel import Session, col, select

from . import admission
from .config import app_config
from .db import FILTERED, Database
from .lib import indexbackend, learned, yarax
from .lib.canaryplan import literal_grams
from .lib.paths import display_path
from .models.agentgroup import AgentGroup
from .models.generation import CatalogFile
from .models.job import Job, JobStatus
from .models.jobagent import JobAgent
from .models.jobdataset import SELECT_PART, JobDelivery
from .models.match import Match
from .models.yarax import YaraxJob, YaraxRuleset
from .plugins import PluginManager

_ID = re.compile(r"[0-9]{1,18}")
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")
# Explanations running at once, apart from the compiles of submissions.
_SLOTS = threading.BoundedSemaphore(2)
# Wall clock seconds the child gets, the most rules and index grams it
# probes, and the milliseconds the index check may take.
SECONDS = 20
MAX_RULES = 200
MAX_GRAMS = 5000
INDEX_MS = 2000


def _retired(job: Job, row: CatalogFile) -> bool:
    return row.retired_ns is not None and (
        job.pinned_ns is None or row.retired_ns <= job.pinned_ns
    )


def _matches(job: Job) -> Any:
    """A catalog row is a match of the search: by its id, or by path for
    a match stored without one."""
    return and_(
        col(Match.job_id) == job.internal_id,
        or_(
            col(Match.catalog_file_id) == CatalogFile.id,
            and_(
                col(Match.catalog_file_id).is_(None),
                func.md5(col(Match.file)) == func.md5(col(CatalogFile.path)),
                col(Match.file) == CatalogFile.path,
            ),
        ),
    )


def _row(
    session: Session,
    job: Job,
    run: Job,
    pins: Dict[str, JobAgent],
    file: str,
) -> Tuple[Optional[CatalogFile], bool]:
    """The catalog row of the search's groups that `file` names (a
    catalog id, the sha256 of one of its matches, or a path), and if the
    search matched it: a match, else a live row in its pin, else the
    newest."""
    if _ID.fullmatch(file):
        named = col(CatalogFile.id) == int(file)
    elif _SHA256.fullmatch(file):
        sha256 = col(Match.meta)["sha256"]["display_text"].as_string()
        named = (
            select(Match.id)
            .where(_matches(job), sha256 == file.lower())
            .exists()
        )
    else:
        named = or_(
            col(CatalogFile.path) == file, col(CatalogFile.source) == file
        )
    base = select(CatalogFile).where(
        named, col(CatalogFile.agent_group).in_(list(pins))
    )
    pinned = or_(
        *(
            and_(
                col(CatalogFile.agent_group) == group,
                col(CatalogFile.id) <= (pin.tail_watermark or 0),
            )
            for group, pin in pins.items()
        )
    )
    alive = or_(
        col(CatalogFile.retired_ns).is_(None),
        col(CatalogFile.retired_ns) > literal(run.pinned_ns, BigInteger),
    )
    matched = select(Match.id).where(_matches(job)).exists()
    for i, which in enumerate([matched, alive, true()]):
        row = session.exec(
            base.where(which, pinned if i < 2 else true())
            .order_by(col(CatalogFile.id).desc())
            .limit(1)
        ).first()
        if row is not None:
            return row, i == 0
    return None, False


def _left_out(
    session: Session, work: int, path: str, member: Optional[str]
) -> Optional[str]:
    """Why a batch of the search did not scan the file, if one said. A
    shared sweep's entries name the `member` they are for; a search's own
    name the file's catalog id."""
    for exceptions in session.exec(
        select(JobDelivery.exceptions)
        .where(JobDelivery.job_id == work)
        .where(col(JobDelivery.exceptions).is_not(None))
    ):
        for name, reason, *of in exceptions or []:
            if name == path and (member is None or of[:1] in ([], [member])):
                return reason
    return None


def _unscanned(session: Session, job: Job, work: int, id: int) -> bool:
    """Whether no batch of an unfinished search has scanned the file. A
    done search scanned every candidate, and let the batch ids go."""
    if job.status == JobStatus.done:
        return False
    states = session.exec(
        select(JobDelivery.state)
        .where(JobDelivery.job_id == work)
        .where(JobDelivery.part != SELECT_PART)
        .where(literal(id, BigInteger) == any_(col(JobDelivery.candidate_ids)))
    ).all()
    return "done" not in states


def _leaves(node: Any) -> Iterator[Dict[str, Any]]:
    """The literals and size bounds of a translator IR."""
    if isinstance(node, list):
        for child in node:
            yield from _leaves(child)
    elif isinstance(node, dict):
        if {"and", "or", "of", "near"}.isdisjoint(node):
            yield node
        for child in node.values():
            yield from _leaves(child)


def _outside(leaf: Dict[str, Any], size: int) -> bool:
    if "filesize_lt" in leaf:
        return size >= leaf["filesize_lt"]
    if "filesize_le" in leaf:
        return size > leaf["filesize_le"]
    return "size" in leaf and not any(
        lo <= size <= hi for lo, hi in leaf["size"]
    )


def _pattern(pattern: Dict[str, str]) -> str:
    """A pattern's definition. The translator's source span of a hex
    pattern leaves out its identifier."""
    src = pattern["src"]
    return src if src.startswith("$") else f"{pattern['id']} = {src}"


def _ended(job: Job) -> str:
    said = f"the search is {job.status.value}"
    if job.error:
        said += f" ({job.error})"
    if job.byte_budget and job.bytes_scanned > job.byte_budget:
        said += f", past the byte budget of its {job.lane} lane"
    return said


def explain(
    db: Database, job_id: str, file: str, plugins: PluginManager
) -> Dict[str, Any]:
    """Why the search `job_id` matched `file`, or the first step that
    left it out: `stage` and `reason`, with details from a scan of the
    file where one helps. Raises NoResultFound for no such job."""
    answer: Dict[str, Any] = dict(job=job_id, file=file)

    def said(stage: str, reason: str) -> Dict[str, Any]:
        return dict(answer, stage=stage, reason=reason)

    with db.session() as session:
        job = session.exec(select(Job).where(Job.id == job_id)).one()
        # A member of a shared sweep pinned nothing itself: the sweep ran it.
        run = session.get(Job, job.sweep_id) if job.sweep_id else job
        assert run is not None
        pins = {
            name: pin
            for pin, name in session.exec(
                select(JobAgent, AgentGroup.name)
                .join(AgentGroup)
                .where(JobAgent.job_id == run.internal_id)
            )
        }
        if not pins:
            return said("not_pinned", "The search has not pinned an index.")
        row, matched = _row(session, job, run, pins, file)
        if row is None or row.id is None:
            return said("not_found", "The search's catalog has no such file.")
        pin = pins[row.agent_group]
        if pin.tail_watermark is None or row.id > pin.tail_watermark:
            return said(
                "not_pinned", "The file joined the catalog after the pin."
            )
        if _retired(run, row):
            return said("retired", "The file was retired before the pin.")
        work = run.internal_id
        left_out = (
            None
            if matched
            else _left_out(
                session, work, row.path, job.id if job.sweep_id else None
            )
        )
        if left_out == FILTERED:
            return said("gate", "A filter plugin left the file out.")
        if left_out is not None and left_out.endswith(":size_budget"):
            return said("gate", "The file is over yarax.max_file_size.")
        if left_out is not None:
            return said("no_verdict", f"The scan gave no verdict: {left_out}.")
        admitted = session.get(YaraxJob, job.internal_id)
        ir = indexbackend.ALL
        if not (matched or pin.blind):
            # A worker whose filters change bytes scans every file. A
            # shared sweep reads a file for a member only if the member's
            # own query selects it.
            _, ir = learned.unwrap(
                indexbackend.resolve_ursadb_ir(job, admitted)
            )
        unscanned = _unscanned(session, job, work, row.id)
        ruleset = (
            admitted
            and admitted.ruleset_id
            and session.get(YaraxRuleset, admitted.ruleset_id)
        )
        translation = (admitted and admitted.translation) or {}
    options = (
        yarax.Options.from_key(ruleset.options)
        if ruleset
        else admission.options()
    )
    if not _SLOTS.acquire(timeout=2):
        raise yarax.CompileUnavailable("too many explanations are running")
    try:
        path = plugins.filter(row.path)

        def scan(
            sources: List[str], cap: Optional[int]
        ) -> Optional[Dict[str, Any]]:
            """The rules that hit, or None with `error` set."""
            found = _scan(sources, options, row, path, cap)
            answer["error"] = found.get("error")
            return None if answer["error"] else found["rules"]

        if matched:
            answer["file"] = dict(
                id=row.id,
                path=display_path(row.source or row.path),
                size=row.size,
            )
            answer["rules"] = scan([job.raw_yara], None)
            return said("match", "The search matched the file.")
        try:
            with db.session() as session:
                end = time.monotonic() + INDEX_MS / 1000
                selected, _ = indexbackend.admits(
                    session,
                    row.agent_group,
                    pin.generation_id,
                    ir,
                    lambda: max(1, int((end - time.monotonic()) * 1000)),
                )
        except indexbackend.BackendError as exc:
            logging.warning("No index check for an explanation: %s", exc)
            answer["error"] = "the index check did not finish"
            return said("unknown", "The index could not say.")
        if not selected(row.id):
            return _not_selected(answer, said, row, ir, scan)
        if path is None:
            return said("gate", "A filter plugin leaves the file out.")
        rules = [
            (r.get("rule"), [_pattern(p) for p in r.get("patterns") or ()])
            for r in translation.get("rules") or ()
        ]
        rules = [(name, patterns) for name, patterns in rules if patterns]
        if len(rules) > MAX_RULES:
            answer["error"] = f"over {MAX_RULES} rules: no strings probed"
        else:
            # Hit counts only: a file the search did not match shows none
            # of its bytes.
            probed = scan(
                [
                    f"rule p{i} {{ strings: {'\n'.join(patterns)} "
                    "condition: any of them }"
                    for i, (_, patterns) in enumerate(rules)
                ],
                yarax.EXPLAIN_HITS,
            )
            answer["hits"] = probed and {
                rules[int(name[1:])][0]: {
                    p: len(h) for p, h in found.items() if h
                }
                for name, found in probed.items()
            }
    finally:
        _SLOTS.release()
        plugins.cleanup()
    # A near node asks the index for grams in one chunk, which the scan
    # of the whole file can't tell.
    near = (
        " The query has a near node, so the index may have left the file out."
        if '"near"' in ir
        else ""
    )
    if unscanned:
        return said("not_scanned", f"Not scanned: {_ended(job)}.{near}")
    by = ", by it or by one that told its hash" if job.learns else ""
    return said(
        "condition_false",
        f"Scanned{by}, and no rule's condition held; `hits` counts the strings "
        f"that hit (up to {yarax.EXPLAIN_HITS} each).{near}",
    )


def _not_selected(
    answer: Dict[str, Any],
    said: Callable[[str, str], Dict[str, Any]],
    row: CatalogFile,
    ir: str,
    scan: Callable[[List[str], Optional[int]], Optional[Dict[str, Any]]],
) -> Dict[str, Any]:
    """The index left the file out: the literals it lacks (None when the
    file could not be probed), or the size bounds it is outside."""
    leaves = list(_leaves(json.loads(ir)))
    lits = list(dict.fromkeys(leaf["lit"] for leaf in leaves if "lit" in leaf))
    grams = list(
        dict.fromkeys(g for x in lits for g in literal_grams(bytes.fromhex(x)))
    )
    missing: Optional[List[Dict[str, str]]] = None
    if len(grams) > MAX_GRAMS:
        answer["error"] = f"over {MAX_GRAMS} grams: the file was not probed"
    elif grams:
        patterns = (f"$g{i} = {{ {g.hex(' ')} }}" for i, g in enumerate(grams))
        found = scan(
            [
                "rule g { strings: %s condition: any of them }"
                % " ".join(patterns)
            ],
            1,
        )
        if found is not None:
            held = {
                grams[int(p[2:])] for p, h in found.get("g", {}).items() if h
            }
            missing = [
                dict(lit=lit, gram=absent[0].hex())
                for lit in lits
                if (
                    absent := [
                        g
                        for g in literal_grams(bytes.fromhex(lit))
                        if g not in held
                    ]
                )
            ][:20]
    else:
        missing = []
    size = row.size
    outside = [x for x in leaves if size is not None and _outside(x, size)]
    answer["index"] = dict(missing=missing, outside=outside[:20])
    if outside and missing == []:
        return said("gate", "The file's size is outside the rule's bounds.")
    return said(
        "index",
        "The index left the file out; `index.missing` has the literals of "
        "its query the file lacks (empty: a near span, a segment without "
        "that gram kind, or the file changed since it was indexed; null: "
        "see `error`).",
    )


def _scan(
    sources: List[str],
    options: yarax.Options,
    row: CatalogFile,
    path: Optional[str],
    cap: Optional[int],
) -> Dict[str, Any]:
    """Scan the file with `sources` in the child; a `cap` of None scans
    with the search's own match cap and shows the bytes of each hit."""
    if path is None:
        return dict(error="a filter plugin leaves the file out")
    config = app_config.yarax
    try:
        return yarax.explain_isolated(
            sources,
            options,
            dict(
                path=path,
                stored=row.source is not None,
                name=row.source or row.path,
                max_size=config.max_file_size,
                timeout=min(config.scan_timeout, SECONDS - 5),
                cap=cap,
                windows=cap is None,
            ),
            SECONDS,
            config.compile_memory,
        )
    except yarax.CompileTimeout:
        return dict(error=f"no answer within {SECONDS} seconds")
