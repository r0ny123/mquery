"""Budgeted checks of files the index leaves out of a YARA-X hunt."""

from bisect import bisect_left
from hashlib import sha256
from itertools import islice
import json
import logging
import multiprocessing
import os
from pathlib import Path
from random import Random
import resource
from struct import Struct
import sys
from threading import Event
from time import process_time
from typing import Any, Callable, Iterator, NamedTuple, Sequence

from sqlalchemy import BigInteger, any_, func, insert, literal, text, update
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.exc import OperationalError
from sqlmodel import Session, col, select

from .config import app_config
from .db import Database
from .lib import canaryplan, filerecord, indexbackend, learned, samples, yarax
from .models.agentgroup import AgentGroup
from .models.generation import CatalogFile, IndexGeneration
from .models.huntrange import HuntRevocation
from .models.job import Job
from .models.jobagent import JobAgent
from .models.yarax import YaraxJob, YaraxRuleset
from .plugins import load_plugins, parse_plugin_list
from .reuse import INDEX_SALT


CPU_SECONDS = 10
DRAW_SIZE = 32
MAX_FILE_BYTES = 16 << 20
# Packed ids one plan may read from the index (8 MiB). A wider relaxed plan
# is sampled by catalog id instead, and a wider real plan is not audited.
MAX_IDS = 1 << 20
# Ids checked against the catalog in one query.
CHECK_SIZE = 1 << 14
# A catalog draw lists the ids the search answered itself when there are
# at most this many, in at most LIST_MS of database time; otherwise it
# tries random ids for at most DRAW_CPU_SECONDS of the audit's CPU.
LIST_SIZE = 1 << 16
LIST_MS = 3000
DRAW_CPU_SECONDS = 0.5
MAX_ATTEMPTS = 3
LOCK = 0x6D716361
ID = Struct("<Q")


class Audit(NamedTuple):
    job_id: int
    group: str
    # The pass audited: a search kept live has one certificate per pass.
    pinned_ns: int | None
    # Its plan, engine build, translator and index salt, if it reuses.
    key: tuple[Any, ...] | None = None
    # The values of files that it may have gone by.
    learns: Sequence[str] = ()


def _count(segments: list[Any], ir: str) -> int:
    count, complete = indexbackend.call_ursadb(
        "canary count", lambda ursadb: ursadb.select_count(segments, ir, None)
    )
    if not complete:
        raise indexbackend.BackendError("Incomplete canary count")
    return count


def _selection(segments: list[Any], ir: str) -> bytes:
    ids, complete = indexbackend.call_ursadb(
        "canary select",
        lambda ursadb: ursadb.select_ids(segments, ir, None, with_bytes=False),
    )
    if not complete or len(ids) % ID.size:
        raise indexbackend.BackendError("Incomplete canary selection")
    return ids


def _at(ids: bytes, i: int) -> int:
    return ID.unpack_from(ids, i * ID.size)[0]


def _contains(ids: bytes, file_id: int) -> bool:
    if sys.byteorder == "little":
        # Search the packed buffer in place, without a key per probe.
        packed = memoryview(ids).cast("Q")
        i = bisect_left(packed, file_id)
        return i < len(packed) and packed[i] == file_id
    end = len(ids) // ID.size
    i = bisect_left(range(end), file_id, key=lambda i: _at(ids, i))
    return i < end and _at(ids, i) == file_id


def _difference(relaxed: bytes, real: bytes) -> Iterator[int]:
    # Both buffers are sorted and distinct. Keep them packed while walking.
    real_ids = ID.iter_unpack(real)
    seen = next(real_ids, None)
    for candidate in ID.iter_unpack(relaxed):
        while seen is not None and seen < candidate:
            seen = next(real_ids, None)
        if candidate != seen:
            yield candidate[0]


def _sample(ids: Iterator[int], rng: Random) -> list[int]:
    # Reservoir sampling keeps a uniform draw without storing the population.
    chosen: list[int] = []
    for i, file_id in enumerate(ids):
        if i < DRAW_SIZE:
            chosen.append(file_id)
        elif (slot := rng.randrange(i + 1)) < DRAW_SIZE:
            chosen[slot] = file_id
    rng.shuffle(chosen)
    return chosen


def _faults(
    real: bytes, relaxed: bytes | None, drawn: list[int], rng: Random
) -> list[str]:
    """Cheap checks that the draw is of excluded files, and that the
    relaxed plan keeps a sample of the real candidates."""
    faults = []
    if any(_contains(real, file_id) for file_id in drawn):
        faults.append("a drawn file is a candidate of the real plan")
    if relaxed is not None:
        count = len(real) // ID.size
        probes = rng.sample(range(count), min(DRAW_SIZE, count))
        if not all(_contains(relaxed, _at(real, i)) for i in probes):
            faults.append("the relaxed plan drops a real candidate")
    return faults


def _read(file: CatalogFile) -> tuple[bytes, str | None] | None:
    config = app_config.yarax
    limit = min(config.max_file_size or MAX_FILE_BYTES, MAX_FILE_BYTES)
    stored = file.source is not None
    if file.size is not None and file.size > limit:
        return None
    try:
        with yarax._open_read(file.path, stored) as (fd, info):
            if stored:
                if info.st_size > limit + (1 << 20):
                    return None
            elif file.raw_stamp != filerecord.stamp(info):
                return None
            data, _ = yarax.read_open(fd, info, max_size=limit, stored=stored)
    except yarax.ReadFailed:
        return None
    digest = None
    if file.source is not None:
        digest = sha256(data).hexdigest()
        if Path(file.path).name not in (
            samples.store_filename(digest, file.source),
            f"{digest}{samples.SUFFIX}",
        ):
            return None
    return data, digest


def _chunks(ids: Iterator[int], size: int) -> Iterator[list[int]]:
    while chunk := list(islice(ids, size)):
        yield chunk


def _draw(
    session: Session,
    segments: list[Any],
    ir: str,
    group: str,
    watermark: int,
    omitted: set[int],
    rng: Random,
    *,
    eligible: Callable[[list[int]], set[int]],
    listed: Callable[[int, int], list[int] | None] = lambda low, high: None,
    selected: bytes | None = None,
) -> tuple[str, list[int], bool]:
    """Excluded ids to audit, near misses if the relaxed plan is narrow
    enough to list, and whether the draw came up short: it ran out of
    budget before it found DRAW_SIZE ids or knew there were no more.
    Only `eligible` ids are drawn from: the files the search itself had
    to answer, not ones the ledger answered for it, so a search that
    reuses most of its scope still audits its own. `listed(low, high)`
    lists those ids between `low` and `high`, or gives None when there
    are more than LIST_SIZE or they take too long to list. `selected` has
    the ids the search did, when they are not all those of `ir`."""
    short = False
    if selected is None:
        if _count(segments, ir) > MAX_IDS:
            raise ValueError("the real plan is too wide to audit")
        selected = _selection(segments, ir)
    real = selected
    relaxed_ir = json.dumps(canaryplan.relax(json.loads(ir)))
    relaxed = None
    if (
        relaxed_ir != indexbackend.ALL
        and _count(segments, relaxed_ir) <= MAX_IDS
    ):
        relaxed = _selection(segments, relaxed_ir)
        excluded = (
            file_id
            for file_id in _difference(relaxed, real)
            if file_id <= watermark and file_id not in omitted
        )
        drawn = _sample(
            (
                file_id
                for chunk in _chunks(excluded, CHECK_SIZE)
                for file_id in sorted(eligible(chunk))
            ),
            rng,
        )
    else:
        # Too wide to list: draw catalog ids that the real plan leaves out.
        # They need not be near misses, so this draw is broader.
        low = session.exec(
            select(func.min(CatalogFile.id)).where(
                CatalogFile.agent_group == group
            )
        ).one()
        span = range(low or 1, watermark + 1)

        def left_out(ids: list[int]) -> list[int]:
            return [
                file_id
                for file_id in ids
                if file_id not in omitted and not _contains(real, file_id)
            ]

        # When the search answered few files itself, as a rerun that
        # reuses most of its scope does, list them all.
        own = listed(span.start, span.stop - 1) if span else []
        if own is not None:
            drawn = _sample(iter(left_out(own)), rng)
        else:
            drawn, short = _probe(span, left_out, eligible, rng)
    if faults := _faults(real, relaxed, drawn, rng):
        logging.critical("Unsound canary sample: %s", "; ".join(faults))
        raise ValueError("unsound canary sample: " + "; ".join(faults))
    return ("relaxed" if relaxed is not None else "catalog"), drawn, short


def _probe(
    span: range,
    left_out: Callable[[list[int]], list[int]],
    eligible: Callable[[list[int]], set[int]],
    rng: Random,
) -> tuple[list[int], bool]:
    """Random catalog ids, `left_out` and `eligible`, in rounds each twice
    as wide as the last (up to CHECK_SIZE), until DRAW_SIZE are found,
    the span is used up, MAX_IDS were tried or DRAW_CPU_SECONDS of CPU
    went by. Whether it came up short of DRAW_SIZE with ids left."""
    started = process_time()
    tried: set[int] = set()
    drawn: list[int] = []
    wanted = 8 * DRAW_SIZE
    while len(drawn) < DRAW_SIZE:
        if (
            len(tried) >= MAX_IDS
            or process_time() - started > DRAW_CPU_SECONDS
        ):
            return drawn, len(tried) < len(span)
        size = min(len(span), wanted, MAX_IDS - len(tried))
        fresh = [i for i in rng.sample(span, size) if i not in tried]
        if not fresh:
            break
        tried.update(fresh)
        excluded = left_out(fresh)
        found = set()
        for chunk in _chunks(iter(excluded), CHECK_SIZE):
            found |= eligible(chunk)
        drawn += [i for i in excluded if i in found][: DRAW_SIZE - len(drawn)]
        wanted = min(2 * wanted, CHECK_SIZE)
    return drawn, False


def _hunt(
    session: Session, job: Job, group: str, salt: int | None = None
) -> dict[str, Any]:
    certificate = job.certificate or {}
    audit = (certificate.get("canary") or {}).get(group)
    if audit is None:  # A pass restarted and rebuilt the certificate.
        return dict(status="unavailable", reason="certificate was rebuilt")
    generation_id = audit["generation_id"]
    gen = session.get(IndexGeneration, generation_id)
    binding = session.exec(
        select(JobAgent)
        .join(AgentGroup)
        .where(JobAgent.job_id == job.internal_id, AgentGroup.name == group)
    ).one_or_none()
    if (
        gen is None
        or gen.agent_group != group
        or binding is None
        or binding.generation_id != generation_id
        or binding.tail_watermark is None
    ):
        return dict(status="unavailable", reason="pinned generation is gone")
    assert job.internal_id is not None
    admitted = session.get(YaraxJob, job.internal_id)
    compiled = (
        session.get(YaraxRuleset, admitted.ruleset_id)
        if admitted is not None and admitted.ruleset_id is not None
        else None
    )
    if (
        compiled is None
        or compiled.engine_build_hash != yarax.engine_build_hash()
        or compiled.source_sha256 != yarax.source_sha256(job.raw_yara)
    ):
        return dict(
            status="unavailable",
            reason="admitted rule or engine build is unavailable",
        )

    assert binding.id is not None
    ledger = indexbackend.search_ledger(session, job, binding.id)
    # The files the pass left out itself, under the salt it selected with.
    to_scan = indexbackend.to_scan(job.pinned_ns, ledger, salt)

    def eligible(ids: list[int]) -> set[int]:
        # The files of the group still in the search's own scope.
        found = session.exec(
            select(CatalogFile.id).where(
                CatalogFile.agent_group == group,
                col(CatalogFile.id) == any_(literal(ids, ARRAY(BigInteger))),
                to_scan,
            )
        )
        return {file_id for file_id in found if file_id is not None}

    def listed(low: int, high: int) -> list[int] | None:
        # Those files by id, if few enough, cut off when they take long.
        try:
            with session.begin_nested() as attempt:
                indexbackend.set_statement_timeout(session, LIST_MS)
                found = session.exec(
                    select(CatalogFile.id)
                    .where(
                        CatalogFile.agent_group == group,
                        col(CatalogFile.id).between(low, high),
                        to_scan,
                    )
                    # Newest first: a rerun's own files are mostly new.
                    .order_by(col(CatalogFile.id).desc())
                    .limit(LIST_SIZE + 1)
                ).all()
                # Restore the outer transaction's statement timeout.
                attempt.rollback()
        except OperationalError:
            return None
        ids = [file_id for file_id in found if file_id is not None]
        return ids if len(ids) <= LIST_SIZE else None

    plan = indexbackend.resolve_ursadb_ir(job, admitted)
    asked, ir = learned.unwrap(plan)
    selected = None
    if asked is not None:
        _, selected, _ = indexbackend._selected(
            session, group, generation_id, plan, lambda: None
        )
        if selected is None:
            reason = "the values of files can't be looked up"
            return dict(status="unavailable", reason=reason)
    try:
        population, drawn, short = _draw(
            session,
            indexbackend.open_segments(
                indexbackend.parse_manifest(gen.manifest)
            ),
            ir,
            group,
            min(gen.watermark, binding.tail_watermark),
            set(gen.not_indexed),
            Random(f"{job.id}:{group}"),
            eligible=eligible,
            listed=listed,
            selected=selected,
        )
    except ValueError as exc:
        return dict(status="unavailable", reason=str(exc))
    files = {
        file.id: file
        for file in session.exec(
            select(CatalogFile).where(
                CatalogFile.agent_group == group,
                col(CatalogFile.id).in_(drawn),
                to_scan,
            )
        )
    }
    drawn = [file_id for file_id in drawn if file_id in files]
    report: dict[str, Any] = {
        # A short draw audited fewer files than it should have.
        "status": "partial" if short else "complete",
        "population": population,
        "sampled": len(drawn),
        "scanned": 0,
        "skipped": 0,
        "bytes_scanned": 0,
    }
    if short:
        report["reason"] = "the draw ran out of budget"
    if not drawn:
        return report
    options = yarax.Options.from_key(compiled.options)
    scanner = yarax.FileScanner(
        yarax.compile_rules(job.raw_yara, options, serialize=False).rules,
        options,
        timeout=app_config.yarax.scan_timeout,
        cap_limit=app_config.yarax.match_cap_limit,
    )
    for file_id in drawn:
        file = files[file_id]
        result = _read(file)
        if result is None:
            report["skipped"] += 1
            continue
        data, digest = result
        verdict = scanner.scan(
            data, yarax.externals_for(file.source or file.path, options)
        )
        report["bytes_scanned"] += len(data)
        if not verdict.is_verdict:
            report["skipped"] += 1
            continue
        report["scanned"] += 1
        if verdict.kind == yarax.MATCH:
            return dict(
                report,
                status="miss",
                miss=dict(
                    catalog_file_id=file_id,
                    sha256=digest or sha256(data).hexdigest(),
                    rule=verdict.rules[0],
                    rule_plan_hash=certificate["rule_plan_hash"],
                ),
            )
    return report


def _run(db: Database, audit: Audit) -> dict[str, Any]:
    # Filters can change the bytes, external names, or the population.
    if any(
        p.is_filter
        for p in load_plugins(parse_plugin_list(app_config.mquery.plugins))
    ):
        return dict(status="unavailable", reason="worker has file filters")
    with db.session() as session:
        job = session.get(Job, audit.job_id)
        if job is None:
            return dict(status="unavailable", reason="job is gone")
        salt = audit.key[3] if audit.key is not None else None
        return _hunt(session, job, audit.group, salt)


def _child(conn: Any, audit: Audit) -> None:
    try:
        os.nice(10)
        resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))
        memory = app_config.yarax.worker_memory
        if memory > 0:
            resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
        result = _run(Database(), audit)
        conn.send(dict(result, cpu_seconds=round(process_time(), 3)))
    except Exception as exc:
        logging.exception("Canary audit failed for job %s", audit.job_id)
        conn.send(dict(status="unavailable", reason=type(exc).__name__))
    finally:
        conn.close()


def _bounded(audit: Audit) -> dict[str, Any]:
    context = multiprocessing.get_context("spawn")
    recv, send = context.Pipe(duplex=False)
    child = context.Process(target=_child, args=(send, audit), daemon=True)
    with recv, send:
        child.start()
        send.close()
        try:
            if recv.poll(4 * CPU_SECONDS + 30):
                return recv.recv()
            return dict(status="unavailable", reason="wall budget exhausted")
        except EOFError:
            return dict(
                status="unavailable",
                reason="audit process exited or exhausted its CPU budget",
            )
        finally:
            if child.is_alive():
                child.kill()
            child.join()


def _of_group(group: str) -> Any:
    return col(JobAgent.agent_id).in_(
        select(AgentGroup.id).where(AgentGroup.name == group)
    )


def _claim(db: Database, group: str) -> tuple[Audit, int] | None:
    """Count an attempt at the group's pending audit with the fewest
    attempts, oldest first. Returns it and its attempt number."""
    with db.session() as session:
        pending = (
            select(JobAgent.id)
            .where(_of_group(group), col(JobAgent.canary_attempts).isnot(None))
            .order_by(col(JobAgent.canary_attempts), col(JobAgent.job_id))
            .limit(1)
            .scalar_subquery()
        )
        row = session.execute(
            update(JobAgent)
            .where(col(JobAgent.id) == pending)
            # Again: a restart may have cleared it since the subquery read.
            .where(col(JobAgent.canary_attempts).isnot(None))
            .values(canary_attempts=col(JobAgent.canary_attempts) + 1)
            .returning(col(JobAgent.job_id), col(JobAgent.canary_attempts))
        ).first()
        if row is None:
            return None
        # A restart waits for this row's lock: the pin is the claimed pass's.
        pinned_ns, certificate, learns = session.exec(
            select(Job.pinned_ns, Job.certificate, Job.learns).where(
                Job.internal_id == row[0]
            )
        ).one()
        # The plan's ledger, whether or not the search reused it, under
        # the salt the pass selected with (the running one before that
        # was recorded).
        entry = ((certificate or {}).get("canary") or {}).get(group)
        salt = INDEX_SALT
        if isinstance(entry, dict):
            salt = entry.get("index_salt", INDEX_SALT)
        admitted = session.get(YaraxJob, row[0])
        key = None
        if admitted and admitted.plan_hash and admitted.engine_build_hash:
            build = admitted.engine_build_hash
            key = (admitted.plan_hash, build, admitted.translator_key, salt)
        session.commit()
        return Audit(row[0], group, pinned_ns, key, learns or ()), row[1]


def _revoke(session: Session, audit: Audit) -> None:
    """No search that selects from now on reuses a range of the audited
    pass's ledger on the group, and none of it closes any more. When the
    pass `learns`, a wrong value may have misled any plan: the same goes
    for all of them."""
    session.execute(
        text("SELECT pg_advisory_xact_lock(:key)"),
        {"key": indexbackend.CLOSE_LOCK},
    )
    keys = {audit.key} if audit.key is not None else set()
    if audit.learns:
        plans = text(
            "SELECT DISTINCT plan_hash, engine_build_hash, translator_key,"
            " index_salt FROM huntrange WHERE agent_group = :group"
        )
        keys.update(map(tuple, session.execute(plans, {"group": audit.group})))
    for plan, build, translator, salt in keys:
        session.execute(
            insert(HuntRevocation).values(
                seq=indexbackend.last_place() + 1,
                plan_hash=plan,
                engine_build_hash=build,
                translator_key=translator,
                index_salt=salt,
                agent_group=audit.group,
                job_id=audit.job_id,
            )
        )


def _store(db: Database, audit: Audit, report: dict[str, Any]) -> None:
    miss = report.get("miss")
    with db.session() as session:
        job = session.get(Job, audit.job_id, with_for_update=True)
        public_id = job.id if job else audit.job_id
        if miss is not None:
            logging.critical(
                "Canary found a YARA match excluded by the index: job=%s group=%r %s",
                public_id,
                audit.group,
                miss,
            )
        elif report.get("status") == "unavailable":
            logging.warning(
                "Canary audit unavailable: job=%s group=%r: %s",
                public_id,
                audit.group,
                report.get("reason"),
            )
        # A later pass has a certificate and an audit of its own.
        if job is not None and job.pinned_ns == audit.pinned_ns:
            session.execute(
                update(JobAgent)
                .where(
                    col(JobAgent.job_id) == audit.job_id,
                    _of_group(audit.group),
                )
                .values(canary_attempts=None)
            )
            certificate = job.certificate or {}
            canary = dict(certificate.get("canary") or {})
            previous = canary.get(audit.group)
            # A lost database connection can release the advisory lock
            # before a child finishes. A late reply cannot erase a miss.
            if isinstance(previous, dict) and (
                previous.get("status") == "pending"
                or (miss is not None and previous.get("status") != "miss")
            ):
                canary[audit.group] = {**previous, **report}
                job.certificate = dict(certificate, canary=canary)
            session.flush()
        # Last, as a certificate takes it: the search's rows are locked
        # before the closing order, which is held only until the commit.
        if miss is not None:
            learned.distrust(session, audit.learns, miss["catalog_file_id"])
            _revoke(session, audit)
        session.commit()


def _tick(db: Database, group: str) -> None:
    # One daemon per group may audit. Do not hold a transaction while it scans.
    with db.engine.connect() as lock:
        params = dict(key=LOCK, group=group)
        if not lock.execute(
            text("SELECT pg_try_advisory_lock(:key, hashtext(:group))"), params
        ).scalar():
            return
        lock.commit()
        try:
            if (claimed := _claim(db, group)) is None:
                return
            audit, attempts = claimed
            # An audit that keeps failing before it reports is given up.
            if attempts > MAX_ATTEMPTS:
                report = dict(
                    status="unavailable",
                    reason=f"failed {MAX_ATTEMPTS} times without a report",
                )
            else:
                report = _bounded(audit)
            _store(db, audit, report)
        finally:
            lock.execute(
                text("SELECT pg_advisory_unlock(:key, hashtext(:group))"),
                params,
            )


def serve(db: Database, group: str, stop: Event) -> None:
    while not stop.is_set():
        try:
            _tick(db, group)
        except Exception:
            logging.exception("Canary watchdog failed")
        stop.wait(10)
