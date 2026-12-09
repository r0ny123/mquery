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
from threading import Event
from time import process_time
from typing import Any, Callable, Iterator, NamedTuple

from sqlalchemy import BigInteger, any_, func, literal, text, update
from sqlalchemy.dialects.postgresql import ARRAY
from sqlmodel import Session, col, select

from .config import app_config
from .db import Database
from .lib import canaryplan, filerecord, indexbackend, samples, yarax
from .models.agentgroup import AgentGroup
from .models.generation import CatalogFile, IndexGeneration
from .models.job import Job
from .models.jobagent import JobAgent
from .models.yarax import YaraxJob, YaraxRuleset
from .plugins import load_plugins, parse_plugin_list


CPU_SECONDS = 10
DRAW_SIZE = 32
MAX_FILE_BYTES = 16 << 20
# Packed ids one plan may read from the index (8 MiB). A wider relaxed plan
# is sampled by catalog id instead, and a wider real plan is not audited.
MAX_IDS = 1 << 20
# Ids checked against the catalog in one query.
CHECK_SIZE = 1 << 14
MAX_ATTEMPTS = 3
LOCK = 0x6D716361
ID = Struct("<Q")


class Audit(NamedTuple):
    job_id: int
    group: str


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


def _segments(session: Session, gen: IndexGeneration) -> list[Any]:
    # Hunts and the scrub verify segments. The canary never rehashes them.
    return indexbackend.open_segments(
        indexbackend.parse_manifest(gen.manifest),
        session.get_bind(),
        read=False,
    )


def _read(file: CatalogFile) -> tuple[bytes, str | None] | None:
    config = app_config.yarax
    limit = min(config.max_file_size or MAX_FILE_BYTES, MAX_FILE_BYTES)
    stored = file.source is not None
    if file.size is not None and file.size > limit:
        return None
    try:
        with yarax._open_read(file.path) as (fd, info):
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
) -> tuple[str, list[int]]:
    """Excluded ids to audit, near misses if the relaxed plan is narrow
    enough to list. Only `eligible` ids are drawn from: the files the
    search itself had to answer, not ones the ledger answered for it, so
    a search that reuses most of its scope still audits its own."""
    if _count(segments, ir) > MAX_IDS:
        raise ValueError("the real plan is too wide to audit")
    real = _selection(segments, ir)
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
        # Too wide to list: draw catalog ids that the real plan leaves out,
        # in random rounds, each twice as wide as the last, until enough
        # are eligible or MAX_IDS were tried. They need not be near
        # misses, so this draw is broader.
        low = session.exec(
            select(func.min(CatalogFile.id)).where(
                CatalogFile.agent_group == group
            )
        ).one()
        span = range(low or 1, watermark + 1)
        tried: set[int] = set()
        drawn = []
        wanted = 8 * DRAW_SIZE
        while len(drawn) < DRAW_SIZE and len(tried) < MAX_IDS:
            size = min(len(span), wanted, MAX_IDS - len(tried))
            fresh = [i for i in rng.sample(span, size) if i not in tried]
            if not fresh:
                break
            tried.update(fresh)
            excluded = [
                file_id
                for file_id in fresh
                if file_id not in omitted and not _contains(real, file_id)
            ]
            found = set()
            for chunk in _chunks(iter(excluded), CHECK_SIZE):
                found |= eligible(chunk)
            drawn += [i for i in excluded if i in found][
                : DRAW_SIZE - len(drawn)
            ]
            wanted *= 2
    if faults := _faults(real, relaxed, drawn, rng):
        logging.critical("Unsound canary sample: %s", "; ".join(faults))
        raise ValueError("unsound canary sample: " + "; ".join(faults))
    return ("relaxed" if relaxed is not None else "catalog"), drawn


def _hunt(session: Session, job: Job, group: str) -> dict[str, Any]:
    certificate = job.certificate or {}
    generation_id = certificate["canary"][group]["generation_id"]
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
    to_scan = indexbackend.to_scan(job.pinned_ns, ledger)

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

    try:
        population, drawn = _draw(
            session,
            _segments(session, gen),
            indexbackend.resolve_ursadb_ir(job, admitted),
            group,
            min(gen.watermark, binding.tail_watermark),
            set(gen.not_indexed),
            Random(f"{job.id}:{group}"),
            eligible=eligible,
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
        "status": "complete",
        "population": population,
        "sampled": len(drawn),
        "scanned": 0,
        "skipped": 0,
        "bytes_scanned": 0,
    }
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
        return _hunt(session, job, audit.group)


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


def _claim(db: Database, group: str) -> tuple[int, int] | None:
    """Count an attempt at the group's pending audit with the fewest
    attempts, oldest first. Returns its job and attempt number."""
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
            .values(canary_attempts=col(JobAgent.canary_attempts) + 1)
            .returning(col(JobAgent.job_id), col(JobAgent.canary_attempts))
        ).first()
        session.commit()
        return (row[0], row[1]) if row else None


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
        session.execute(
            update(JobAgent)
            .where(
                col(JobAgent.job_id) == audit.job_id, _of_group(audit.group)
            )
            .values(canary_attempts=None)
        )
        certificate = (job.certificate if job else None) or {}
        canary = dict(certificate.get("canary") or {})
        previous = canary.get(audit.group)
        # A lost database connection can release the advisory lock before
        # a child finishes. A late reply cannot erase a miss.
        if (
            job is not None
            and isinstance(previous, dict)
            and (
                previous.get("status") == "pending"
                or (miss is not None and previous.get("status") != "miss")
            )
        ):
            canary[audit.group] = {**previous, **report}
            job.certificate = dict(certificate, canary=canary)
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
            job_id, attempts = claimed
            audit = Audit(job_id, group)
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
