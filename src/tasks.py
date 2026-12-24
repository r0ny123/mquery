import os
from collections import Counter
from typing import Any, Callable, Dict, List, Optional, Tuple
from time import monotonic_ns
import logging
from contextlib import contextmanager
from sqlalchemy.exc import DBAPIError, NoResultFound

from .db import (
    BATCH_SIZE,
    STREAM_LONG_FILES,
    FILTERED,
    Claim,
    Database,
    JobId,
    PermanentSearchError,
    lease_seconds,
    manifest_digest,
)
from .jobqueue import StepTimeout
from .config import app_config
from .plugins import PluginManager
from .models.job import Job
from .models.jobdataset import SELECT_PART
from .models.match import Match
from .lib import filerecord, indexbackend, learned, samples, yarax
from .lib.paths import fs_path
from .metadata import CandidateChanged, Metadata, changed_since
from . import jobqueue, lanes, livehunt, reuse, scanworker, sweep


def job_pin(job: Job) -> int:
    """When the job's datasets were pinned, in nanoseconds. 0 for
    livehunt, which scans catalog files as they are."""
    if job.pinned_ns is not None:
        return job.pinned_ns
    return job.submitted * 10**9


def check_not_changed(info: os.stat_result, pin: int, orig_name: str) -> None:
    """The index describes a file as it was when it was indexed, before
    the search was pinned. One written, replaced or moved into place
    after that is not the candidate the index meant, whatever a scan of it
    says.

    ctime is what tells: every write moves it, and so does setting the
    mtime, and it cannot be set back. The mtime is whatever the file's
    owner says. An archive can unpack a file with a date in the future,
    and that is no change. So mtime only counts where it could be a real
    time of writing, which is never after ctime."""
    if changed_since(info.st_ctime_ns, pin) or (
        info.st_mtime_ns <= info.st_ctime_ns
        and changed_since(info.st_mtime_ns, pin)
    ):
        raise CandidateChanged(
            f"{orig_name!r} was changed after the search was submitted"
        )


def file_state(info: os.stat_result) -> tuple[int, int, int]:
    return info.st_size, info.st_mtime_ns, info.st_ctime_ns


def check_stamp(
    info: os.stat_result,
    pin: int,
    orig_name: str,
    raw_stamp: Optional[str] = None,
) -> None:
    """Verify that a candidate still matches the bytes the search was
    pinned to: a raw file's registered stamp when known, else the pin
    time."""
    if raw_stamp is not None and filerecord.stamp(info) == raw_stamp:
        return
    if pin:
        check_not_changed(info, pin, orig_name)


@contextmanager
def opened_once(path: str, stored: bool = False):
    """Open a file once, so that the checks, the scan and the hash all
    look at the same bytes even if the path is pointed at something else
    meanwhile. A stored sample opens as samples.open_stored has it."""
    fd = (
        samples.open_stored(path)
        if stored
        else os.open(fs_path(path), os.O_RDONLY)
    )
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def open_candidate(
    pin: int,
    name: str,
    path: str,
    raw_stamp: Optional[str] = None,
    stored: bool = False,
):
    """Open a candidate the filters resolved to `path`. Gives (path, fd,
    fstat of fd). Raises CandidateChanged when the file is not what the
    search was pinned to (at `pin`, see job_pin), or changes while the
    caller reads it."""
    raw_name = fs_path(name)
    if path != name and os.path.exists(raw_name):
        # A plugin made the file to scan out of this one.
        check_stamp(os.stat(raw_name), pin, name, raw_stamp)
    with opened_once(path, stored) as fd:
        before = os.fstat(fd)
        if path == name:
            check_stamp(before, pin, name, raw_stamp)
        yield path, fd, before
        if file_state(os.fstat(fd)) != file_state(before):
            raise CandidateChanged(f"{name!r} changed while it was scanned")


class Agent:
    def __init__(self, group_id: str, db: Optional[Database] = None) -> None:
        """Creates a new agent instance. Every agents belongs to some group
        (identified by the group_id). There may be multiple agent workers in a
        single group, but they must all work on the same ursadb index.
        Reads plugins from the global config.
        """
        self.group_id = group_id
        self.db = db if db is not None else Database()
        self.plugins = PluginManager(app_config.mquery.plugins, self.db)

    def register(self) -> None:
        """Register the agent in the database. Should happen when starting
        the worker process.
        """
        plugins_spec = {
            plugin_class.get_name(): plugin_class.config_fields
            for plugin_class in self.plugins.plugin_classes
        }
        self.db.register_active_agent(
            self.group_id,
            plugins_spec,
            [
                active_plugin.get_name()
                for active_plugin in self.plugins.active_plugins
            ],
        )

    def make_match(
        self,
        job: JobId,
        orig_name: str,
        path: str,
        matches: List[str],
        context: Dict[str, Dict[str, Dict[str, str]]],
        sha256: str,
        catalog_file_id: Optional[int] = None,
        file_type: str = "",
    ) -> Match:
        """Collect the match and its metadata for the batch acknowledgement."""
        meta = match_metadata(
            self.plugins, job, orig_name, path, sha256, file_type
        )
        return Match(  # type: ignore
            file=orig_name,
            meta=meta,
            matches=matches,
            context=context,
            catalog_file_id=catalog_file_id,
        )

    def records(
        self, job: Job, files: List[str]
    ) -> Dict[str, scanworker.Found]:
        """The file records the job's rules can be answered from, by
        name. Empty unless file records are on and every rule needs
        nothing else."""
        if not (
            app_config.yarax.file_records
            and filerecord.usable()
            and filerecord.eligible(job.raw_yara)
        ):
            return {}
        try:
            rows = self.db.file_records(files, yarax.engine_version())
        except StepTimeout:
            raise
        except Exception:
            logging.exception("Could not load the YARA-X file records")
            return {}
        return {name: scanworker.Found(*row) for name, row in rows.items()}

    def execute_yara(
        self,
        job: Job,
        files: List[str],
        next_file: Callable[[], None],
        tail_watermark: Optional[int] = None,
        ids: Optional[List[int]] = None,
        known: Optional[Tuple[Dict[str, str], Dict[str, str]]] = None,
    ) -> scanworker.ScanResults:
        """Scan a batch of a search with YARA-X: an outcome for each file,
        or for the first ones of a slow batch whose `ids` can go to other
        workers (see scanworker.run)."""
        stored, stamps = known or self.db.sources_and_stamps(
            files, self.group_id, tail_watermark, ids
        )
        # Not for a big batch: its files are small, or many.
        digests = self.db.digests(files) if len(files) <= BATCH_SIZE else None
        wanted = () if self.plugins.changes_bytes else job.learns or ()
        return scanworker.run(
            scanworker.ScanJob(
                job.id,
                job.raw_yara,
                job_pin(job),
                stored,
                stamps,
                digests,
                SHARE_AFTER if ids else float("inf"),
                learned.told_as(wanted),
            ),
            files,
            self.records(job, files),
            next_file,
        )


def match_metadata(
    plugins: PluginManager,
    job: JobId,
    orig_name: str,
    path: str,
    sha256: str,
    file_type: str = "",
) -> Metadata:
    """The metadata of a match, from the extractor plugins. `sha256` is
    the hash of the bytes that were scanned, `file_type` their type."""
    # Initialise default values in the metadata.
    metadata: Metadata = {
        "job": job,
        "path": path,
        "sha256": {"display_text": sha256, "hidden": True},
    }
    if file_type:
        metadata["file_type"] = {"display_text": file_type, "hidden": True}
    # Run all the plugins in configured order.
    for plugin in plugins.active_plugins:
        if not plugin.is_extractor:
            continue

        extracted_meta = plugin.run(orig_name, metadata)
        metadata.update(extracted_meta)

    # Remove unnecessary keys from the metadata.
    del metadata["job"]
    del metadata["path"]
    return metadata


def _removed(db: Database, job_id: str) -> bool:
    try:
        db.get_job(job_id)
    except NoResultFound:
        return True
    return False


@contextmanager
def search_step(db: Database, group: str, claim: Claim):
    """Run a leased step: check that this worker may run it, and turn
    any failure into the end of the attempt (for the lease's holder
    only, see Database.fail_attempt)."""
    job_id, token = claim.job.id, claim.token
    try:
        agent = Agent(group, db)
        active = {plugin.get_name() for plugin in agent.plugins.active_plugins}
        configured = {
            plugin.get_name() for plugin in agent.plugins.plugin_classes
        }
        missing = (set(claim.job.required_plugins) | configured) - active
        if missing:
            raise RuntimeError(
                f"Worker plugins unavailable: {', '.join(sorted(missing))}"
            )
        agent.plugins.pin(job_pin(claim.job) or None)
        yield agent
    except scanworker.LeaseLost:
        logging.info("Search %s step %s: no longer wanted", job_id, token)
    except Exception as exc:
        if isinstance(exc, DBAPIError):
            # The step may be on record or not. Either way the attempt goes
            # on: if it is not, its lease runs out and the step goes back
            # to the queue for another try.
            logging.exception(
                "Search %s step %s: database error", job_id, token
            )
            raise
        if _removed(db, job_id):  # By a rule check, for one.
            logging.info(
                "Search %s step %s: it is gone (%s)", job_id, token, exc
            )
            return
        logging.exception("Search %s step %s failed", job_id, token)
        try:
            db.fail_attempt(
                job_id,
                token,
                str(exc),
                retryable=not isinstance(
                    exc,
                    (PermanentSearchError, CandidateChanged),
                ),
                scan_error=isinstance(
                    exc,
                    (
                        scanworker.ScanError,
                        CandidateChanged,
                        StepTimeout,
                    ),
                ),
            )
        except Exception:
            # The lease stays until it runs out, and then the reaper
            # queues the step again.
            logging.exception("Could not record the failure of %s", token)
        raise


# Seconds between looks at whether a search is still wanted, at most.
BEAT = 3.0
# A batch that takes longer shares the files it has not reached, and one
# on a file that takes longer makes way for other searches.
SHARE_AFTER = 5.0

# Candidates a select queues at a time: enough that the first ones tell a
# long select from others.
POP_SIZE = STREAM_LONG_FILES


def scan_batch(agent: Agent, claim: Claim, renew: Callable[..., None]) -> None:
    """Scan and acknowledge one queued batch."""
    if claim.livehunt_version is not None:
        livehunt.scan_batch(agent, claim, renew)
        return
    files = claim.files
    if claim.part == SELECT_PART or files is None:
        raise RuntimeError("Scan step has no queued candidates")
    listed = files if claim.known is None else map(str, claim.ids or [])
    if len(files) != claim.count or (
        manifest_digest(listed) != claim.manifest_sha256
    ):
        raise RuntimeError("Batch names differ from the queued ones")
    if claim.job.shared_sweep:
        sweep.scan_batch(agent, claim, renew)
        return
    job = claim.job
    # Each file gets the time it can take, as in the sweep. The lease came
    # with the time of two.
    budget = app_config.yarax.hard_timeout + claim.timeout
    keep = agent.db.deadline_keeper(claim.token, 2 * budget, renew)

    started = monotonic_ns()
    kept = reuse.earlier(agent, claim, files)
    results = scanworker.ScanResults()
    results.exact = True
    if left := [name for name in files if name not in kept]:
        results = agent.execute_yara(
            job,
            left,
            lambda: keep(budget),
            claim.tail_watermark,
            claim.ids or None,
            claim.known,
        )
    if kept:
        kept |= {name: (found, meta) for name, found, meta in results}
        results[:] = [(name, *kept[name]) for name in files if name in kept]
    scan_ns = monotonic_ns() - started
    if results.crowded and not results:
        agent.db.give_back(job.id, claim.token)
        return
    ids, rest = claim.ids or [], []
    if ids and 0 < len(results) < len(files):
        done = {name for name, _, _ in results}
        rest = [
            id for name, id in zip(files, ids, strict=True) if name not in done
        ]
        ids = [id for name, id in zip(files, ids, strict=True) if name in done]
        files = [name for name in files if name in done]
    complete = [name for name, _, _ in results] == files
    ids = ids if complete and ids else [None] * len(results)
    matches = []
    exceptions: List[List[Any]] = []
    outcomes: Counter[str] = Counter()
    filtered = errored = timeouts = scanned_bytes = read_bytes = 0
    for cid, (name, outcome, meta) in zip(ids, results, strict=True):
        outcomes[outcome.kind if outcome else FILTERED] += 1
        read_bytes += outcome.disk if outcome else 0
        if outcome is None:
            filtered += 1
            exceptions.append([name, FILTERED, cid])
        elif not outcome.is_verdict:
            errored += 1
            timeouts += outcome.kind == yarax.TIMEOUT
            exceptions.append(
                [name, f"{outcome.kind}:{outcome.reason}"[:200], cid]
            )
        else:
            scanned_bytes += max(0, outcome.size)
            if outcome.kind == yarax.MATCH:
                matches.append(
                    Match(  # type: ignore
                        file=name,
                        meta=meta or {},
                        matches=list(outcome.rules),
                        context=outcome.context or {},
                        catalog_file_id=cid,
                    )
                )
    agent.db.acknowledge_batch(
        job.id,
        claim.token,
        matches,
        filtered,
        exceptions,
        scanned_bytes,
        errored=errored,
        timeouts=timeouts,
        scan_cpu_ns=results.cpu_ns,
        scan_ns=scan_ns,
        read_bytes=read_bytes,
        outcome_counts={str(job.internal_id): dict(outcomes)}
        if complete
        else None,
        exact=results.exact,
        rest=rest,
        vouched=complete
        and (lambda session: not job.reuse_key or reuse.vouches(session, job)),
    )
    agent.db.save_digests(results.hashed)
    agent.db.save_told(claim, results.told)


def run_claim(
    db: Database, group: str, claim: Claim, last_lane: int = lanes.LAST_LANE
) -> None:
    """Run a step this worker has leased, keeping the lease alive while
    it runs and stopping it at its timeout."""
    interval = max(0.5, min(BEAT, lease_seconds() / 3))
    beat = jobqueue.Heartbeat(lambda: db.heartbeat(claim.token), interval)

    def crowded() -> bool:
        job = claim.job
        if not claim.ids or job.shared_sweep or job.livehunt:
            return False
        try:
            return db.crowded(job.id, claim.token, last_lane)
        except DBAPIError:
            logging.exception("Could not look for searches that wait")
            return False

    slow = claim.lane == lanes.LAST_LANE  # Known from an earlier batch.
    patience = min(1.0, SHARE_AFTER) if slow else SHARE_AFTER
    scanworker.watch(beat.lost, crowded, patience)
    with beat:
        with jobqueue.time_limit(claim.timeout) as renew:
            with search_step(db, group, claim) as agent:
                if claim.part == SELECT_PART:
                    indexbackend.select_dataset(agent, claim, renew, POP_SIZE)
                else:
                    scan_batch(agent, claim, renew)


def work_once(
    db: Database, group: str, last_lane: int = lanes.LAST_LANE
) -> bool:
    """Lease and run one step. False when there was nothing to do.
    `last_lane`: the last lane to take steps from."""
    claim = db.lease(group, last_lane)
    if claim is None:
        return False
    try:
        run_claim(db, group, claim, last_lane)
    except Exception:
        logging.exception("Search step %s failed", claim.token)
    return True


def serve(group: str, last_lane: int = lanes.LAST_LANE) -> None:
    """Body of a worker process: take steps of the group's searches from
    the queue, one at a time. A worker with `last_lane` takes only steps
    of that lane and the ones before."""
    db = Database()
    scanworker.start()
    jobqueue.serve(db.engine, lambda: work_once(db, group, last_lane))
