import os
from typing import Callable, Dict, List, Optional
from time import monotonic, sleep
import logging
from contextlib import contextmanager
from sqlalchemy.engine import Row
from sqlalchemy.exc import DBAPIError

from .db import (
    BATCH_SIZE,
    Claim,
    Database,
    JobId,
    PermanentSearchError,
    lease_seconds,
    manifest_digest,
)
from .jobqueue import StepTimeout
from .util import make_sha256_tag
from .config import app_config
from .plugins import PluginManager
from .models.job import Job
from .models.jobdataset import SELECT_PART
from .models.match import Match
from .lib import filerecord, yarax
from .lib.ursadb import QuarantinedDatasetsError, UrsaDb
from .metadata import CandidateChanged, Metadata, changed_since
from . import admission, jobqueue, lanes, sweep


class ScanError(RuntimeError):
    pass


class NoVerdictError(PermanentSearchError):
    """YARA-X can't give a verdict on a file (it is over the size limit,
    say, or the engine refuses the rule). Scanning again would end the
    same."""


def scan(engine: sweep.Engine, handle: str, name: str) -> yarax.Outcome:
    """YARA-X's outcome for the open file `handle`, indexed as `name`."""
    try:
        data = yarax.read_file(handle, app_config.yarax.max_file_size)
    except yarax.ReadFailed as failed:
        return failed.outcome
    externals = yarax.externals_for(name, admission.options())
    (outcome,) = engine.scan(data, externals).values()
    return outcome


def replay(
    engine: sweep.Engine, found: Row, name: str, handle: str
) -> Optional[yarax.Outcome]:
    """YARA-X's outcome for a file from its record, or None when there
    is no record to trust or it gave no verdict: the file is then read
    as usual."""
    try:
        # Same file, same version, as far as fstat can tell. Records assume
        # write-once samples: a write through a shared mapping keeps the
        # stamp, and is not caught here.
        if found.stamp != filerecord.current_stamp(handle):
            return None
        record = filerecord.unpack(found.sha256, found.size, found.record)
        limit = app_config.yarax.max_file_size
        if limit and record.size > limit:
            return None
        externals = yarax.externals_for(name, admission.options())
        (outcome,) = engine.scan(
            filerecord.replica(record), externals, record.outputs
        ).values()
    except (StepTimeout, sweep.EngineError):
        raise
    except Exception:
        logging.exception("Unusable YARA-X record for %s", name)
        return None
    return outcome if outcome.is_verdict else None


def job_pin(job: Job) -> int:
    """When the job's datasets were pinned, in nanoseconds."""
    if job.pinned_ns is not None:
        return job.pinned_ns
    return job.submitted * 10**9


def check_not_changed(info: os.stat_result, job: Job, orig_name: str) -> None:
    """The index describes a file as it was when it was indexed, before
    the search was pinned. One written, replaced or moved into place
    after that is not the candidate ursadb meant, whatever a scan of it
    says.

    ctime is what tells: every write moves it, and so does setting the
    mtime, and it cannot be set back. The mtime is whatever the file's
    owner says. An archive can unpack a file with a date in the future,
    and that is no change. So mtime only counts where it could be a real
    time of writing, which is never after ctime."""
    pin = job_pin(job)
    if changed_since(info.st_ctime_ns, pin) or (
        info.st_mtime_ns <= info.st_ctime_ns
        and changed_since(info.st_mtime_ns, pin)
    ):
        raise CandidateChanged(
            f"{orig_name!r} was changed after the search was submitted"
        )


def file_state(info: os.stat_result) -> tuple[int, int, int]:
    return info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def opened_once(path: str):
    """Open a file and give a name for that very open file, so that the
    checks, the scan and the read for the match context all look at the
    same bytes even if the path is pointed at something else meanwhile."""
    fd = os.open(path, os.O_RDONLY)
    try:
        handle = f"/proc/self/fd/{fd}"
        yield fd, handle if os.path.exists(handle) else path
    finally:
        os.close(fd)


@contextmanager
def candidate(plugins: PluginManager, job: Job, name: str):
    """Fetch a candidate through the filter plugins and open it once.
    Gives (path, handle, size), or None when a plugin left the file out.
    Raises CandidateChanged when the file is not what the search was
    pinned to, or changes while the caller reads it."""
    path = plugins.filter(name)
    if path is None:
        yield None
        return
    if path != name and os.path.exists(name):
        # A plugin made the file to scan out of this one.
        check_not_changed(os.stat(name), job, name)
    with opened_once(path) as (fd, handle):
        before = os.fstat(fd)
        if path == name:
            check_not_changed(before, job, name)
        yield path, handle, before.st_size
        if file_state(os.fstat(fd)) != file_state(before):
            raise CandidateChanged(f"{name!r} changed while it was scanned")


class Agent:
    def __init__(self, group_id: str, db: Optional[Database] = None) -> None:
        """Creates a new agent instance. Every agents belongs to some group
        (identified by the group_id). There may be multiple agent workers in a
        single group, but they must all work on the same ursadb instance.
        Reads connection parameters and plugins from the global config.
        """
        self.group_id = group_id
        self.ursa_url = app_config.mquery.backend
        self.db = db if db is not None else Database()
        self.ursa = UrsaDb(self.ursa_url)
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
            self.ursa_url,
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
        handle: Optional[str] = None,
    ) -> Match:
        """Collect the match and its metadata for the batch acknowledgement.
        `handle` names the open file that was scanned, when it is not
        simply `path`."""

        # Initialise default values in the metadata.
        metadata: Metadata = {
            "job": job,
            "path": path,
            "sha256": make_sha256_tag(handle or path),
        }
        # Run all the plugins in configured order.
        for plugin in self.plugins.active_plugins:
            if not plugin.is_extractor:
                continue

            extracted_meta = plugin.run(orig_name, metadata)
            metadata.update(extracted_meta)

        # Remove unnecessary keys from the metadata.
        del metadata["job"]
        del metadata["path"]

        return Match(
            file=orig_name, meta=metadata, matches=matches, context=context
        )

    def records(self, job: Job, files: List[str]) -> Dict[str, Row]:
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
            return self.db.file_records(files, yarax.engine_version())
        except StepTimeout:
            raise
        except Exception:
            logging.exception("Could not load the YARA-X file records")
            return {}

    def execute_yara(
        self, job: Job, files: List[str]
    ) -> tuple[List[Match], List[str], int]:
        """Scan a batch with YARA-X. Returns its matches, the files a
        filter excluded and the bytes scanned, or raises: a batch has an
        outcome for every file or it has none."""
        engine = sweep.engine(
            job,
            [sweep.Member(job.internal_id, job.id, job.raw_yara)],  # type: ignore
        )
        records = self.records(job, files)
        matches = []
        filtered = []
        scanned_bytes = 0
        try:
            for orig_name in files:
                try:
                    with candidate(self.plugins, job, orig_name) as opened:
                        if opened is None:
                            filtered.append(orig_name)
                            continue
                        path, handle, size = opened
                        found = records.get(orig_name)
                        outcome = (
                            found and replay(engine, found, orig_name, handle)
                        ) or scan(engine, handle, orig_name)
                        if outcome.kind == yarax.INCOMPLETE or (
                            outcome.reason.startswith("rule_rejected")
                        ):
                            raise NoVerdictError(
                                f"No verdict for {orig_name!r}: "
                                f"{outcome.reason}"
                            )
                        if not outcome.is_verdict:
                            raise ScanError(
                                f"Could not scan {orig_name!r}: "
                                f"{outcome.kind} ({outcome.reason})"
                            )
                        scanned_bytes += size
                        if outcome.kind == yarax.MATCH:
                            matches.append(
                                self.make_match(
                                    job.id,
                                    orig_name,
                                    path,
                                    list(outcome.rules),
                                    outcome.context or {},
                                    handle,
                                )
                            )
                except (
                    StepTimeout,
                    PermanentSearchError,
                    CandidateChanged,
                    ScanError,
                ):
                    raise
                except Exception as exc:
                    raise ScanError(
                        f"Could not scan {orig_name!r}: {exc}"
                    ) from exc
        finally:
            self.plugins.cleanup()

        return matches, filtered, scanned_bytes


@contextmanager
def search_step(db: Database, group: str, claim: Claim):
    """Run a leased step: check that this worker may run it, and turn
    any failure into the end of the attempt (for the lease's holder
    only, see Database.fail_attempt)."""
    job_id, token = claim.job.id, claim.token
    try:
        agent = Agent(group, db)
        if agent.ursa_url != claim.endpoint:
            raise RuntimeError(
                f"Worker group {group} no longer uses its pinned ursadb endpoint"
            )
        active = {plugin.get_name() for plugin in agent.plugins.active_plugins}
        configured = {
            plugin.get_name() for plugin in agent.plugins.plugin_classes
        }
        missing = (set(claim.job.required_plugins) | configured) - active
        if missing:
            raise RuntimeError(
                f"Worker plugins unavailable: {', '.join(sorted(missing))}"
            )
        agent.plugins.pin(job_pin(claim.job))
        yield agent
    except Exception as exc:
        if isinstance(exc, DBAPIError):
            # The step may be on record or not. Either way the attempt goes
            # on: if it is not, its lease runs out and the step goes back
            # to the queue for another try.
            logging.exception(
                "Search %s step %s: database error", job_id, token
            )
            raise
        logging.exception("Search %s step %s failed", job_id, token)
        try:
            db.fail_attempt(
                job_id,
                token,
                str(exc),
                retryable=not isinstance(
                    exc,
                    (
                        PermanentSearchError,
                        CandidateChanged,
                        QuarantinedDatasetsError,
                    ),
                ),
                scan_error=isinstance(
                    exc,
                    (
                        ScanError,
                        NoVerdictError,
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


# How long a select keeps asking for its iterator when ursadb says it is
# locked, sends and waits included.
POP_BUDGET_SECONDS = 60
# Candidates a select reads from its iterator at a time.
POP_SIZE = 20 * BATCH_SIZE


def pop_batch(agent: Agent, iterator: str, count: int):
    """Pop `count` names. ursadb refuses the iterator's lock while
    someone else is popping, before it does anything, so asking again is
    safe. Any other failure leaves the iterator in an unknown place and
    ends the attempt."""
    deadline = monotonic() + POP_BUDGET_SECONDS
    refusals = 0
    while True:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise RuntimeError("ursadb iterator stayed locked")
        pop = agent.ursa.pop(iterator, count, timeout_ms=int(remaining * 1000))
        if not pop.was_locked:
            return pop
        refusals += 1
        pause = min(0.05 * 2**refusals, 0.5, deadline - monotonic())
        if pause > 0:
            sleep(pause)


def select_dataset(
    agent: Agent, claim: Claim, renew: Callable[[], None]
) -> None:
    """Select a pinned dataset, read its iterator to the end into batch
    rows, and queue them. The iterator is done with before the step is,
    so no batch depends on ursadb keeping it.

    Every chunk written renews the step's timeout (`renew`, and the
    deadline in the database), so a long candidate list needs each
    chunk, not the whole list, to come within the timeout."""
    job = claim.job
    if claim.part != SELECT_PART or job.ursadb_query is None:
        raise RuntimeError("Not a dataset select")

    # Eligibility was decided at admission. Live tags cannot change it.
    # A quarantine flag raises from here.
    result = agent.ursa.query(job.ursadb_query, dataset=claim.dataset_id)
    if "error" in result:
        reason = result["error"]
        if "Invalid dataset specified in query" in reason:
            reason = f"Pinned dataset {claim.dataset_id} missing or compacted: {reason}"
        raise RuntimeError(reason)

    iterator, expected = result["iterator"], result["file_count"]
    position = 0
    while position < expected:
        count = min(POP_SIZE, expected - position)
        pop = pop_batch(agent, iterator, count)
        if pop.total_files != expected:
            raise RuntimeError("ursadb pop changed the candidate total")
        if pop.iterator_pos != position + count:
            raise RuntimeError("Overlapping ursadb cursor ranges")
        if not agent.db.stage_batches(
            job.id, claim.token, expected, position, pop.files
        ):
            return
        renew()
        position += count
    agent.db.record_select(job.id, claim.token, expected)


def scan_batch(agent: Agent, claim: Claim, renew: Callable[..., None]) -> None:
    """Scan and acknowledge one queued batch."""
    files = claim.files
    if claim.part == SELECT_PART or files is None:
        raise RuntimeError("Scan step has no queued candidates")
    if len(files) != claim.count or (
        manifest_digest(files) != claim.manifest_sha256
    ):
        raise RuntimeError("Batch names differ from the queued ones")
    if claim.job.shared_sweep:
        sweep.scan_batch(agent, claim, renew)
        return
    matches, filtered, scanned_bytes = agent.execute_yara(claim.job, files)
    agent.db.acknowledge_batch(
        claim.job.id,
        claim.token,
        matches,
        len(filtered),
        [[name, sweep.FILTERED] for name in filtered],
        scanned_bytes,
    )


def run_claim(db: Database, group: str, claim: Claim) -> None:
    """Run a step this worker has leased, keeping the lease alive while
    it runs and stopping it at its timeout."""
    interval = max(0.5, lease_seconds() / 3)
    with jobqueue.Heartbeat(lambda: db.heartbeat(claim.token), interval):
        with jobqueue.time_limit(claim.timeout) as renew:
            with search_step(db, group, claim) as agent:
                if claim.part == SELECT_PART:
                    select_dataset(agent, claim, renew)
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
        run_claim(db, group, claim)
    except Exception:
        logging.exception("Search step %s failed", claim.token)
    return True


def serve(group: str, last_lane: int = lanes.LAST_LANE) -> None:
    """Body of a worker process: take steps of the group's searches from
    the queue, one at a time. A worker with `last_lane` takes only steps
    of that lane and the ones before."""
    db = Database()
    jobqueue.serve(db.engine, lambda: work_once(db, group, last_lane))
