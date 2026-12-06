import base64
import os
import threading
from typing import Callable, Dict, List, Optional
from time import monotonic, sleep
import logging
from contextlib import contextmanager
from sqlalchemy.exc import DBAPIError
import yara  # type: ignore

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
from .lib.ursadb import QuarantinedDatasetsError, UrsaDb
from .metadata import CandidateChanged, Metadata, changed_since
from . import jobqueue, lanes, shadow, sweep, translator


class ScanError(RuntimeError):
    pass


class MatchLimitError(PermanentSearchError):
    """libyara stopped counting the matches of a string, so what it says
    about the file means nothing. Scanning again would end the same."""


def scan_file(rule, path: str, orig_name: str):
    """Run libyara on a file and return its matches, or raise.

    A string that matches more than libyara's cap makes it give up on the
    rule with nothing more than a warning (and usually no match). That
    is not a verdict, so the warning stops the scan here."""
    capped = []

    def on_warning(kind, message):
        if kind == yara.CALLBACK_TOO_MANY_MATCHES:
            capped.append(getattr(message, "string", message))
            return yara.CALLBACK_ABORT
        return yara.CALLBACK_CONTINUE

    try:
        hits = rule.match(path, warnings_callback=on_warning)
    except yara.Error:
        if not capped:
            raise
        hits = None
    if capped:
        raise MatchLimitError(
            f"libyara hit its match limit for {capped[0]} in {orig_name!r}, "
            "so there is no result for that file"
        )
    return hits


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

    def execute_yara(
        self,
        job: Job,
        files: List[str],
        verdicts: Optional[shadow.LibyaraVerdicts] = None,
    ) -> tuple[List[Match], int, int]:
        """Scan a batch. Returns its matches, how many files a filter
        excluded and the bytes scanned, or raises: a batch has an outcome
        for every file or it has none.

        `verdicts` collects what libyara said about each file, for the
        YARA-X shadow comparison. It changes nothing in here.
        """
        if verdicts is None:
            verdicts = {}
        matches = []
        filtered = scanned_bytes = 0
        try:
            try:
                rule = yara.compile(source=job.raw_yara)
            except yara.Error as exc:
                raise PermanentSearchError(
                    f"Could not compile YARA rule: {exc}"
                ) from exc
            for orig_name in files:
                try:
                    with candidate(self.plugins, job, orig_name) as opened:
                        if opened is None:
                            filtered += 1
                            verdicts[orig_name] = shadow.LIBYARA_FILTERED
                            continue
                        path, handle, size = opened
                        hits = scan_file(rule, handle, orig_name)
                        scanned_bytes += size
                        if hits:
                            with open(handle, "rb") as file:
                                data = file.read()
                            matches.append(
                                self.make_match(
                                    job.id,
                                    orig_name,
                                    path,
                                    [hit.rule for hit in hits],
                                    get_match_contexts(data, hits),
                                    handle,
                                )
                            )
                            verdicts[orig_name] = [hit.rule for hit in hits]
                except (
                    StepTimeout,
                    PermanentSearchError,
                    CandidateChanged,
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
                        MatchLimitError,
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


def make_agent(group_id: str) -> Agent:
    """Creates a new agent using the default settings from config."""
    return Agent(group_id)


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
    agent: Agent,
    claim: Claim,
    renew: Optional[Callable[[], None]] = None,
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
    # A quarantine flag raises from here, past the retry below: the
    # other query would skip the same datasets.
    result = agent.ursa.query(job.ursadb_query, dataset=claim.dataset_id)
    if "error" in result:
        # ursadb refused the translator's query (an ursadb without
        # the filesize filter, say): the old parser's still works.
        retry = translator.fallback_query(agent.db, job, job.ursadb_query)
        if retry is not None:
            logging.warning("Translator query failed, using yaraparse's")
            result = agent.ursa.query(retry, dataset=claim.dataset_id)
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
        if renew is not None:
            renew()
        position += count
    agent.db.record_select(job.id, claim.token, expected)


def scan_batch(
    agent: Agent, claim: Claim, renew=lambda at_least=0: None
) -> None:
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
    verdicts: shadow.LibyaraVerdicts = {}
    matches, filtered, scanned_bytes = agent.execute_yara(
        claim.job, files, verdicts
    )
    exceptions = [
        [name, verdict]
        for name, verdict in verdicts.items()
        if verdict == shadow.LIBYARA_FILTERED
    ]
    if not agent.db.acknowledge_batch(
        claim.job.id,
        claim.token,
        matches,
        filtered,
        exceptions,
        scanned_bytes,
    ):
        return
    # Only a batch that counts is checked by YARA-X as well.
    shadow.hand_over(
        agent.db,
        agent.group_id,
        claim.job,
        f"{claim.dataset_pk}:{claim.part}",
        files,
        verdicts,
        claim.attempt_no,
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


def serve(
    group: str,
    stop: Optional[threading.Event] = None,
    last_lane: int = lanes.LAST_LANE,
) -> None:
    """Body of a worker process: take steps of the group's searches from
    the queue, one at a time, until told to stop. A worker with
    `last_lane` takes only steps of that lane and the ones before."""
    db = Database()
    waiter = jobqueue.Waiter(db.engine)
    try:
        while stop is None or not stop.is_set():
            try:
                busy = work_once(db, group, last_lane)
            except Exception:
                logging.exception("Cannot take work from the queue")
                busy = False
            if not busy:
                waiter.wait(jobqueue.POLL_SECONDS)
    finally:
        waiter.close()


def get_match_contexts(
    data: bytes, matches: List[yara.Match]
) -> Dict[str, Dict[str, Dict[str, str]]]:
    context = {}
    for yara_match in matches:
        match_context = {}
        for string_match in yara_match.strings:
            first = string_match.instances[0]

            before, matching, after = read_bytes_with_context(
                data, first.offset, first.matched_length
            )
            match_context[string_match.identifier] = {
                "before": base64.b64encode(before).decode("utf-8"),
                "matching": base64.b64encode(matching).decode("utf-8"),
                "after": base64.b64encode(after).decode("utf-8"),
            }

            context[yara_match.rule] = match_context
    return context


def read_bytes_with_context(
    data: bytes, offset: int, length: int, context: int = 32
) -> tuple[bytes, bytes, bytes]:
    """Return `matched_length` bytes from `offset`, along with `byte_range` bytes before and after the match."""
    before = data[max(0, offset - context) : offset]
    matching = data[offset : offset + length]
    after = data[offset + length : offset + length + context]
    return before, matching, after
