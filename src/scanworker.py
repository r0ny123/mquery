"""The long-lived YARA-X scan processes and the supervisor above them.

A scan process is started once and then takes batch after batch from its
group's queue (rows of the yaraxbatch table) without forking. It keeps one database handle, its plugins, and a
small cache of compiled rulesets with a scanner each, so the steady state
is: fetch a file, read it once, scan those bytes, note the outcome.

The engine's own timeout is cooperative and doesn't cover everything (a
module parsing a hostile file, a hung fetch), so each process also
publishes which file it is on and until when. The supervisor reads that
from outside and kills a process that overruns. The file it was stuck on
is recorded as a timeout, never as "no match".

A scan process also keeps a small journal of the batch it is on: the file
list and one line per finished file. When a process is killed or dies,
the supervisor reads the journal, commits the outcomes that were already
earned, and queues the files that were never reached as a new batch. One
hostile file costs one file, not the whole batch.
"""

import ctypes
import hashlib
import hmac
import json
import logging
import mmap
import os
import shutil
import signal
import tempfile
import time
from multiprocessing import Process
from multiprocessing.sharedctypes import RawArray, RawValue
from typing import (
    Any,
    Dict,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Set,
    Tuple,
    Union,
)

from sqlalchemy.engine import Row
from sqlmodel import select

from . import jobqueue, shadow
from .config import app_config
from .db import Database
from .jobqueue import StepTimeout
from .lib import filerecord, yarax
from .lib.ursadb import decode_path, encode_path
from .models.job import Job
from .models.yarax import YaraxBatch, YaraxRuleset
from .plugins import PluginManager
from .util import setup_logging

STAGES = ("fetch", "read", "scan")
NAME_BYTES = 4096


class InFlight(NamedTuple):
    seq: int
    batch_id: int
    name: Optional[str]  # None between two files of the batch
    deadline: float
    stage: str


class Slot:
    """What one scan process is doing right now, readable from outside.

    Plain shared memory with a sequence counter (odd while a write is in
    progress). No lock on purpose: the reader has to cope with a writer
    that was killed at any point.
    """

    def __init__(self) -> None:
        self._seq = RawValue(ctypes.c_uint64, 0)
        self._deadline = RawValue(ctypes.c_double, 0.0)
        self._batch = RawValue(ctypes.c_int64, 0)
        self._stage = RawValue(ctypes.c_int, 0)
        self._length = RawValue(ctypes.c_int, 0)
        self._name = RawArray(ctypes.c_char, NAME_BYTES)

    def batch_begin(self, batch_id: int) -> None:
        self._seq.value += 1
        self._batch.value = batch_id
        self._deadline.value = 0.0
        self._seq.value += 1

    def batch_end(self) -> None:
        self.batch_begin(0)

    def begin(self, name: str, deadline: float) -> None:
        raw = encode_path(name)[:NAME_BYTES]
        self._seq.value += 1
        self._stage.value = 0
        self._length.value = len(raw)
        self._name[: len(raw)] = raw
        self._deadline.value = deadline
        self._seq.value += 1

    def stage(self, stage: str) -> None:
        self._stage.value = STAGES.index(stage)

    def end(self) -> None:
        self._seq.value += 1
        self._deadline.value = 0.0
        self._seq.value += 1

    def read(self) -> Optional[InFlight]:
        """The batch (and file) in flight, or None when idle."""
        seq = self._seq.value
        if seq % 2:
            # Caught in the middle of an update. A live writer is done
            # with it in no time; a dead one never will be.
            time.sleep(0.001)
            seq = self._seq.value
        deadline = self._deadline.value
        batch_id = self._batch.value
        name = decode_path(bytes(self._name[: self._length.value]))
        stage = STAGES[self._stage.value % len(STAGES)]
        if seq % 2 == 0 and self._seq.value != seq:
            return None  # it moved on while we were reading
        if not batch_id:
            return None
        if seq % 2 or not deadline:
            # Between files, or the writer died half way into an update:
            # we know the batch, but can't name a file.
            return InFlight(seq, batch_id, None, 0.0, stage)
        return InFlight(seq, batch_id, name, deadline, stage)


class Journal:
    """The current batch of one scan process, on disk, for the supervisor.

    A line for the batch (its files and libyara's verdicts), then a line
    for every file as soon as it has an outcome. The shared mapping
    makes each line visible to the supervisor without a write syscall.
    """

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path
        self._data: Optional[mmap.mmap] = None
        self._end = 0

    def start(
        self,
        batch_id: int,
        group_id: str,
        files: List[str],
        verdicts: shadow.LibyaraVerdicts,
    ) -> None:
        if self.path is None:
            return
        if self._data is None:
            with open(self.path, "w+b") as handle:
                handle.truncate(64 * 1024)
                self._data = mmap.mmap(handle.fileno(), 0)
        self._end = 0
        self._data[0] = 0
        self._write(
            dict(
                batch_id=batch_id,
                group_id=group_id,
                files=files,
                verdicts=verdicts,
            )
        )

    def _write(self, line: object) -> None:
        data = self._data
        if data is None:
            return
        payload = (json.dumps(line) + "\n\0").encode("ascii")
        end = self._end + len(payload)
        if end >= len(data):
            data.resize(max(len(data) * 2, end + 1))
        # Publish the line by replacing the old NUL only after the whole
        # payload and the next NUL are in place.
        data[self._end + 1 : end + 1] = payload
        data[self._end] = ord(" ")
        self._end = end

    def add(
        self, name: str, outcome: yarax.Outcome, sha256: Optional[str]
    ) -> None:
        self._write((name, outcome, sha256))

    def finish(self) -> None:
        if self._data is not None:
            self._data[0] = 0

    @staticmethod
    def read(path: str) -> Optional[Tuple[Dict[str, Any], List[Any]]]:
        """The batch line and the finished files, or None if unusable."""
        try:
            with open(path, "rb") as handle:
                lines = handle.read().split(b"\0", 1)[0].split(b"\n")
            batch = json.loads(lines[0])
            done = []
            # Every published line ends in a newline.
            for line in lines[1:-1]:
                name, fields, sha256 = json.loads(line)
                kind, reason, rules, context, size = fields
                outcome = yarax.Outcome(
                    kind, reason, tuple(rules), context, size
                )
                done.append((name, outcome, sha256))
            return batch, done
        except (OSError, ValueError, KeyError, IndexError, TypeError):
            return None


class ProcessState:
    """Everything a scan process sets up once and then keeps."""

    def __init__(self, db: Optional[Database] = None) -> None:
        self.db = db or Database()
        self.plugins = PluginManager(app_config.mquery.plugins, self.db)
        self.cache = yarax.ScannerCache(app_config.yarax.rules_cache)
        self.slot = Slot()
        self.journal = Journal()
        self.compiles = 0


_state: Optional[ProcessState] = None


def process_state() -> ProcessState:
    global _state
    if _state is None:
        _state = ProcessState()
    return _state


def load_scanner(
    state: ProcessState, ruleset_id: int, raw_yara: str
) -> yarax.FileScanner:
    """Build the scanner for a ruleset. Runs on a cache miss only.

    The stored artifact is something the engine will trust blindly, and
    the database is writable by more than just us. So it is loaded only
    if it carries a signature made with the configured key. Otherwise
    the job's own source is compiled here, once for this process, in the
    same bounded child the submission uses.
    """
    with state.db.session() as session:
        ruleset = session.exec(
            select(YaraxRuleset).where(YaraxRuleset.id == ruleset_id)
        ).one()
    options = yarax.Options.from_key(ruleset.options)
    digest = yarax.source_sha256(raw_yara)
    if digest != ruleset.source_sha256:
        raise yarax.ArtifactError("ruleset was compiled from another source")
    if ruleset.engine_version != yarax.engine_version():
        raise yarax.ArtifactError(
            f"job was admitted with yara-x {ruleset.engine_version}, "
            f"this worker runs {yarax.engine_version()}"
        )

    rules = None
    secret = app_config.yarax.artifact_key
    if secret and ruleset.compiled and ruleset.compiled_mac:
        expected = yarax.artifact_mac(
            secret,
            digest,
            ruleset.engine_version,
            ruleset.options,
            ruleset.compiled,
        )
        if hmac.compare_digest(expected, ruleset.compiled_mac):
            try:
                rules = yarax.load_rules(
                    ruleset.compiled,
                    ruleset.compiled_sha256 or "",
                    ruleset.engine_version,
                )
            except yarax.ArtifactError as exc:
                logging.warning("Ruleset %s: %s", ruleset_id, exc)
        else:
            logging.error(
                "Ruleset %s has a bad signature, not loading it", ruleset_id
            )
    if rules is None:
        rules = yarax.compile_isolated(
            raw_yara,
            options,
            timeout=app_config.yarax.compile_timeout,
            memory=app_config.yarax.compile_memory,
            load=True,
        ).rules
        state.compiles += 1
    scanner = yarax.FileScanner(
        rules,
        options,
        timeout=app_config.yarax.scan_timeout,
        cap_limit=app_config.yarax.match_cap_limit,
        passthrough=(StepTimeout,),
    )
    if (
        app_config.yarax.file_records
        and filerecord.usable()
        and filerecord.eligible(raw_yara)
    ):
        scanner.record_modules = set(rules.imports()) & set(filerecord.MODULES)
    return scanner


def load_record(
    found: Row, name: str, path: str, max_file_size: int
) -> Optional[filerecord.Record]:
    """The file's record, if this YARA-X made one and the file at `path`
    is still the one it was made from. Anything else is None, and the
    file is read as usual."""
    try:
        # Same file, same version, as far as fstat can tell. Records assume
        # write-once samples: a write through a shared mapping keeps the
        # stamp, and is not caught here.
        if found.stamp != filerecord.current_stamp(path):
            return None
        record = filerecord.unpack(found.sha256, found.size, found.record)
    except StepTimeout:
        raise
    except Exception:
        logging.exception("Unusable YARA-X record for %s", name)
        return None
    return None if max_file_size and record.size > max_file_size else record


def replay(
    scanner: yarax.FileScanner,
    record: filerecord.Record,
    modules: Set[str],
    externals: Mapping[str, Union[str, bytes]],
    deadline: float,
) -> Optional[yarax.Outcome]:
    """Answer a file from its record. None when that did not work out
    (no memory for the stand-in data, output YARA-X refused, ...): the
    file is then read as usual."""
    try:
        filerecord.reset()
        outputs = {m: record.outputs[m] for m in modules}
        replica = filerecord.replica(record)
        outcome = scanner.scan(replica, externals, deadline, outputs)
    except StepTimeout:
        raise
    except Exception:
        logging.exception("Could not answer %s from its record", record.sha256)
        return None
    return None if outcome.kind == yarax.ERROR else outcome


# Outcomes after which the engine's state in this process is suspect.
RECYCLE_AFTER = ("engine_panic", "memory_limit")


def verify_file(
    state: ProcessState,
    scanner: yarax.FileScanner,
    name: str,
    hard_timeout: int,
    max_file_size: int,
    records: Dict[str, Row],
) -> Tuple[yarax.Outcome, Optional[bytes], Optional[str]]:
    """Fetch, read and scan one file. Always comes back with an outcome.

    The bytes are returned with the outcome, so that whatever else needs
    them (a digest, match context) uses the very buffer that was scanned.
    A file answered from its record is not read: its digest comes with
    the outcome instead.
    """
    deadline = time.monotonic() + hard_timeout
    state.slot.begin(name, deadline)
    try:
        try:
            path = state.plugins.filter(name)
        except StepTimeout:
            raise
        except Exception as exc:
            logging.exception("Could not fetch %s", name)
            return (
                yarax.Outcome(
                    yarax.ERROR, f"fetch_failed:{type(exc).__name__}"
                ),
                None,
                None,
            )
        if not path:
            # A filter plugin said to skip it. Fine as a policy, but it is
            # not a scan, so it is not a "no match" either.
            return (
                yarax.Outcome(yarax.INCOMPLETE, "excluded_by_filter"),
                None,
                None,
            )
        if time.monotonic() > deadline:
            return yarax.Outcome(yarax.TIMEOUT, "deadline:fetch"), None, None

        externals = yarax.externals_for(name, scanner.options)
        modules = scanner.record_modules
        record = (
            load_record(found, name, path, max_file_size)
            if modules is not None and (found := records.get(name)) is not None
            else None
        )
        if record is not None and modules is not None:
            state.slot.stage("scan")
            outcome = replay(scanner, record, modules, externals, deadline)
            if outcome is not None:
                return outcome, None, record.sha256
            if time.monotonic() > deadline:
                return (
                    yarax.Outcome(yarax.TIMEOUT, "deadline:record"),
                    None,
                    None,
                )

        state.slot.stage("read")
        try:
            data = yarax.read_file(path, max_file_size)
        except yarax.ReadFailed as failed:
            return failed.outcome, None, None
        if time.monotonic() > deadline:
            return (
                yarax.Outcome(yarax.TIMEOUT, "deadline:read", size=len(data)),
                None,
                None,
            )

        state.slot.stage("scan")
        return scanner.scan(data, externals, deadline), data, None
    finally:
        state.slot.end()


def scan_batch(
    batch_id: int,
    group_id: str,
    files: List[str],
    verdicts: shadow.LibyaraVerdicts,
) -> None:
    """Verify one batch and commit one outcome per file."""
    state = process_state()
    with state.db.session() as session:
        found = session.exec(
            select(YaraxBatch, Job.id, Job.raw_yara)
            .join(Job, Job.internal_id == YaraxBatch.job_id)
            .where(YaraxBatch.id == batch_id)
        ).first()
    if found is None or found[0].state != shadow.QUEUED:
        # The job is gone, or this is a second delivery of a batch that
        # already has its outcomes. Either way there is nothing to do.
        return
    batch, job_id, raw_yara = found
    result = shadow.BatchResult(batch.files)
    started = time.process_time()

    def close(state_name: str, reason: Optional[str] = None) -> None:
        shadow.commit(
            state.db,
            batch_id,
            result,
            state_name,
            reason,
            time.process_time() - started,
        )
        state.journal.finish()

    state.slot.batch_begin(batch_id)
    try:
        if shadow.manifest_digest(files) != batch.manifest_sha256:
            close(shadow.ABORTED, "manifest_mismatch")
            return
        try:
            scanner = state.cache.get(
                batch.ruleset_id,
                lambda: load_scanner(state, batch.ruleset_id, raw_yara),
            )
        except Exception as exc:
            logging.exception("No usable ruleset for batch %s", batch_id)
            close(shadow.ABORTED, f"ruleset_unavailable:{type(exc).__name__}")
            return

        state.journal.start(batch_id, group_id, files, verdicts)
        recycle = False
        try:
            config = app_config.yarax
            hard_timeout = config.hard_timeout
            max_file_size = config.max_file_size
            records = {}
            if scanner.record_modules is not None and files:
                try:
                    records = state.db.file_records(
                        files, yarax.engine_version()
                    )
                except StepTimeout:
                    raise
                except Exception:
                    logging.exception(
                        "Could not load YARA-X records for batch %s", batch_id
                    )
            for name in files:
                outcome, data, sha256 = verify_file(
                    state, scanner, name, hard_timeout, max_file_size, records
                )
                libyara, libyara_rules = shadow.libyara_side(name, verdicts)
                keep = not (
                    outcome.kind == yarax.NO_MATCH
                    and libyara == yarax.NO_MATCH
                )
                if not keep:
                    sha256 = None
                elif data is not None:
                    sha256 = hashlib.sha256(data).hexdigest()
                disagreement = result.add(
                    name, outcome, libyara, libyara_rules, sha256
                )
                state.journal.add(name, outcome, sha256)
                recycle = recycle or outcome.reason in RECYCLE_AFTER
                if disagreement:
                    logging.warning(
                        "YARA-X disagrees with libyara (%s) on %s in job "
                        "%s: libyara %s %s, YARA-X %s %s",
                        disagreement,
                        name,
                        job_id,
                        libyara,
                        libyara_rules,
                        outcome.kind,
                        list(outcome.rules),
                    )
        except BaseException as exc:
            # The batch was cut short (queue timeout, shutdown, a bug).
            # Keep the outcomes we have; the rest count as incomplete.
            close(shadow.ABORTED, f"batch_cut_short:{type(exc).__name__}")
            raise
        finally:
            state.plugins.cleanup()
        close(shadow.COMMITTED)
        if recycle:
            # Don't carry an engine that panicked or ran out of memory
            # into the next batch. Leaving after this job gets us replaced.
            logging.warning("Scan process is leaving after an engine fault")
            os.kill(os.getpid(), signal.SIGTERM)
    finally:
        state.slot.batch_end()


def run_worker(
    group_id: str, index: int, slot: Slot, journal_path: str
) -> None:
    """Body of one scan process: serve the queue until told to stop."""
    setup_logging()
    # If memory gets tight, this process is the one to go, not a libyara
    # worker or the database.
    try:
        with open("/proc/self/oom_score_adj", "w") as handle:
            handle.write("1000")
    except OSError:
        pass
    limit = app_config.yarax.worker_memory
    if limit:
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    logging.info("YARA-X worker [%s] %s running", group_id, index)
    stopping = []
    # Asked to leave (by the supervisor, or by itself after an engine
    # fault): finish the batch at hand first, then exit cleanly.
    signal.signal(signal.SIGTERM, lambda signum, frame: stopping.append(1))
    state = process_state()
    state.slot, state.journal = slot, Journal(journal_path)
    jobqueue.serve(
        state.db.engine,
        lambda: scan_next(group_id),
        lambda: bool(stopping),
    )


def scan_next(group_id: str) -> bool:
    """Take one of the group's batches from the queue and scan it. False
    when there was none."""
    leased = shadow.lease_batch(process_state().db, group_id)
    if leased is None:
        return False
    batch_id, files, verdicts = leased
    try:
        with jobqueue.time_limit(app_config.queue.job_timeout):
            scan_batch(batch_id, group_id, files, verdicts)
    except Exception:
        logging.exception("YARA-X batch %s failed", batch_id)
    return True


def record_lost(
    db: Database,
    flight: InFlight,
    kind: str,
    reason: str,
    journal_path: Optional[str] = None,
) -> None:
    """Settle the batch of a process that died or was killed.

    Outcomes the process had already earned are committed. The file it
    was on, if any, gets `kind`. Files it never reached go back on the
    queue as a batch of their own, as long as this delivery got at least
    one file done, so a batch can't go round forever.
    """
    with db.session() as session:
        batch = session.exec(
            select(YaraxBatch).where(YaraxBatch.id == flight.batch_id)
        ).first()
    if batch is None or batch.state != shadow.QUEUED:
        return
    saved = Journal.read(journal_path) if journal_path else None
    if saved is not None and saved[0].get("batch_id") != flight.batch_id:
        saved = None
    files: List[str] = saved[0]["files"] if saved else []
    verdicts: shadow.LibyaraVerdicts = saved[0]["verdicts"] if saved else {}
    done = saved[1] if saved else []
    if [name for name, _, _ in done] != files[: len(done)]:
        done, files = [], []

    lost: List[str] = []
    if flight.name is not None:
        if files[len(done) : len(done) + 1] == [flight.name]:
            lost = [flight.name]
        else:
            # The journal doesn't line up with the file in flight, so
            # the only thing we can vouch for is that file.
            done, files, lost = [], [], [flight.name]
    settled = len(done) + len(lost)
    rest = files[settled:]
    requeue = bool(rest) and settled > 0

    result = shadow.BatchResult(settled if requeue else batch.files)
    for name, outcome, sha256 in done:
        libyara, libyara_rules = shadow.libyara_side(name, verdicts)
        result.add(name, outcome, libyara, libyara_rules, sha256)
    for name in lost:
        libyara, libyara_rules = (
            shadow.libyara_side(name, verdicts) if saved else ("unknown", [])
        )
        result.add(name, yarax.Outcome(kind, reason), libyara, libyara_rules)
    clean = requeue and not lost
    if not shadow.commit(
        db,
        flight.batch_id,
        result,
        shadow.COMMITTED if clean else shadow.ABORTED,
        None if clean else reason,
    ):
        return
    if requeue:
        shadow.queue_batch(
            db,
            saved[0]["group_id"],  # type: ignore
            batch.job_id,
            batch.ruleset_id,
            f"{batch.batch_key}+{settled}",
            rest,
            {name: verdicts[name] for name in rest if name in verdicts},
            batch.attempt,
        )


class Supervisor:
    """Keeps N scan processes alive and enforces the hard deadline."""

    KILL_WAIT = 10.0
    SETTLED_AFTER = 30.0
    MAX_BACKOFF = 60.0

    def __init__(self, group_id: str, workers: int, db: Database) -> None:
        self.group_id = group_id
        self.db = db
        self.slots = [Slot() for _ in range(workers)]
        self.spool = tempfile.mkdtemp(prefix="mquery-yarax-")
        self.processes: Dict[int, Any] = {}
        self.started: Dict[int, float] = {}
        self.failures = [0] * workers
        self.respawn_at: Dict[int, float] = {}
        self.unkillable: List[Any] = []
        self.restarts = 0

    def journal_path(self, index: int) -> str:
        return os.path.join(self.spool, f"{index}.journal")

    def spawn(self, index: int) -> None:
        process = Process(
            target=run_worker,
            args=(
                self.group_id,
                index,
                self.slots[index],
                self.journal_path(index),
            ),
        )
        process.start()
        self.processes[index] = process

    def start(self) -> None:
        for index in range(len(self.slots)):
            self.spawn(index)
            self.started[index] = time.monotonic()

    def replace(
        self,
        index: int,
        flight: Optional[InFlight],
        kind: str,
        reason: str,
        now: float,
        failed: bool,
    ) -> None:
        if flight is not None:
            logging.error(
                "YARA-X worker %s lost on %s: %s",
                index,
                flight.name or f"batch {flight.batch_id}",
                reason,
            )
            try:
                record_lost(
                    self.db, flight, kind, reason, self.journal_path(index)
                )
            except Exception:
                logging.exception("Could not record the lost batch")
        try:
            # A process still stuck in the kernel may have this mapped.
            os.unlink(self.journal_path(index))
        except OSError:
            pass
        # A fresh slot: the old one may still be written to by a process
        # that refused to die.
        self.slots[index] = Slot()
        self.restarts += 1
        # A process that keeps dying right after it starts (database down,
        # a broken plugin) is restarted more and more slowly.
        if failed and now - self.started.get(index, now) < self.SETTLED_AFTER:
            self.failures[index] += 1
        else:
            self.failures[index] = 0
        delay = 0.0
        if self.failures[index]:
            delay = min(self.MAX_BACKOFF, 0.5 * 2 ** self.failures[index])
        self.processes[index] = None
        self.respawn_at[index] = now + delay

    def check(self, now: Optional[float] = None) -> None:
        """One round: restart the dead, kill the overdue."""
        now = time.monotonic() if now is None else now
        for index in range(len(self.slots)):
            process = self.processes[index]
            if process is None:
                if now >= self.respawn_at[index]:
                    self.spawn(index)
                    self.started[index] = now
                continue
            flight = self.slots[index].read()
            if not process.is_alive():
                process.join(self.KILL_WAIT)
                failed = process.exitcode != 0
                self.replace(
                    index, flight, yarax.ERROR, "worker_exit", now, failed
                )
            elif flight is not None and flight.name is not None:
                if now <= flight.deadline:
                    continue
                # Read again: only kill if it is still the same file.
                again = self.slots[index].read()
                if again is None or again.seq != flight.seq:
                    continue
                process.kill()
                process.join(self.KILL_WAIT)
                if process.is_alive():
                    # Stuck in the kernel (a dead NFS mount, say). Don't
                    # wait for it, the other workers need watching too.
                    logging.error("YARA-X worker %s did not die", index)
                    self.unkillable.append(process)
                self.replace(
                    index,
                    flight,
                    yarax.TIMEOUT,
                    f"watchdog:{flight.stage}",
                    now,
                    False,
                )

    def stop(self) -> None:
        running = [p for p in self.processes.values() if p is not None]
        for process in running:
            if process.is_alive():
                process.terminate()
        for process in running:
            process.join(self.KILL_WAIT)
        shutil.rmtree(self.spool, ignore_errors=True)


def supervise(group_id: str, workers: int) -> None:
    """Entry point of the supervisor process started by the daemon."""
    setup_logging()
    if app_config.yarax.hard_timeout <= app_config.yarax.scan_timeout:
        raise SystemExit(
            "yarax.hard_timeout must be larger than yarax.scan_timeout"
        )

    def leave(signum: int, frame: Any) -> None:
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, leave)
    supervisor = Supervisor(group_id, workers, Database())
    supervisor.start()
    try:
        while True:
            time.sleep(0.5)
            supervisor.check()
    finally:
        supervisor.stop()
