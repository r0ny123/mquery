"""The scan process of a worker: where YARA-X scans the files of a
search outside the shared sweep (the sweep has an engine of its own, see
sweep.py).

Each worker keeps one scan process, started with spawn and kept from one
batch to the next. It has its plugins and a small cache of compiled
rulesets, so the steady state is: fetch a file, read it once (or answer
it from its file record), scan those bytes, note the outcome. Scans run
away from the worker's heartbeat. Raw files with their registered stamps
and no match, nearly all of a full scan, are done in a row by YARA-X's
binding (Scanner.scan_files); any other file comes back to verify_file.

The engine's own timeout is cooperative and doesn't cover everything (a
module parsing a hostile file, a hung fetch), so the process publishes
which file it is on and until when (Slot). The worker reads that from
outside and kills a process that overruns. The process also keeps a
journal of the batch, a line for each file but those without a match.
When it is killed or dies, the worker keeps the outcomes already earned,
gives the file it was on a timeout or an error, never "no match", and
hands the files it never reached to a new process. One hostile file
costs one file, not the whole batch.

Every file of a batch comes back with exactly one outcome. A file
without a verdict counts against the search, which goes on and ends
incomplete (see Database._finalize).
"""

import ctypes
import gc
import hashlib
import json
import logging
import mmap
import multiprocessing
import os
import resource
import sys
import tempfile
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from functools import partial
from multiprocessing.sharedctypes import RawArray
from typing import (
    Any,
    Callable,
    Dict,
    Iterator,
    List,
    NamedTuple,
    Optional,
    Tuple,
    Union,
)

import yara_x

from . import admission
from .config import app_config
from .db import Database, PermanentSearchError
from .jobqueue import StepTimeout
from .lib import filerecord, yarax
from .metadata import CandidateChanged, changed_since
from .models.match import match_row
from .plugins import PluginManager
from .util import setup_logging

STAGES = ("fetch", "read", "scan", "compile")
# Outcomes after which the engine's state in the process is suspect.
RECYCLE_AFTER = ("engine_panic", "memory_limit")


class ScanError(RuntimeError):
    """The scan process could not get through a batch (it could not
    start, or died before it finished a file). Worth another attempt."""


class ScanJob(NamedTuple):
    id: str
    raw_yara: str
    pin: int  # when the search's datasets were pinned, in ns
    # The batch's stored samples, with the paths they were added from.
    stored: Dict[str, str] = {}
    # The batch's raw files' registered stamps, when known.
    raw_stamps: Dict[str, str] = {}
    # Stamps and hashes of some of its files, from an earlier search. None
    # when they were not asked for: then no new ones are kept either.
    digests: Optional[Dict[str, Tuple[str, str]]] = None
    # Seconds of scanning after which to leave the rest of the files.
    share_after: float = float("inf")
    # The values to have YARA-X tell of each file (see yarax.TOLD).
    learns: Tuple[str, ...] = ()


class Crowded(Exception):
    """Other searches wait for this worker, which is on a file that takes
    long. Not an outcome: the file is scanned again later."""


class LeaseLost(Exception):
    """The search is over, or its step went to another worker."""


class Found(NamedTuple):
    """A file record, as Database.file_records has it."""

    path: str
    stamp: Any
    sha256: str
    size: int
    record: bytes


# A file's place in the batch, its outcome (None when a filter plugin left it
# out) and the row of a match: its rules, context and metadata (see
# models.match.match_row).
Result = Tuple[int, Optional[yarax.Outcome], Optional[str]]


class ScanResults(List[Result]):
    """A batch's outcomes, but for the files that have no match, the scan
    process CPU time they took, and the stamps and hashes of files hashed
    for the first time."""

    done = 0
    """The number of files, from the first on, that have an outcome."""
    size = disk = 0
    """Bytes of the files without a match, scanned and read from disk."""
    cpu_ns = 0
    hashed: Dict[str, Tuple[str, str]] = {}
    crowded = False
    """Given up on a file that takes long: it and the rest are left."""
    exact = False
    """Every raw file had its registered stamp when it was scanned."""
    told: Dict[str, Dict[str, Optional[str]]] = {}
    """What YARA-X told of the files scanned as they were registered."""

    def settle(self, done: int, listed: List[Result], slot: "Slot") -> None:
        """Take in the next `done` files, which a process has settled."""
        self.extend((self.done + at, out, row) for at, out, row in listed)
        self.done += done
        *_, size, more, _, cpu_ns = map(int, slot.numbers)
        self.size += size
        self.disk += size + more
        self.cpu_ns += cpu_ns


class InFlight(NamedTuple):
    at: Optional[int]  # A place in the batch, None between two files.
    deadline: float
    stage: str


class Slot:
    """What the scan process is doing right now, readable from outside.

    Plain shared memory, and no lock on purpose: the reader has to cope
    with a writer that was killed at any point. So a file's place is there
    before its deadline, which is 0 before that and once it is done.
    """

    def __init__(self) -> None:
        # The place in the batch of the file it is on (-1: it compiles),
        # until when that may take, and its stage. Of the files so far
        # without a match, the bytes scanned, and how many more were read;
        # the number of the others. The CPU time of the batch, in ns.
        # yara_x.Scanner.scan_files keeps the first four.
        self.numbers = RawArray(ctypes.c_double, 7)

    def view(self) -> "memoryview[float]":
        return memoryview(self.numbers).cast("B").cast("d")

    def begin(self, at: int, limit: float, stage: str = "fetch") -> float:
        """Start on a file, or go on with the one that scan_files ended at:
        until when it may take."""
        numbers = self.numbers
        if not numbers[1]:
            numbers[2] = STAGES.index(stage)
            numbers[0] = at
            numbers[1] = time.monotonic() + limit
        return numbers[1]

    def stage(self, stage: str) -> None:
        self.numbers[2] = STAGES.index(stage)

    def end(self) -> None:
        self.numbers[1] = 0

    def read(self) -> InFlight:
        at, deadline, stage = self.numbers[:3]
        place = int(at) if deadline else None
        return InFlight(place, deadline, STAGES[int(stage)])


class Journal:
    """The batch of the scan process, on disk, for the worker: a line
    with its files, then a line for every file with another outcome than
    "no match" as soon as it has it. The shared mapping makes each line
    visible to the worker without a write syscall."""

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path
        self._data: Optional[mmap.mmap] = None
        self._end = 0

    def start(self, files: List[str]) -> None:
        if self.path is None:
            return
        if self._data is None:
            with open(self.path, "w+b") as handle:
                handle.truncate(64 * 1024)
                self._data = mmap.mmap(handle.fileno(), 0)
        self._end = 0
        self._data[0] = 0
        self._write(json.dumps(files))

    def _write(self, line: str) -> None:
        data = self._data
        if data is None:
            return
        payload = (line + "\n\0").encode("ascii")
        end = self._end + len(payload)
        if end >= len(data):
            data.resize(max(len(data) * 2, end + 1))
        # Publish the line by replacing the old NUL only after the whole
        # payload and the next NUL are in place.
        data[self._end + 1 : end + 1] = payload
        data[self._end] = ord(" ")
        self._end = end

    def add(self, result: Result) -> None:
        self._write(json.dumps(result))

    def finish(self) -> None:
        if self._data is not None:
            self._data[0] = 0

    @staticmethod
    def read(path: str) -> Optional[Tuple[List[str], List[Result]]]:
        """The batch's files and its lines, or None if unusable."""
        try:
            with open(path, "rb") as handle:
                lines = handle.read().split(b"\0", 1)[0].split(b"\n")
            files = json.loads(lines[0])
            done: List[Result] = []
            # Every published line ends in a newline.
            for line in lines[1:-1]:
                at, fields, meta = json.loads(line)
                outcome = None
                if fields is not None:
                    kind, reason, rules, context, size, disk = fields[:6]
                    outcome = yarax.Outcome(
                        kind, reason, tuple(rules), context, size, disk
                    )
                done.append((at, outcome, meta))
            return files, done
        except (OSError, ValueError, KeyError, IndexError, TypeError):
            return None


class Settings(NamedTuple):
    """The configuration a batch is scanned with, read once for it."""

    options: yarax.Options
    hard_timeout: int
    max_file_size: int

    @classmethod
    def now(cls) -> "Settings":
        config = app_config.yarax
        return cls(
            admission.options(), config.hard_timeout, config.max_file_size
        )


class Cache:
    """A small LRU of compiled rulesets, each with its scanner."""

    def __init__(self, size: int) -> None:
        self.size = max(1, size)
        self._items: "OrderedDict[Any, Any]" = OrderedDict()

    def get(self, key: Any, load: Callable[[], Any]) -> Any:
        if key in self._items:
            self._items.move_to_end(key)
            return self._items[key]
        value = self._items[key] = load()
        while len(self._items) > self.size:
            self._items.popitem(last=False)
        return value


class ProcessState:
    """Everything the scan process sets up once and then keeps."""

    def __init__(
        self,
        db: Database,
        plugins: Optional[PluginManager] = None,
        slot: Optional[Slot] = None,
        journal: Optional[Journal] = None,
    ) -> None:
        self.db = db
        self.plugins = plugins or PluginManager(app_config.mquery.plugins, db)
        self.cache = Cache(app_config.yarax.rules_cache)
        self.slot = slot or Slot()
        self.journal = journal or Journal()
        self.hashed: Dict[str, Tuple[str, str]] = {}
        self.exact = True
        self.told: Dict[str, Dict[str, Optional[str]]] = {}


@contextmanager
def memory_limit(extra: int) -> Iterator[None]:
    """Address space for one compile: what the process has now, and
    `extra` bytes more (0: no limit)."""
    if not extra:
        yield
        return
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    with open("/proc/self/statm") as handle:
        used = int(handle.read().split()[0]) * resource.getpagesize()
    limit = used + extra
    for bound in (soft, hard):
        if bound != resource.RLIM_INFINITY:
            limit = min(limit, bound)
    resource.setrlimit(resource.RLIMIT_AS, (limit, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_AS, (soft, hard))


def load_scanner(
    state: ProcessState,
    raw_yara: str,
    settings: Settings,
    learns: Tuple[str, ...] = (),
) -> Tuple[yarax.FileScanner, Optional[frozenset]]:
    """Compile a search's rules: their scanner, and the modules a file
    record has to answer for, when the rules can be answered from one."""
    config = app_config.yarax
    state.slot.begin(-1, config.compile_timeout, "compile")
    try:
        with memory_limit(config.compile_memory):
            rules = yarax.compile_rules(
                raw_yara, settings.options, serialize=False, learns=learns
            ).rules
    finally:
        state.slot.end()
    scanner = yarax.FileScanner(
        rules,
        settings.options,
        timeout=config.scan_timeout,
        cap_limit=config.match_cap_limit,
        learns=bool(learns),
    )
    modules = None
    if (
        config.file_records
        and filerecord.usable()
        and filerecord.eligible(raw_yara)
    ):
        modules = frozenset(rules.imports()) & frozenset(filerecord.MODULES)
    return scanner, modules


def replay(
    scanner: yarax.FileScanner,
    found: Found,
    modules: frozenset,
    info: os.stat_result,
    name: str,
    settings: Settings,
    deadline: float,
) -> Optional[yarax.Outcome]:
    """Answer a file from its record. None when there is no record to
    trust, or answering from it failed: the file is then read as usual."""
    try:
        # Same file, same version, as far as fstat can tell. Records assume
        # write-once samples: a write through a shared mapping keeps the
        # stamp, and is not caught here.
        if found.stamp != filerecord.stamp(info):
            return None
        record = filerecord.unpack(found.sha256, found.size, found.record)
        if settings.max_file_size and record.size > settings.max_file_size:
            return None
        filerecord.reset()
        outputs = {m: record.outputs[m] for m in modules}
        outcome = scanner.scan(
            filerecord.replica(record),
            yarax.externals_for(name, settings.options),
            deadline,
            outputs,
        )
    except StepTimeout:
        raise
    except Exception:
        logging.exception("Could not answer %s from its record", name)
        return None
    if outcome.kind == yarax.ERROR:
        return None
    return outcome._replace(file_type=yarax.file_type(record.header))


def scan(
    state: ProcessState,
    scanner: yarax.FileScanner,
    fd: int,
    info: os.stat_result,
    name: str,
    settings: Settings,
    deadline: float,
    stored: bool = False,
    sha256: Optional[Callable[[Union[bytes, memoryview]], str]] = None,
    given: Any = None,
) -> Tuple[yarax.Outcome, Optional[str]]:
    """Scan the open file and hash the bytes of a match, with `sha256`
    when given (`given`: see FileScanner.scan)."""
    state.slot.stage("read")
    try:
        with yarax.scan_open(fd, info, settings.max_file_size, stored) as data:
            return scan_bytes(
                state,
                scanner,
                data,
                info.st_size,
                name,
                settings,
                deadline,
                sha256 or partial(yarax.digest, fd, info),
                given,
            )
    except yarax.ReadFailed as failed:
        return failed.outcome, None


def scan_bytes(
    state: ProcessState,
    scanner: yarax.FileScanner,
    data: Union[bytes, memoryview],
    disk: int,
    name: str,
    settings: Settings,
    deadline: float,
    sha256: Optional[Callable[[Union[bytes, memoryview]], str]] = None,
    given: Any = None,
) -> Tuple[yarax.Outcome, Optional[str]]:
    """Scan what was read of a file, `disk` bytes, and hash that of a match,
    with `sha256` when given."""
    if time.monotonic() > deadline:
        return yarax.Outcome(
            yarax.TIMEOUT,
            "deadline:read",
            size=len(data),
            disk=disk,
        ), None
    state.slot.stage("scan")
    externals = yarax.externals_for(name, settings.options)
    outcome = scanner.scan(data, externals, deadline, given=given)
    digest = None
    if outcome.kind == yarax.MATCH:
        digest = sha256(data) if sha256 else hashlib.sha256(data).hexdigest()
        outcome = outcome._replace(file_type=yarax.file_type(data))
    return outcome._replace(disk=disk), digest


def match_digest(
    state: ProcessState,
    job: ScanJob,
    name: str,
    fd: int,
    info: Optional[os.stat_result],
    data: Union[bytes, memoryview],
) -> str:
    """The sha256 of a match's bytes. To hash a large file takes longer
    than to scan it, so the hash is kept with the file's stamp, for the
    next search it matches while it has that stamp."""
    # No stat here for a match from scan_files. Its caller checks the
    # mapping against the registered stamp on both sides of the hash.
    stamp = (
        filerecord.stamp(info) if info is not None else job.raw_stamps[name]
    )
    if name in job.stored:
        # Of what is stored in the file: not the file's own hash, should
        # the same path be a raw file as well.
        stamp = f"stored:{stamp}"
    known = job.digests.get(name) if job.digests is not None else None
    if known is not None and known[0] == stamp:
        return known[1]
    digest = (
        yarax.digest(fd, info, data)
        if info is not None
        else hashlib.sha256(data).hexdigest()
    )
    if (
        job.digests is not None
        and len(data) > yarax.SMALL_FILE
        and settled(stamp)
    ):
        state.hashed[name] = stamp, digest
    return digest


def settled(stamp: str) -> bool:
    """Whether a file with this stamp has its bytes for good: one just
    written could change again under the same stamp."""
    return not changed_since(int(stamp.rpartition(":")[2]), time.time_ns())


def as_registered(
    info: os.stat_result, raw_stamp: Optional[str], stored: bool
) -> bool:
    """Whether an open file has the bytes that its catalog id stands for:
    only of those are values kept."""
    stamp = filerecord.stamp(info)
    return stored or (stamp == raw_stamp and settled(stamp))


def verify_file(
    state: ProcessState,
    job: ScanJob,
    loaded: Tuple[yarax.FileScanner, Optional[frozenset]],
    name: str,
    settings: Settings,
    records: Dict[str, Found],
    at: int = 0,
    read: Any = None,
    given: Any = None,
) -> Tuple[Optional[yarax.Outcome], Optional[Dict[str, Any]]]:
    """Fetch, read and scan one file, the one `at` that place: its outcome
    (None when a filter plugin left it out), with the metadata of a match.
    Raises CandidateChanged when the file is not the one the search was
    pinned to. `read` and `given` are what FileScanner.scan_files knows of
    it, with the stamp it was registered with."""
    from .tasks import match_metadata, open_candidate

    scanner, modules = loaded
    deadline = state.slot.begin(at, settings.hard_timeout)
    try:
        if read is not None:
            stamp = job.raw_stamps[name]
            mapped = not isinstance(read, bytes)
            if not mapped or read.current(name, stamp):
                # No plugins, records or stored samples in a row of scans.
                data = memoryview(read) if mapped else read
                out = scanner.result(
                    data, given.matching_rules, deadline, raw=True
                )
                if out.kind != yarax.MATCH:
                    return out, None
                changed = f"{name!r} changed while it was scanned"
                if mapped and not read.current(name, stamp):
                    raise CandidateChanged(changed)
                digest = (
                    match_digest(state, job, name, -1, None, data)
                    if mapped
                    else hashlib.sha256(data).hexdigest()
                )
                if mapped and not read.current(name, stamp):
                    raise CandidateChanged(changed)
                if scanner.told and settled(stamp):
                    state.told[name] = scanner.told
                return out, match_metadata(
                    state.plugins, job.id, name, name, digest, out.file_type
                )
            # Another file may have taken its place. Check the pin and
            # for a live search scan what is there now.
            given = None
        source = job.stored.get(name)
        file_pin = 0 if source is not None else job.pin
        raw_stamp = None if source is not None else job.raw_stamps.get(name)
        fetched = state.plugins.filter(name)
        if fetched is None:
            return None, None
        found = records.get(name)
        with open_candidate(
            file_pin, name, fetched, raw_stamp, source is not None
        ) as (path, fd, info):
            outcome, digest = None, None
            if source is None and (
                fetched != name or filerecord.stamp(info) != raw_stamp
            ):
                state.exact = False
            if modules is not None and found is not None and source is None:
                state.slot.stage("scan")
                outcome = replay(
                    scanner, found, modules, info, name, settings, deadline
                )
                if outcome is None and time.monotonic() > deadline:
                    outcome = yarax.Outcome(yarax.TIMEOUT, "deadline:record")
                digest = found.sha256  # The bytes the record was made of.
            if outcome is None:
                outcome, digest = scan(
                    state,
                    scanner,
                    fd,
                    info,
                    source or name,
                    settings,
                    deadline,
                    source is not None,
                    partial(match_digest, state, job, name, fd, info)
                    if fetched == name
                    else None,
                    given if filerecord.stamp(info) == raw_stamp else None,
                )
            meta = None
            if outcome.kind == yarax.MATCH:
                assert digest is not None
                meta = match_metadata(
                    state.plugins,
                    job.id,
                    name,
                    path,
                    digest,
                    outcome.file_type,
                )
        if (
            scanner.told
            and outcome.is_verdict
            and fetched == name
            and as_registered(info, raw_stamp, source is not None)
        ):
            state.told[name] = scanner.told
        return outcome, meta
    except (CandidateChanged, StepTimeout):
        raise
    except OSError as exc:
        reason = f"open_failed:{exc.strerror or exc.errno}"
        return yarax.Outcome(yarax.ERROR, reason), None
    except Exception as exc:
        logging.exception("Could not fetch %s", name)
        reason = f"fetch_failed:{type(exc).__name__}"
        return yarax.Outcome(yarax.ERROR, reason), None
    finally:
        state.slot.end()


Reply = Tuple[
    List[Result],
    Optional[Tuple[str, str]],
    Dict[str, Tuple[str, str]],
    bool,
    Dict[str, Dict[str, Optional[str]]],
    int,
]


def scan_batch(
    state: ProcessState,
    job: ScanJob,
    files: List[str],
    records: Dict[str, Found],
) -> Reply:
    """Scan a batch: how many files have an outcome, and those that are not
    "no match", or a reason the batch can't have any ("rejected", the rules
    don't compile; "changed", a file is not the one the search was pinned
    to)."""
    started = time.process_time_ns()
    settings = Settings.now()
    results: List[Result] = []
    state.hashed = {}
    state.exact = True
    state.told = {}
    slot, at = state.slot.view(), 0
    try:
        try:
            source = yarax.source_sha256(job.raw_yara)
            loaded = state.cache.get(
                (source, settings.options.key(), job.learns),
                lambda: load_scanner(
                    state, job.raw_yara, settings, job.learns
                ),
            )
        except yarax.RuleRejected as exc:
            return results, ("rejected", str(exc)[:500]), {}, False, {}, 0
        state.journal.start(files)
        state.plugins.pin(job.pin)
        scanner, scanning = loaded[0], time.monotonic()
        # Of the files of which nothing is asked but a scan.
        aside = {*job.stored, *records}
        stamps = [
            None if name in aside else job.raw_stamps.get(name)
            for name in files
        ]
        if state.plugins.active_plugins:
            stamps = [None] * len(files)
        largest = settings.max_file_size or sys.maxsize
        try:
            while at < len(files):
                slot[6] = time.process_time_ns() - started
                if at and time.monotonic() - scanning > job.share_after:
                    break
                read = given = None
                if stamp := stamps[at]:
                    first = files[at]
                    at, read, given = scanner.scan_files(
                        files, stamps, at, largest, settings.hard_timeout, slot
                    )
                    if not (given or slot[1]):  # It is between two files.
                        if scanner.told and settled(stamp):
                            state.told[first] = scanner.told
                        continue
                name = files[at]
                try:
                    outcome, meta = verify_file(
                        state,
                        job,
                        loaded,
                        name,
                        settings,
                        records,
                        at,
                        read,
                        given,
                    )
                except CandidateChanged as exc:
                    return results, ("changed", str(exc)), {}, False, {}, 0
                row = None
                if outcome is not None and outcome.kind == yarax.MATCH:
                    row = match_row(
                        name, meta or {}, outcome.rules, outcome.context or {}
                    )
                    outcome = outcome._replace(rules=(), context=None)
                if outcome is not None and outcome.kind == yarax.NO_MATCH:
                    slot[3] += outcome.size
                    slot[4] += outcome.disk - outcome.size
                else:
                    results.append((at, outcome, row))
                    state.journal.add(results[-1])
                    slot[5] += 1
                at += 1
                slot[0] = at  # The slot has the bytes of those before it.
        finally:
            state.plugins.cleanup()
            state.journal.finish()
        return results, None, state.hashed, state.exact, state.told, at
    finally:
        slot[6] = time.process_time_ns() - started


def settle(reply: Reply) -> List[Result]:
    """The results of a batch, or the error that ends the attempt."""
    results, error, *_ = reply
    if error is None:
        return results
    kind, message = error
    if kind == "changed":
        raise CandidateChanged(message)
    raise PermanentSearchError(f"YARA-X rejected the rule: {message}")


def _main(conn: Any, slot: Slot, journal_path: str) -> None:
    """Body of the scan process: scan the batches it is sent until the
    pipe closes."""
    setup_logging()
    # If memory gets tight, this process is the one to go, not the worker
    # or the database.
    try:
        with open("/proc/self/oom_score_adj", "w") as handle:
            handle.write("1000")
    except OSError:
        pass
    limit = app_config.yarax.worker_memory
    if limit:
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    state = None
    while True:
        try:
            request = conn.recv()
        except EOFError:
            return
        # Not before the first batch: a process started ahead of it would
        # keep the plugin settings of that time.
        if state is None:
            state = ProcessState(
                Database(), slot=slot, journal=Journal(journal_path)
            )
            gc.freeze()  # As in tasks.serve.
        conn.send(scan_batch(state, *request))


class ScanProcess:
    """The worker's side of its scan process: hand it a batch, watch it,
    and settle what a process that died or overran leaves behind."""

    POLL = 0.5
    KILL_WAIT = 10.0

    def __init__(self) -> None:
        self.process: Optional[multiprocessing.process.BaseProcess] = None
        self.conn: Optional[Any] = None
        self.slot = Slot()
        self.journal = ""
        self.lost = threading.Event()
        """Set when nobody waits for the batch any more."""
        self.crowded: Callable[[], bool] = lambda: False
        self.patience = 0.0
        """Asked while a file takes longer than `patience` seconds:
        should others go first?"""

    def stop(self) -> None:
        if self.process is not None:
            self.process.kill()
            self.process.join(self.KILL_WAIT)
        self.process = self.conn = None
        if self.journal:
            try:
                os.unlink(self.journal)
            except OSError:
                pass
            self.journal = ""

    def start(self) -> None:
        context = multiprocessing.get_context("spawn")
        self.conn, child = context.Pipe()
        # A fresh slot: the old one may still be written to by a process
        # that refused to die.
        self.slot = Slot()
        fd, self.journal = tempfile.mkstemp(prefix="mquery-scan-")
        os.close(fd)
        self.process = context.Process(
            target=_main, args=(child, self.slot, self.journal), daemon=True
        )
        self.process.start()
        child.close()

    def run(
        self,
        job: ScanJob,
        files: List[str],
        records: Dict[str, Found],
        next_file: Callable[[], None],
    ) -> ScanResults:
        """An outcome for each of `files`, or for the first ones if the
        batch takes long (see ScanJob). `next_file` is called each time the
        process starts on a file, to keep the step alive: each file has
        hard_timeout, whatever the files before it took."""
        results, started = ScanResults(), time.monotonic()
        rest = list(files)
        while rest:
            if self.process is None or not self.process.is_alive():
                self.stop()
                self.start()
            self.slot.numbers[:] = [-1] + [0] * 6
            try:
                reply, lost = self._wait(job, rest, records, next_file)
            except Crowded:
                results.settle(*self._finished(rest), self.slot)
                results.crowded = True
                self.stop()
                return results
            except BaseException:
                self.stop()
                raise
            if reply is not None:
                if any(
                    o and o.reason in RECYCLE_AFTER for _, o, _ in reply[0]
                ):
                    # Not trusted with the next batch.
                    logging.warning(
                        "Scan process replaced after an engine fault"
                    )
                    self.stop()
                results.settle(reply[5], settle(reply), self.slot)
                results.hashed, results.told = reply[2], reply[4]
                # Not known of the files of a process that was lost.
                results.exact = reply[3] and len(rest) == len(files)
                return results
            self.stop()
            results.settle(*lost, self.slot)
            rest = files[results.done :]
            if time.monotonic() - started > job.share_after:
                break
        return results

    def _wait(
        self,
        job: ScanJob,
        files: List[str],
        records: Dict[str, Found],
        next_file: Callable[[], None],
    ) -> Tuple[Optional[Reply], Tuple[int, List[Result]]]:
        """The reply of the process, or what it settled before it was
        lost (see ScanResults.settle)."""
        assert self.conn is not None and self.process is not None
        mine = {name: records[name] for name in files if name in records}
        self.conn.send((job, files, mine))
        next_file()  # Starting the process and compiling count as one.
        on, since = None, 0.0
        while True:
            try:
                if self.conn.poll(self.POLL):
                    return self.conn.recv(), (0, [])
            except (EOFError, OSError):
                pass
            if self.lost.is_set():
                raise LeaseLost("Nobody waits for this batch any more")
            flight = self.slot.read()
            if not self.process.is_alive():
                # Also how a sample truncated during its scan ends: reading
                # the mapping past the new end raises SIGBUS. The file gets an
                # error, never "no match", and the rest go to a new process.
                return None, self._lost(
                    files, flight, yarax.ERROR, "worker_exit"
                )
            if flight.at is None:
                continue
            if flight.at != on:
                on, since = flight.at, time.monotonic()
                next_file()
            now = time.monotonic()
            crowded = (
                now > since + self.patience
                and flight.stage != "compile"
                and self.crowded()
            )
            if now <= flight.deadline and not crowded:
                continue
            # Read again: only kill if it is still on the same file.
            if self.slot.read()[:2] != flight[:2]:
                continue
            self.process.kill()
            self.process.join(self.KILL_WAIT)
            if crowded:
                raise Crowded(files[flight.at])
            reason = f"watchdog:{flight.stage}"
            return None, self._lost(files, flight, yarax.TIMEOUT, reason)

    def _finished(self, files: List[str]) -> Tuple[int, List[Result]]:
        """How many files a process that was killed had finished of its
        batch, and those of them that are in its journal: the others have
        no match."""
        at, *_, others, _ = map(int, self.slot.numbers)
        saved = Journal.read(self.journal)
        if saved is None or saved[0] != files or len(saved[1]) < others:
            return 0, []
        listed = saved[1]
        if [place for place, _, _ in listed[-1:]] == [at]:
            at += 1  # It was about to go on to the next one.
        return max(at, 0), listed

    def _lost(
        self,
        files: List[str],
        flight: InFlight,
        kind: str,
        reason: str,
    ) -> Tuple[int, List[Result]]:
        """What a lost process settled: the files it finished, and the
        one it was on with `kind`. Raises ScanError when that is nothing,
        so that a batch can't go round forever."""
        logging.error(
            "Scan process lost on %s: %s",
            "its batch" if flight.at in (None, -1) else files[flight.at],
            reason,
        )
        done, listed = self._finished(files)
        if flight.at == done:
            listed.append((done, yarax.Outcome(kind, reason), None))
            done += 1
        if not done:
            raise ScanError(f"The scan process was lost: {reason}")
        return done, listed


_process = ScanProcess()


def watch(
    lost: threading.Event, crowded: Callable[[], bool], patience: float
) -> None:
    """Drop the next batch, scan process and all, once `lost` is set, or
    when it is `patience` seconds on a file while `crowded`."""
    _process.lost, _process.crowded = lost, crowded
    _process.patience = patience


def run(
    job: ScanJob,
    files: List[str],
    records: Dict[str, Found],
    next_file: Callable[[], None],
) -> ScanResults:
    """Scan a batch of a search in the worker's scan process."""
    return _process.run(job, files, records, next_file)


def start() -> None:
    """Start the worker's scan process ahead of its first batch."""
    _process.start()


def check_config() -> None:
    """Refuse to start with settings that make the watchdog kill a scan
    before YARA-X's own timeout had its chance, or with a YARA-X that lacks
    what our build of it adds."""
    config = app_config.yarax
    if config.hard_timeout <= config.scan_timeout:
        raise SystemExit(
            "yarax.hard_timeout must be larger than yarax.scan_timeout"
        )
    added = {
        "changed_files",
        "changed_rows",
        "keep_module_outputs",
        "scan_files",
        "MappedMatch",
    }
    if missing := added - {*dir(yara_x), *dir(yara_x.Scanner)}:
        raise SystemExit(
            f"The installed yara-x has no {', '.join(sorted(missing))}:"
            " install the one that third_party/yara-x builds"
        )
