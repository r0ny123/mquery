"""The scan process of a worker: where YARA-X scans the files of a
search outside the shared sweep (the sweep has an engine of its own, see
sweep.py).

Each worker keeps one scan process, started with spawn and kept from one
batch to the next. It has its plugins and a small cache of compiled
rulesets, so the steady state is: fetch a file, read it once (or answer
it from its file record), scan those bytes, note the outcome. Scans run
away from the worker's heartbeat.

The engine's own timeout is cooperative and doesn't cover everything (a
module parsing a hostile file, a hung fetch), so the process publishes
which file it is on and until when (Slot). The worker reads that from
outside and kills a process that overruns. The process also keeps a
journal of the batch, a line per finished file. When it is killed or
dies, the worker keeps the outcomes already earned, gives the file it
was on a timeout or an error, never "no match", and hands the files it
never reached to a new process. One hostile file costs one file, not
the whole batch.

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
import stat
import tempfile
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager, nullcontext
from functools import partial
from json.encoder import encode_basestring_ascii
from multiprocessing.sharedctypes import RawArray, RawValue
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
from .lib.paths import decode_path, encode_path, fs_path
from .metadata import CandidateChanged, changed_since
from .models.match import match_row
from .plugins import PluginManager
from .util import setup_logging

STAGES = ("fetch", "read", "scan", "compile")
NAME_BYTES = 4096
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


# A file's name, its outcome (None when a filter plugin left it out) and
# the row of a match: its rules, context and metadata (see
# models.match.match_row).
Result = Tuple[str, Optional[yarax.Outcome], Optional[str]]


class ScanResults(List[Result]):
    """A batch's outcomes, the scan process CPU time they took, and the
    stamps and hashes of files hashed for the first time."""

    cpu_ns = 0
    hashed: Dict[str, Tuple[str, str]] = {}
    crowded = False
    """Given up on a file that takes long: it and the rest are left."""
    exact = False
    """Every raw file had its registered stamp when it was scanned."""
    clean = 0, 0
    """Bytes of the files without a match, scanned and read from disk. They
    share one outcome that does not say, to send less."""
    told: Dict[str, Dict[str, Optional[str]]] = {}
    """What YARA-X told of the files scanned as they were registered."""


class InFlight(NamedTuple):
    seq: int
    name: Optional[str]  # None between two files of the batch
    deadline: float
    stage: str


class Slot:
    """What the scan process is doing right now, readable from outside.

    Plain shared memory with a sequence counter (odd while a write is in
    progress). No lock on purpose: the reader has to cope with a writer
    that was killed at any point.
    """

    def __init__(self) -> None:
        # CPU time of the batch so far, still there if the process dies.
        self.cpu_ns = RawValue(ctypes.c_uint64, 0)
        self._seq = RawValue(ctypes.c_uint64, 0)
        self._deadline = RawValue(ctypes.c_double, 0.0)
        self._busy = RawValue(ctypes.c_int, 0)
        self._stage = RawValue(ctypes.c_int, 0)
        self._length = RawValue(ctypes.c_int, 0)
        self._name = RawArray(ctypes.c_char, NAME_BYTES)

    def batch(self, busy: bool) -> None:
        self._seq.value += 1
        self._busy.value = int(busy)
        self._deadline.value = 0.0
        self._seq.value += 1

    def begin(self, name: str, deadline: float, stage: str = "fetch") -> None:
        raw = encode_path(name)[:NAME_BYTES]
        self._seq.value += 1
        self._stage.value = STAGES.index(stage)
        self._length.value = len(raw)
        self._name.value = raw  # Faster than a slice, by 1.5 us a file.
        self._deadline.value = deadline
        self._seq.value += 1

    def stage(self, stage: str) -> None:
        self._stage.value = STAGES.index(stage)

    def end(self) -> None:
        self._seq.value += 1
        self._deadline.value = 0.0
        self._seq.value += 1

    def read(self) -> Optional[InFlight]:
        """The file in flight, None when idle."""
        seq = self._seq.value
        if seq % 2:
            # Caught in the middle of an update. A live writer is done
            # with it in no time; a dead one never will be.
            time.sleep(0.001)
            seq = self._seq.value
        deadline = self._deadline.value
        busy = self._busy.value
        name = decode_path(bytes(self._name[: self._length.value]))
        stage = STAGES[self._stage.value % len(STAGES)]
        if seq % 2 == 0 and self._seq.value != seq:
            return None  # it moved on while we were reading
        if not busy:
            return None
        if seq % 2 or not deadline:
            # Between files, or the writer died half way into an update:
            # we know there is a batch, but can't name a file.
            return InFlight(seq, None, 0.0, stage)
        return InFlight(seq, name, deadline, stage)


class Journal:
    """The batch of the scan process, on disk, for the worker: a line
    with its files, then a line for every file as soon as it has an
    outcome. The shared mapping makes each line visible to the worker
    without a write syscall."""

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
        name, outcome, _ = result
        if outcome is not None and outcome.kind == yarax.NO_MATCH:
            # Nearly every file of a full scan: skip the general encoder.
            fields = f'"{outcome.kind}", "", [], null, {outcome.size}'
            self._write(
                f"[{encode_basestring_ascii(name)},"
                f" [{fields}, {outcome.disk}], null]"
            )
        else:
            self._write(json.dumps(result))

    def finish(self) -> None:
        if self._data is not None:
            self._data[0] = 0

    @staticmethod
    def read(path: str) -> Optional[Tuple[List[str], List[Result]]]:
        """The batch's files and the finished ones, or None if unusable."""
        try:
            with open(path, "rb") as handle:
                lines = handle.read().split(b"\0", 1)[0].split(b"\n")
            files = json.loads(lines[0])
            done: List[Result] = []
            # Every published line ends in a newline.
            for line in lines[1:-1]:
                name, fields, meta = json.loads(line)
                outcome = None
                if fields is not None:
                    kind, reason, rules, context, size, disk = fields[:6]
                    outcome = yarax.Outcome(
                        kind, reason, tuple(rules), context, size, disk
                    )
                done.append((name, outcome, meta))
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
    state.slot.begin("", time.monotonic() + config.compile_timeout, "compile")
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
) -> Tuple[yarax.Outcome, Optional[str]]:
    """Scan the open file and hash the bytes of a match, with `sha256`
    when given."""
    state.slot.stage("read")
    try:
        with yarax.scan_open(fd, info, settings.max_file_size, stored) as data:
            return scan_bytes(
                state,
                scanner,
                data,
                info,
                name,
                settings,
                deadline,
                sha256 or partial(yarax.digest, fd, info),
            )
    except yarax.ReadFailed as failed:
        return failed.outcome, None


def scan_bytes(
    state: ProcessState,
    scanner: yarax.FileScanner,
    data: Union[bytes, memoryview],
    info: os.stat_result,
    name: str,
    settings: Settings,
    deadline: float,
    sha256: Optional[Callable[[Union[bytes, memoryview]], str]] = None,
) -> Tuple[yarax.Outcome, Optional[str]]:
    """Scan what was read of a file and hash that of a match, with `sha256`
    when given."""
    if time.monotonic() > deadline:
        return yarax.Outcome(
            yarax.TIMEOUT,
            "deadline:read",
            size=len(data),
            disk=info.st_size,
        ), None
    state.slot.stage("scan")
    externals = yarax.externals_for(name, settings.options)
    outcome = scanner.scan(data, externals, deadline)
    digest = None
    if outcome.kind == yarax.NO_MATCH:  # Most files, and _replace is slow.
        size, disk = outcome.size, info.st_size
        return yarax.Outcome(yarax.NO_MATCH, size=size, disk=disk), None
    if outcome.kind == yarax.MATCH:
        digest = sha256(data) if sha256 else hashlib.sha256(data).hexdigest()
        outcome = outcome._replace(file_type=yarax.file_type(data))
    return outcome._replace(disk=info.st_size), digest


def read_registered(
    state: ProcessState, name: str, raw_stamp: str, max_size: int
) -> Optional[Tuple[bytes, os.stat_result]]:
    """The bytes and the fstat of a small raw file, in one read, if it then
    still has its registered stamp, as nearly every file of a full scan has.
    None: open_candidate and scan have to say what it is."""
    size = int(raw_stamp.split(":")[2])
    if size > min(yarax.SMALL_FILE, max_size or size):
        return None
    try:
        fd = os.open(fs_path(name), os.O_RDONLY | os.O_NONBLOCK)
        try:
            state.slot.stage("read")
            data = os.pread(fd, size + 1, 0)
            info = os.fstat(fd)
        finally:
            os.close(fd)
    except OSError:
        return None
    if (
        len(data) != size
        or filerecord.stamp(info) != raw_stamp
        or not stat.S_ISREG(info.st_mode)
    ):
        return None
    return data, info


def match_digest(
    state: ProcessState,
    job: ScanJob,
    name: str,
    fd: int,
    info: os.stat_result,
    data: Union[bytes, memoryview],
) -> str:
    """The sha256 of a match's bytes. To hash a large file takes longer
    than to scan it, so the hash is kept with the file's stamp, for the
    next search it matches while it has that stamp."""
    if job.digests is None:
        return yarax.digest(fd, info, data)
    stamp = filerecord.stamp(info)
    if name in job.stored:
        # Of what is stored in the file: not the file's own hash, should
        # the same path be a raw file as well.
        stamp = f"stored:{stamp}"
    known = job.digests.get(name)
    if known is not None and known[0] == stamp:
        return known[1]
    digest = yarax.digest(fd, info, data)
    if (
        len(data) > yarax.SMALL_FILE
        # One just written could change again under the same stamp.
        and not changed_since(info.st_ctime_ns, time.time_ns())
    ):
        state.hashed[name] = stamp, digest
    return digest


def as_registered(
    info: os.stat_result, raw_stamp: Optional[str], stored: bool
) -> bool:
    """Whether an open file has the bytes that its catalog id stands for:
    only of those are values kept."""
    return stored or (
        filerecord.stamp(info) == raw_stamp
        # One just written could change again under the same stamp.
        and not changed_since(info.st_ctime_ns, time.time_ns())
    )


def verify_file(
    state: ProcessState,
    job: ScanJob,
    loaded: Tuple[yarax.FileScanner, Optional[frozenset]],
    name: str,
    settings: Settings,
    records: Dict[str, Found],
) -> Tuple[Optional[yarax.Outcome], Optional[Dict[str, Any]]]:
    """Fetch, read and scan one file: its outcome (None when a filter
    plugin left it out), with the metadata of a match. Raises
    CandidateChanged when the file is not the one the search was pinned
    to."""
    scanner, modules = loaded
    deadline = time.monotonic() + settings.hard_timeout
    state.slot.begin(name, deadline)
    try:
        source = job.stored.get(name)
        file_pin = 0 if source is not None else job.pin
        raw_stamp = None if source is not None else job.raw_stamps.get(name)
        fetched = state.plugins.filter(name)
        if fetched is None:
            return None, None
        read, found = None, records.get(name)
        # An extractor could read the file later than this.
        plain = fetched == name and not state.plugins.active_plugins
        if raw_stamp and plain and not found:
            read = read_registered(
                state, name, raw_stamp, settings.max_file_size
            )
        if read:
            opened: Any = nullcontext((name, -1, read[1]))
        else:
            from .tasks import open_candidate

            opened = open_candidate(
                file_pin, name, fetched, raw_stamp, source is not None
            )
        with opened as (path, fd, info):
            outcome, digest = None, None
            if read:
                outcome, digest = scan_bytes(
                    state, scanner, *read, name, settings, deadline
                )
            elif source is None and (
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
                )
            meta = None
            if outcome.kind == yarax.MATCH:
                from .tasks import match_metadata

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
    Tuple[int, int],
]


def scan_batch(
    state: ProcessState,
    job: ScanJob,
    files: List[str],
    records: Dict[str, Found],
) -> Reply:
    """Scan a batch: an outcome for each file, or a reason the batch
    can't have any ("rejected", the rules don't compile; "changed", a
    file is not the one the search was pinned to)."""
    started = time.process_time_ns()
    settings = Settings.now()
    results: List[Result] = []
    state.hashed = {}
    state.exact = True
    state.told = {}
    state.slot.batch(True)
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
            return results, ("rejected", str(exc)[:500]), {}, False, {}, (0, 0)
        state.journal.start(files)
        state.plugins.pin(job.pin)
        scanning = noted = time.monotonic()
        clean, size, disk = yarax.Outcome(yarax.NO_MATCH), 0, 0
        try:
            for name in files:
                try:
                    outcome, meta = verify_file(
                        state, job, loaded, name, settings, records
                    )
                except CandidateChanged as exc:
                    why = "changed", str(exc)
                    return results, why, {}, False, {}, (0, 0)
                row = None
                if outcome is not None and outcome.kind == yarax.MATCH:
                    row = match_row(
                        name, meta or {}, outcome.rules, outcome.context or {}
                    )
                    outcome = outcome._replace(rules=(), context=None)
                state.journal.add((name, outcome, row))
                if outcome is not None and outcome.kind == yarax.NO_MATCH:
                    size, disk = size + outcome.size, disk + outcome.disk
                    outcome = clean
                results.append((name, outcome, row))
                now = time.monotonic()
                if now - noted > 0.001:  # Not for each small file.
                    state.slot.cpu_ns.value = time.process_time_ns() - started
                    noted = now
                if now - scanning > job.share_after:
                    break
        finally:
            state.plugins.cleanup()
            state.journal.finish()
        read = size, disk
        return results, None, state.hashed, state.exact, state.told, read
    finally:
        state.slot.cpu_ns.value = time.process_time_ns() - started
        state.slot.batch(False)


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
            self.slot.cpu_ns.value = 0
            try:
                reply, lost = self._wait(job, rest, records, next_file)
            except Crowded:
                results.extend(self._finished(rest))
                results.cpu_ns += self.slot.cpu_ns.value
                results.crowded = True
                self.stop()
                return results
            except BaseException:
                self.stop()
                raise
            results.cpu_ns += self.slot.cpu_ns.value
            if reply is not None:
                if any(
                    o and o.reason in RECYCLE_AFTER for _, o, _ in reply[0]
                ):
                    # Not trusted with the next batch.
                    logging.warning(
                        "Scan process replaced after an engine fault"
                    )
                    self.stop()
                results.extend(settle(reply))
                results.hashed, results.told = reply[2], reply[4]
                results.clean = reply[5]
                # Not known of the files of a process that was lost.
                results.exact = reply[3] and len(rest) == len(files)
                return results
            self.stop()
            results.extend(lost)
            rest = rest[len(lost) :]
            if time.monotonic() - started > job.share_after:
                break
        return results

    def _wait(
        self,
        job: ScanJob,
        files: List[str],
        records: Dict[str, Found],
        next_file: Callable[[], None],
    ) -> Tuple[Optional[Reply], List[Result]]:
        """The reply of the process, or what it settled before it was
        lost."""
        assert self.conn is not None and self.process is not None
        mine = {name: records[name] for name in files if name in records}
        self.conn.send((job, files, mine))
        next_file()  # Starting the process and compiling count as one.
        on, since = None, 0.0
        while True:
            try:
                if self.conn.poll(self.POLL):
                    return self.conn.recv(), []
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
            if flight is None or flight.name is None:
                continue
            if flight.seq != on:
                on, since = flight.seq, time.monotonic()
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
            again = self.slot.read()
            if again is None or again.seq != flight.seq:
                continue
            self.process.kill()
            self.process.join(self.KILL_WAIT)
            if crowded:
                raise Crowded(flight.name)
            reason = f"watchdog:{flight.stage}"
            return None, self._lost(files, flight, yarax.TIMEOUT, reason)

    def _finished(self, files: List[str]) -> List[Result]:
        """What a process that was killed had finished of its batch."""
        saved = Journal.read(self.journal)
        done = saved[1] if saved is not None and saved[0] == files else []
        if [name for name, _, _ in done] != files[: len(done)]:
            return []
        return done

    def _lost(
        self,
        files: List[str],
        flight: Optional[InFlight],
        kind: str,
        reason: str,
    ) -> List[Result]:
        """What a lost process settled: the files it finished, and the
        one it was on with `kind`. Raises ScanError when that is nothing,
        so that a batch can't go round forever."""
        logging.error(
            "Scan process lost on %s: %s",
            (flight and flight.name) or "its batch",
            reason,
        )
        done = self._finished(files)
        lost: List[Result] = []
        if flight is not None and files[len(done) : len(done) + 1] == [
            flight.name
        ]:
            lost = [(files[len(done)], yarax.Outcome(kind, reason), None)]
        if not done and not lost:
            raise ScanError(f"The scan process was lost: {reason}")
        return done + lost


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
    added = {"changed_files", "keep_module_outputs"}
    if missing := added - {*dir(yara_x), *dir(yara_x.Scanner)}:
        raise SystemExit(
            f"The installed yara-x has no {', '.join(sorted(missing))}:"
            " install the one that third_party/yara-x builds"
        )
