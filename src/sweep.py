"""The shared sweep: one pass over the indexed files, scanning for the
rules of all the searches in the sweep lane at once.

A shared sweep is a job of its own (Job.shared_sweep) whose query selects
every file, so it is pinned, selected, batched, leased and retried like
any search. Its member searches point at it (Job.sweep_id). A worker that
leases one of its batches asks the index which of its files each
member's own query selects, and reads only the files that at least one
member selects: the union of their candidates, once each, in catalog id
order. It compiles each member's rules in a YARA-X namespace of its own,
scans each file once, and splits the matching rules back out by
namespace. A file counts only for the members that select it. Each
member gets exactly what a search with its own rules alone would have
given it:

- global rules only apply within their namespace, and private rules are
  never reported, so they behave as they do alone;
- externals take their values from the file's name, the same for all;
- when the shared scan gives no verdict (it timed out, say), the file is
  scanned again for each member alone, so a slow rule costs its own
  search a timeout and nobody else anything. Each file is given the time
  that takes. A member whose own scan times out on
  lanes.SWEEP_TIMEOUTS files of the sweep leaves it and ends incomplete
  on its own.

A file that gets no verdict for a member (a timeout, a file that can't be
read or that changed after the sweep was pinned) counts against that
member, which then ends incomplete instead of done.

The scans run in a child process (Engine), so a slow file never holds up
the worker's heartbeat. A child that dies or hangs costs the file it was
on, and the next file gets a new one.
"""

import logging
import multiprocessing
import threading
import time
from collections import Counter
from contextlib import closing
from typing import (
    AbstractSet,
    Any,
    Callable,
    Dict,
    Generator,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
    overload,
)

import yara_x
from sqlmodel import col, select

from . import admission, lanes
from .config import app_config
from .db import FILTERED, Claim
from .huntcertificate import INDEX_EXCLUDED
from .jobqueue import StepTimeout
from .lib import indexbackend, learned, yarax
from .metadata import CandidateChanged
from .models.job import Job, JobStatus
from .models.match import NewMatch
from .models.yarax import YaraxJob
from .scanworker import as_registered


class Member(NamedTuple):
    internal_id: int
    id: str
    raw_yara: str
    timeouts: int = 0  # Job.sweep_timeouts when the batch started
    learns: Optional[List[str]] = None  # Job.learns


Externals = Mapping[str, str | bytes]
Outcomes = dict[int, yarax.Outcome]


class ScanPath(NamedTuple):
    path: str
    name: str
    pin: int
    max_size: int
    stored: bool
    raw_stamp: Optional[str] = None
    skip: AbstractSet[int] = frozenset()  # members not to scan it for


class ScanResult(NamedTuple):
    outcomes: Outcomes
    size: int = 0
    disk: int = 0
    digest: Optional[str] = None
    told: Dict[str, Optional[str]] = {}  # see scanworker.ScanResults


def namespace(member: Member) -> str:
    return f"search_{member.internal_id}"


def members(db, sweep: Job) -> List[Member]:
    """The searches the sweep still scans for."""
    with db.session() as session:
        rows = session.exec(
            select(Job.internal_id, Job.id, Job.raw_yara, Job.sweep_timeouts)
            .where(Job.sweep_id == sweep.internal_id)
            .where(Job.status == JobStatus.processing)
            .order_by(col(Job.internal_id))
            .add_columns(col(Job.learns))
        ).all()
    return [Member(*row) for row in rows]


def compile_together(
    sources: Dict[str, str], options: yarax.Options
) -> yarax.Compiled:
    """One ruleset with each source in a namespace of its own, compiled
    the way compile_rules compiles one."""
    compiler = yara_x.Compiler(
        relaxed_re_syntax=options.legacy_regex,
        error_on_slow_pattern=True,
        includes_enabled=False,
    )
    for name in options.externals:
        compiler.define_global(name, "")
    try:
        for name, source in sources.items():
            compiler.new_namespace(name)
            compiler.add_source(source)
        rules = compiler.build()
    except yara_x.CompileError as exc:
        raise yarax.RuleRejected(str(exc), list(compiler.errors())) from exc
    return yarax.Compiled(rules, b"", "", len(compiler.warnings()), 0.0)


class SharedScanner:
    """Scan a buffer for several searches at once, with the outcome for
    each the same as a scan for it alone."""

    def __init__(
        self,
        searches: List[Member],
        options: yarax.Options,
        timeout: int,
        cap_limit: int = 0,
    ) -> None:
        self.options = options
        self.timeout = timeout
        self.cap_limit = cap_limit
        self.searches = self.members = list(searches)
        self.rejected: Dict[int, str] = {}
        wanted = {name for m in searches for name in m.learns or ()}
        self.learns = learned.told_as(wanted)
        self.told: Dict[str, Optional[str]] = {}  # by the last shared scan
        # Each member's own scanner, compiled the first time a shared
        # scan gives no verdict.
        self.alone: Dict[int, yarax.FileScanner] = {}
        try:
            combined = self._together() if self.members else None
        except yarax.RuleRejected:
            # Members are admitted by YARA-X, so this is rare: find the
            # ones it rejects and leave them out.
            for member in searches:
                try:
                    yarax.compile_rules(
                        member.raw_yara, options, serialize=False
                    )
                except yarax.RuleRejected as exc:
                    self.rejected[member.internal_id] = str(exc)
            self.members = [
                m for m in searches if m.internal_id not in self.rejected
            ]
            combined = self._together() if self.members else None
        self.together = (
            self._scanner(
                combined.rules, namespaced=True, learns=bool(self.learns)
            )
            if combined is not None
            else None
        )

    def _together(self) -> yarax.Compiled:
        sources = {namespace(m): m.raw_yara for m in self.members}
        if self.learns:
            sources["teller"] = yarax.teller(self.learns)
        return compile_together(sources, self.options)

    def _scanner(self, rules, **kwargs) -> yarax.FileScanner:
        return yarax.FileScanner(
            rules,
            self.options,
            timeout=self.timeout,
            cap_limit=self.cap_limit,
            **kwargs,
        )

    def _alone(self, member: Member) -> yarax.FileScanner:
        if member.internal_id not in self.alone:
            rules = yarax.compile_rules(
                member.raw_yara, self.options, serialize=False
            ).rules
            self.alone[member.internal_id] = self._scanner(rules)
        return self.alone[member.internal_id]

    def scan(
        self,
        data: bytes | memoryview,
        externals: Externals,
        skip: AbstractSet[int] = frozenset(),
    ) -> Outcomes:
        """The outcome of the scan of `data` for each member, but those
        in `skip`."""
        outcomes = {
            member_id: yarax.Outcome(
                yarax.ERROR, f"rule_rejected:{error}"[:200]
            )
            for member_id, error in self.rejected.items()
            if member_id not in skip
        }
        if self.together is None:
            return outcomes
        members = [m for m in self.members if m.internal_id not in skip]
        shared = self.together.scan(data, externals)
        self.told = self.together.told if shared.is_verdict else {}
        if not shared.is_verdict:
            # A member alone in the shared scan would get the same again.
            for member in members:
                outcomes[member.internal_id] = (
                    shared
                    if len(self.members) == 1
                    else self._alone(member).scan(data, externals)
                )
            return outcomes
        # Most files match for few members, if any: those that did not
        # share one outcome, which also pickles once.
        no_match = yarax.Outcome(yarax.NO_MATCH, size=shared.size)
        matched: Dict[str, List[str]] = {}
        for rule in shared.rules:
            space, _, name = rule.partition(":")
            matched.setdefault(space, []).append(name)
        for member in members:
            rules = tuple(matched.get(namespace(member), ()))
            if not rules:
                outcomes[member.internal_id] = no_match
                continue
            prefix = namespace(member) + ":"
            context = {
                rule[len(prefix) :]: value
                for rule, value in (shared.context or {}).items()
                if rule.startswith(prefix)
            }
            outcomes[member.internal_id] = yarax.Outcome(
                yarax.MATCH, rules=rules, context=context, size=shared.size
            )
        return outcomes


def _digest(
    fd: int, info, data: bytes | memoryview, outcomes: Outcomes
) -> Optional[str]:
    """The sha256 of the bytes scanned, when they matched for anyone:
    from the buffer, as the file may be gone or another by the time the
    match is recorded. The matches get the file's type."""
    matched = [k for k, o in outcomes.items() if o.kind == yarax.MATCH]
    if not matched:
        return None
    kind = yarax.file_type(data)
    for key in matched:
        outcomes[key] = outcomes[key]._replace(file_type=kind)
    return yarax.digest(fd, info, data)


class Patched:
    """A full build with a few searches changed since: those that are
    new or changed scan in a small build of their own, beside the full
    build, which leaves out what changed or went. Each search has a
    namespace of its own, so this scans exactly as a full build of the
    searches would."""

    told: Dict[str, Optional[str]] = {}  # A live hunt learns nothing.

    def __init__(
        self, base: SharedScanner, changed: List[Member], drop: Set[int]
    ) -> None:
        self.base, self.drop = base, drop
        self.delta = SharedScanner(
            changed, base.options, base.timeout, base.cap_limit
        )
        self.searches = [
            m for m in base.searches if m.internal_id not in drop
        ] + self.delta.searches

    def scan(
        self,
        data: bytes | memoryview,
        externals: Externals,
        skip: AbstractSet[int] = frozenset(),
    ) -> Outcomes:
        outcomes = self.base.scan(data, externals, self.drop | skip)
        outcomes.update(self.delta.scan(data, externals, skip))
        return outcomes


def patch(
    base: SharedScanner,
    limit: int,
    searches: List[Member],
    options: yarax.Options,
    timeout: int,
    cap_limit: int = 0,
) -> Union[SharedScanner, Patched, None]:
    """`base` patched to scan for `searches`, or None when the new and
    changed sources come to more than `limit` bytes."""
    if (options, timeout, cap_limit) != (
        base.options,
        base.timeout,
        base.cap_limit,
    ):
        return None
    old = {(m.internal_id, m.raw_yara) for m in base.searches}
    new = {(m.internal_id, m.raw_yara) for m in searches}
    if old == new:
        return base
    changed = [m for m in searches if (m.internal_id, m.raw_yara) not in old]
    if sum(len(m.raw_yara) for m in changed) > limit:
        return None
    return Patched(base, changed, {key for key, _ in old - new})


def scan_path(
    scanner: Union[SharedScanner, Patched],
    request: ScanPath,
    externals: Externals,
) -> ScanResult:
    """Check, read and scan the local file `request` names with
    `scanner`. A file that can't be opened or read is an error for every
    search."""
    from .tasks import open_candidate

    path, name, pin, max_size, stored, raw_stamp, skip = request
    try:
        with open_candidate(
            0 if stored else pin, name, path, raw_stamp, stored
        ) as (
            _,
            fd,
            info,
        ):
            with yarax.scan_open(fd, info, max_size, stored) as data:
                outcomes = scanner.scan(data, externals, skip)
                digest = _digest(fd, info, data, outcomes)
                exact = path == name and as_registered(info, raw_stamp, stored)
                told = scanner.told if exact else {}
                return ScanResult(
                    outcomes, len(data), info.st_size, digest, told
                )
    except yarax.ReadFailed as exc:
        outcome = exc.outcome
    except CandidateChanged as exc:
        outcome = yarax.Outcome(yarax.ERROR, str(exc)[:200])
    except OSError as exc:
        outcome = yarax.Outcome(yarax.ERROR, f"open_failed:{exc.errno}")
    except ValueError as exc:  # a path the OS can't take, e.g. a NUL
        outcome = yarax.Outcome(yarax.ERROR, f"fetch_failed:{exc}"[:200])
    return ScanResult(
        {
            m.internal_id: outcome
            for m in scanner.searches
            if m.internal_id not in skip
        }
    )


def _engine_main(conn) -> None:
    """Body of the engine process: compile the rules it is sent, then
    scan the files it is sent, a list at a time with a reply for each,
    until the pipe closes. Anything but a list brings other rules: a
    small change is patched onto the last full build, anything else is
    compiled in full. The reply says whether the rules are patched."""
    base = scanner = SharedScanner(*conn.recv())
    conn.send(False)  # ready
    while True:
        try:
            message = conn.recv()
        except EOFError:
            return
        if not isinstance(message, list):
            limit, load = message
            scanner = patch(base, limit, *load) if limit else None
            if scanner is None:
                base = scanner = SharedScanner(*load)
            conn.send(scanner is not base)
            continue
        for request, externals, *skip in message:
            started = time.process_time_ns()
            result = (
                scan_path(scanner, request, externals)
                if isinstance(request, ScanPath)
                else scanner.scan(request, externals, *skip)
            )
            conn.send((result, time.process_time_ns() - started))


def _send(conn, message) -> None:
    try:
        conn.send(message)
    except OSError:
        pass  # the child was stopped


class EngineError(RuntimeError):
    pass


class Engine:
    """A child process that holds a sweep's compiled rules and scans for
    it. The worker can renew its lease while the child reads and scans,
    and can stop a child that gets stuck.

    A scan sends the child a list of files and reads a reply for each.
    Anything that interrupts the wait for a reply (a step timeout, a hang,
    a dead child) stops the child, so a late reply can never be read as
    the next file's. The next scan starts a new child.

    With `patch_limit`, a change of up to that many bytes of new or
    changed rules is patched onto the child's last full build, which
    takes a moment, and a second child compiles the full build in the
    background. A later load swaps it in once it is ready."""

    def __init__(self, patch_limit: int = 0) -> None:
        self.cpu_ns = 0  # Scan CPU time of the child, all along.
        self.patch_limit = patch_limit
        self.process: Optional[multiprocessing.process.BaseProcess] = None
        self.conn: Optional[Any] = None
        self.patched = False
        self.next: Optional[tuple] = None  # (process, conn) of a full build
        self.key: Optional[tuple] = None
        self.searches: List[Member] = []

    def stop(self) -> None:
        if self.process is not None:
            self.process.kill()
            self.process.join()
        self.process = self.conn = None
        self.patched = False
        self._drop_next()

    def _drop_next(self) -> None:
        if self.next is not None:
            self.next[0].kill()
            self.next[0].join()
        self.next = None

    def load(self, key: tuple, searches: List[Member]) -> None:
        """Scan for `searches` from now on. A running child compiles
        them in place, which is much quicker than starting a new one."""
        changed = self.key != key
        self.key, self.searches = key, searches
        try:
            if self._swap() or not changed:
                return
            if self.process is None or not self.process.is_alive():
                self.stop()
                return
            self._reload()
        except BaseException:
            # Even a step timeout: a child left with older rules must
            # not answer under the new key.
            self.stop()
            raise

    def _reload(self) -> None:
        self.patched = self._ready((self.patch_limit, self._load()))
        if not self.patched:
            self._drop_next()
        elif self.next is None:
            self.next = self._spawn()

    def _swap(self) -> bool:
        """Put the full build in place of the running child once it is
        ready, patched to the current searches. A full build that died
        is dropped, and so is a swap that fails: the next scan starts a
        new child."""
        if self.next is None:
            return False
        process, conn = self.next
        if not conn.poll(0) and process.is_alive():
            return False
        try:
            conn.recv()
        except (EOFError, OSError):
            self._drop_next()
            if self.patched:
                self.next = self._spawn()  # try the full build again
            return False
        self.next = None
        if self.process is not None:
            self.process.kill()
            self.process.join()
        self.process, self.conn = process, conn
        try:
            self._reload()
        except EngineError:
            pass
        return True

    def _load(self) -> tuple:
        config = app_config.yarax
        return (
            self.searches,
            admission.options(),
            config.scan_timeout,
            config.match_cap_limit,
        )

    def _spawn(self) -> tuple:
        """A new child, compiling the searches. The rules take as long to
        send as the child takes to start, so a thread sends them."""
        context = multiprocessing.get_context("spawn")
        conn, child = context.Pipe()
        process = context.Process(
            target=_engine_main, args=(child,), daemon=True
        )
        process.start()  # only a started process is ours to stop
        child.close()
        threading.Thread(
            target=_send, args=(conn, self._load()), daemon=True
        ).start()
        return process, conn

    def _start(self) -> None:
        self.process, self.conn = self._spawn()
        self._ready()

    def _ready(self, request: Optional[tuple] = None) -> bool:
        """Send the child `request`, if any, and wait for it to compile its
        rules. Anything in between stops the child, so a late "ready" is
        never read as a scan's reply. Gives whether the rules are
        patched."""
        assert self.conn is not None
        config = app_config.yarax
        limit = config.compile_timeout * (len(self.searches) + 1) + 60
        try:
            if request is not None:
                self.conn.send(request)
            if not self.conn.poll(limit):
                raise EngineError("The sweep's rules did not compile in time")
            return self.conn.recv()
        except BaseException as exc:
            self.stop()
            if isinstance(exc, (EOFError, OSError)):
                raise EngineError("The sweep's engine died loading") from exc
            raise

    def limit(self) -> int:
        """The longest one file may take: the shared scan (two while
        patched), then each member alone, each with its timeout, and a
        margin."""
        shared = 1 + self.patched
        return (
            app_config.yarax.scan_timeout * (len(self.searches) + shared) + 60
        )

    @overload
    def scan(self, data: ScanPath, externals: Externals) -> ScanResult: ...

    @overload
    def scan(
        self,
        data: bytes,
        externals: Externals,
        skip: AbstractSet[int] = frozenset(),
    ) -> Outcomes: ...

    def scan(
        self,
        data: ScanPath | bytes,
        externals: Externals,
        skip: AbstractSet[int] = frozenset(),
    ) -> ScanResult | Outcomes:
        """The outcome per member."""
        request = (data, externals, skip) if skip else (data, externals)
        return next(self.scan_many([request]))

    def scan_many(
        self, requests: Sequence[tuple]
    ) -> Generator[ScanResult | Outcomes, None, None]:
        """The outcome per member for each request, in order. The child
        gets them all at once and answers each as it is done, so it never
        waits for the worker. A file that outlasts every timeout it could
        have, or a child that dies, is a timeout or an error for everyone
        on that file, and the files after it go to a new child. A caller
        that stops early while the child still owes replies stops it."""
        while requests:
            if self.process is None or not self.process.is_alive():
                self.stop()
                self._start()
            assert self.conn is not None
            owed = len(requests)
            outcome = yarax.Outcome(yarax.ERROR, "engine_died")
            try:
                self.conn.send(requests)
                for _ in requests:
                    if not self.conn.poll(self.limit()):
                        outcome = yarax.Outcome(yarax.TIMEOUT, "hard_timeout")
                        break
                    result, cpu_ns = self.conn.recv()
                    owed -= 1
                    self.cpu_ns += cpu_ns
                    yield result
            except (EOFError, OSError):
                pass
            finally:
                if owed:
                    self.stop()
            if not owed:
                return
            lost = len(requests) - owed
            outcomes = {m.internal_id: outcome for m in self.searches}
            yield (
                ScanResult(outcomes)
                if isinstance(requests[lost][0], ScanPath)
                else outcomes
            )
            requests = requests[lost + 1 :]


_engine = Engine()


def engine(sweep: Job, searches: List[Member]) -> Engine:
    _engine.load(
        (
            sweep.internal_id,
            sweep.attempt_no,
            tuple((m.internal_id, m.raw_yara) for m in searches),
        ),
        searches,
    )
    return _engine


Scanned = Tuple[Optional[Outcomes], int, int, Optional[str], Optional[str]]
# Local files sent to the engine in one request.
CHUNK = 64


def scan_file(
    agent,
    sweep: Job,
    scanner: Engine | SharedScanner | Patched,
    name: str,
    source: Optional[str] = None,
) -> Scanned:
    """Fetch, read and scan one file, a stored sample added from `source`
    when there is one. Returns the outcome per member, the bytes scanned,
    the bytes read from disk, the scanned path and, for a file that
    matched, the sha256 of the bytes scanned. No outcomes means a filter
    plugin left the file out."""
    stored = {name: source} if source is not None else {}
    return next(scan_files(agent, sweep, scanner, [name], stored))[1]


def _failure(exc: Exception, name: str) -> yarax.Outcome:
    if isinstance(exc, (StepTimeout, EngineError)):
        raise exc
    if isinstance(exc, yarax.ReadFailed):
        return exc.outcome
    if isinstance(exc, CandidateChanged):
        return yarax.Outcome(yarax.ERROR, str(exc)[:200])
    if isinstance(exc, OSError):
        return yarax.Outcome(yarax.ERROR, f"open_failed:{exc.errno}")
    logging.exception("Could not fetch %s", name)
    return yarax.Outcome(yarax.ERROR, "fetch_failed")


def scan_files(
    agent,
    sweep: Job,
    scanner: Engine | SharedScanner | Patched,
    names: List[str],
    stored: Mapping[str, str],
    progress: Callable[[], None] = lambda: None,
    raw_stamps: Optional[Mapping[str, str]] = None,
    skips: Sequence[AbstractSet[int]] = (),
    told: Optional[Dict[str, Dict[str, Optional[str]]]] = None,
) -> Generator[Tuple[str, Scanned], None, None]:
    """(name, what scan_file gives) for each of `names`, in order;
    `stored` has the sources of those that are stored samples, `skips`
    (when given) the members not to scan each one for. `told` gets what
    YARA-X told of the files scanned as they were registered. Local files
    go to the engine CHUNK at a time, so it reads and scans the next one
    while the worker records the last. `progress` is called before each
    file is fetched. The filter plugins' files of a chunk are cleaned up
    once it is through. Close this before the engine loads other rules."""
    from .tasks import job_pin, open_candidate

    pin = job_pin(sweep)
    stamps = raw_stamps or {}
    max_size = app_config.yarax.max_file_size
    options = admission.options()
    for start in range(0, len(names), CHUNK):
        chunk = names[start : start + CHUNK]
        # What scan_file gives for each name, or None for a local file,
        # which the engine reads.
        entries: List[Optional[Scanned]] = []
        requests: List[Tuple[ScanPath, Externals]] = []
        for offset, name in enumerate(chunk, start):
            skip = skips[offset] if skips else frozenset()
            source = stored.get(name)
            path = None
            progress()
            try:
                path = agent.plugins.filter(name)
                if path is None:
                    entries.append((None, 0, 0, None, None))
                    continue
                externals = yarax.externals_for(source or name, options)
                is_stored = source is not None
                file_pin = 0 if is_stored else pin
                stamp = None if is_stored else stamps.get(name)
                request = ScanPath(
                    path, name, file_pin, max_size, is_stored, stamp, skip
                )
                if not name.startswith("s3://"):
                    entries.append(None)
                    requests.append((request, externals))
                    continue
                with open_candidate(
                    file_pin, name, path, stamp, is_stored
                ) as (
                    _,
                    fd,
                    info,
                ):
                    data, _ = yarax.read_open(
                        fd, info, max_size, stored=request.stored
                    )
                    outcomes = scanner.scan(data, externals, skip)
                    digest = _digest(fd, info, data, outcomes)
                entries.append(
                    (outcomes, len(data), info.st_size, path, digest)
                )
            except Exception as exc:
                outcome = _failure(exc, name)
                outcomes = {m.internal_id: outcome for m in scanner.searches}
                entries.append((outcomes, 0, 0, path, None))
        results = (
            scanner.scan_many(requests)
            if isinstance(scanner, Engine)
            else (scan_path(scanner, *request) for request in requests)
        )
        paths = (request.path for request, _ in requests)
        with closing(results):
            for name, entry in zip(chunk, entries, strict=True):
                if entry is None:
                    result = next(results)
                    assert isinstance(result, ScanResult)
                    outcomes, size, disk, digest, known = result
                    if told is not None and known:
                        told[name] = known
                    entry = (outcomes, size, disk, next(paths), digest)
                yield name, entry
        agent.plugins.cleanup()


# What admissions read, by worker group, generation and member (its
# random id, never reused), with the bytes it holds: a member's query
# and a generation never change.
_admits: Dict[Tuple[str, int, str], Tuple[Callable[[int], bool], int]] = {}
# Bytes of ids kept per process, and the share of a step's time the
# selects of one batch may take. A member past either takes every file.
ADMITS_BYTES = 256 << 20
ADMITS_TIME = 0.5


def admissions(
    agent, claim: Claim, searches: List[Member]
) -> Dict[int, Callable[[int], bool]]:
    """For each member, whether its own search would select a catalog
    id: the index's answer to its query on the sweep's pin, read once
    per process. A member left out takes every file, as all do on a
    worker whose filters change bytes, where its own select would take
    every file too. So does a member whose select fails, or does not fit
    in the bytes kept; one there was no time for this batch is tried in
    the next."""
    generation = claim.generation_id
    if agent.plugins.changes_bytes or generation is None:
        return {}
    group = agent.group_id
    keys = {m.internal_id: (group, generation, m.id) for m in searches}
    for key in set(_admits) - set(keys.values()):
        del _admits[key]
    missing = [
        m.internal_id for m in searches if keys[m.internal_id] not in _admits
    ]
    # A step without a timeout gives the selects none either.
    share = claim.timeout * ADMITS_TIME if claim.timeout > 0 else 1e9
    deadline = time.monotonic() + share

    def remaining_ms() -> int:
        ms = int((deadline - time.monotonic()) * 1000)
        if ms <= 0:
            raise indexbackend.BackendError("No time left for the select")
        return ms

    if missing:
        with agent.db.session() as session:
            for job, admitted in session.exec(
                select(Job, YaraxJob)
                .outerjoin(YaraxJob, col(YaraxJob.job_id) == Job.internal_id)
                .where(col(Job.internal_id).in_(missing))
            ).all():
                if deadline <= time.monotonic():
                    break
                ir = indexbackend.resolve_ursadb_ir(job, admitted)
                try:
                    found, size = indexbackend.admits(
                        session, group, generation, ir, remaining_ms
                    )
                except indexbackend.BackendError:
                    logging.exception("Search %s scans every file", job.id)
                    found, size = (lambda id: True), 0
                if size + sum(n for _, n in _admits.values()) > ADMITS_BYTES:
                    found, size = (lambda id: True), 0
                _admits[keys[job.internal_id]] = (found, size)
    return {id: _admits[key][0] for id, key in keys.items() if key in _admits}


def scan_batch(agent, claim: Claim, renew) -> None:
    """Scan one batch of a shared sweep for all its members, and record
    each member's matches and files without a verdict. A file counts
    only for the members whose own search would have selected it (see
    admissions): the others count it as excluded by the index, and a
    file no member selects is not read at all. Each file gets the time
    it can take (Engine.limit), on the step's timer and its deadline. A
    member that has timed out on lanes.SWEEP_TIMEOUTS files of the sweep
    is not scanned for any more."""
    started = time.monotonic_ns()
    sweep = claim.job
    files = claim.files or []
    searches = members(agent.db, sweep)
    if not searches:
        logging.info("Shared sweep %s has no searches left", sweep.id)
        agent.db.cancel_job(sweep.id)
        return
    keep = agent.db.deadline_keeper(claim.token, claim.timeout, renew)
    keep(claim.timeout)
    ids = claim.ids or [None] * len(files)
    admit = admissions(agent, claim, searches) if claim.ids else {}
    found: Dict[int, List[NewMatch]] = {m.internal_id: [] for m in searches}
    errored = dict.fromkeys(found, 0)
    timeouts = dict.fromkeys(found, 0)
    counts: dict[int, Counter[str]] = {id: Counter() for id in found}
    # The members each file is not for, and the files to read.
    skips = [
        frozenset(
            m
            for m, wanted in admit.items()
            if cid is not None and not wanted(cid)
        )
        for cid in ids
    ]
    for skip in skips:
        for member_id in skip:
            counts[member_id][INDEX_EXCLUDED] += 1
    todo = [i for i, skip in enumerate(skips) if len(skip) < len(found)]
    scanner = engine(sweep, searches)
    cpu_ns = scanner.cpu_ns
    filtered = scanned_bytes = read_bytes = timed_out = 0
    by_id = {m.internal_id: m for m in searches}
    # Files that were not plainly scanned: [name, outcome] for a filtered
    # file, [name, outcome, search] for a file without a verdict for one
    # search.
    exceptions: List[List[str]] = []
    names = [files[i] for i in todo]
    stored, raw_stamps, _ = agent.db.sources_and_stamps(
        names,
        agent.group_id,
        claim.tail_watermark,
        claim.ids and [claim.ids[i] for i in todo],
    )
    told: Dict[str, Dict[str, Optional[str]]] = {}

    def next_file() -> None:
        # The engine gives up on a file first, so the step never does.
        keep(scanner.limit() + claim.timeout)

    position = 0
    slow: List[Member] = []
    try:
        while searches and position < len(todo):
            next_file()
            with closing(
                scan_files(
                    agent,
                    sweep,
                    scanner,
                    names[position:],
                    stored,
                    next_file,
                    raw_stamps,
                    [skips[i] for i in todo[position:]],
                    told,
                )
            ) as results:
                for name, (outcomes, size, disk, path, digest) in results:
                    index = todo[position]
                    cid, skip = ids[index], skips[index]
                    position += 1
                    if outcomes is None:
                        filtered += 1
                        exceptions.append([name, FILTERED])
                        for member in searches:
                            if member.internal_id not in skip:
                                counts[member.internal_id][FILTERED] += 1
                        next_file()
                        continue
                    scanned_bytes += size
                    read_bytes += disk
                    before = sum(timeouts.values())
                    for member_id, outcome in outcomes.items():
                        if member_id in skip:
                            continue
                        counts[member_id][outcome.kind] += 1
                        if outcome.kind == yarax.MATCH:
                            assert digest is not None
                            found[member_id].append(
                                agent.make_match(
                                    by_id[member_id].id,
                                    name,
                                    path or name,
                                    list(outcome.rules),
                                    outcome.context or {},
                                    digest,
                                    cid,
                                    outcome.file_type,
                                )
                            )
                        elif not outcome.is_verdict:
                            errored[member_id] += 1
                            # The member's own scan timed out. Not so when
                            # the engine gave up on the file for everyone.
                            timeouts[member_id] += (
                                outcome.kind == yarax.TIMEOUT
                                and outcome.reason != "hard_timeout"
                            )
                            exceptions.append(
                                [
                                    name,
                                    f"{outcome.kind}:{outcome.reason}"[:200],
                                    by_id[member_id].id,
                                ]
                            )
                    # Files a member's own scan timed out on, once each.
                    timed_out += sum(timeouts.values()) > before
                    slow = [
                        m
                        for m in searches
                        if m.timeouts + timeouts[m.internal_id]
                        >= lanes.SWEEP_TIMEOUTS
                    ]
                    if slow:
                        break
                    next_file()
            if slow:
                # Closed above, so the engine owes no replies.
                searches = [m for m in searches if m not in slow]
                slow = []
                if searches:
                    scanner = engine(sweep, searches)
    finally:
        agent.plugins.cleanup()
    agent.db.acknowledge_batch(
        sweep.id,
        claim.token,
        [],
        filtered,
        exceptions,
        scanned_bytes,
        timeouts=timed_out,
        scan_cpu_ns=scanner.cpu_ns - cpu_ns,
        scan_ns=time.monotonic_ns() - started,
        read_bytes=read_bytes,
        outcome_counts={str(id): dict(tally) for id, tally in counts.items()},
        fan_out={
            member_id: (
                found[member_id],
                errored[member_id],
                timeouts[member_id],
            )
            for member_id in found
        },
    )
    if not agent.plugins.changes_bytes:
        agent.db.save_told(claim, told)
