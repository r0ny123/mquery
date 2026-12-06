"""The shared sweep: one pass over every indexed file, scanning for the
rules of all the searches in the sweep lane at once.

A shared sweep is a job of its own (Job.shared_sweep) whose query selects
every file, so it is pinned, selected, batched, leased and retried like
any search. Its member searches point at it (Job.sweep_id). A worker that
leases one of its batches compiles each member's rules in a YARA-X
namespace of its own, reads each file once and scans it once, and splits
the matching rules back out by namespace. Each member gets exactly what
a scan with its own rules alone would have given it:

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
on, and the next file gets a new one. A search outside the sweep scans
with the same engine, loaded with its own rules alone (see tasks).
"""

import logging
import multiprocessing
import time
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

import yara_x
from sqlmodel import col, select

from . import admission, lanes
from .config import app_config
from .db import Claim
from .jobqueue import StepTimeout
from .lib import filerecord, yarax
from .metadata import CandidateChanged
from .models.job import Job, JobStatus
from .models.match import Match


# How a file a filter plugin left out shows among a batch's exceptions.
FILTERED = "filtered"


class Member(NamedTuple):
    internal_id: int
    id: str
    raw_yara: str
    timeouts: int = 0  # Job.sweep_timeouts when the batch started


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
    """Scan bytes for several searches at once, with the outcome for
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
        self.members = list(searches)
        self.rejected: Dict[int, str] = {}
        # Each member's own scanner, compiled the first time a shared
        # scan gives no verdict.
        self.alone: Dict[int, yarax.FileScanner] = {}
        try:
            combined = self._together()
        except yarax.RuleRejected:
            # Members are admitted by YARA-X, so this is rare: find the
            # ones it rejects and leave them out.
            for member in searches:
                try:
                    yarax.compile_rules(member.raw_yara, options)
                except yarax.RuleRejected as exc:
                    self.rejected[member.internal_id] = str(exc)
            self.members = [
                m for m in searches if m.internal_id not in self.rejected
            ]
            combined = self._together() if self.members else None
        self.together = (
            self._scanner(combined.rules, namespaced=True)
            if combined is not None
            else None
        )

    def _together(self) -> yarax.Compiled:
        return compile_together(
            {namespace(m): m.raw_yara for m in self.members}, self.options
        )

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
            rules = yarax.compile_rules(member.raw_yara, self.options).rules
            self.alone[member.internal_id] = self._scanner(rules)
        return self.alone[member.internal_id]

    def scan(
        self,
        data: bytes,
        externals: Dict[str, str],
        outputs: Optional[Dict[str, bytes]] = None,
    ) -> Dict[int, yarax.Outcome]:
        """The outcome of the scan of `data` for each member. `outputs`
        are module outputs from a file record, to use instead of what
        the modules would make of `data` (see lib.filerecord)."""
        outcomes = {
            member_id: yarax.Outcome(
                yarax.ERROR, f"rule_rejected:{error}"[:200]
            )
            for member_id, error in self.rejected.items()
        }
        if self.together is None:
            return outcomes
        if outputs is not None:
            filerecord.reset()
            modules = set(self.together.rules.imports())
            outputs = {m: o for m, o in outputs.items() if m in modules}
        shared = self.together.scan(data, externals, None, outputs)
        if not shared.is_verdict:
            # A scan for one search alone would end the same, and a
            # record that can't be replayed is read instead.
            alone = len(self.members) > 1 and outputs is None
            for member in self.members:
                outcomes[member.internal_id] = (
                    self._alone(member).scan(data, externals)
                    if alone
                    else shared
                )
            return outcomes
        for member in self.members:
            prefix = namespace(member) + ":"
            rules = tuple(
                rule[len(prefix) :]
                for rule in shared.rules
                if rule.startswith(prefix)
            )
            if not rules:
                outcomes[member.internal_id] = yarax.Outcome(
                    yarax.NO_MATCH, size=shared.size
                )
                continue
            context = {
                rule[len(prefix) :]: value
                for rule, value in (shared.context or {}).items()
                if rule.startswith(prefix)
            }
            outcomes[member.internal_id] = yarax.Outcome(
                yarax.MATCH, rules=rules, context=context, size=shared.size
            )
        return outcomes


def _engine_main(conn, memory: int, *load) -> None:
    """Body of the engine process: compile the rules, then scan what it
    is sent, one file at a time, until the pipe closes."""
    if memory:
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
    scanner = SharedScanner(*load)
    conn.send(None)  # ready
    while True:
        try:
            request = conn.recv()
        except EOFError:
            return
        conn.send(scanner.scan(*request))


class EngineError(RuntimeError):
    pass


class Engine:
    """A child process that holds the compiled rules of a search, or of
    a sweep's searches, and scans for them. YARA-X keeps the GIL for as
    long as a scan takes, so a scan in the worker itself would stop its
    heartbeat, and a slow file would cost the worker its lease. Waiting
    on a pipe does not.

    One request is in the pipe at a time. Anything that interrupts the
    wait for its reply (a step timeout, a hang, a dead child) stops the
    child, so a late reply can never be read as the next file's. The
    next scan starts a new child."""

    def __init__(self) -> None:
        self.process: Optional[multiprocessing.process.BaseProcess] = None
        self.conn: Optional[Any] = None
        self.key: Optional[tuple] = None
        self.searches: List[Member] = []

    def stop(self) -> None:
        if self.process is not None:
            self.process.kill()
            self.process.join()
        self.process = self.conn = None

    def load(self, key: tuple, searches: List[Member]) -> None:
        if self.key != key:
            self.stop()
            self.key, self.searches = key, searches

    def _start(self) -> None:
        context = multiprocessing.get_context("spawn")
        self.conn, child = context.Pipe()
        config = app_config.yarax
        load = (
            config.worker_memory,
            self.searches,
            admission.options(),
            config.scan_timeout,
            config.match_cap_limit,
        )
        self.process = context.Process(
            target=_engine_main, args=(child, *load), daemon=True
        )
        self.process.start()
        child.close()
        limit = config.compile_timeout * (len(self.searches) + 1) + 60
        try:
            if not self.conn.poll(limit):
                raise EngineError("The rules did not compile in time")
            self.conn.recv()
        except BaseException as exc:
            self.stop()
            if isinstance(exc, (EOFError, OSError)):
                raise EngineError("The scan engine died loading") from exc
            raise

    def limit(self) -> int:
        """The longest one file may take: the shared scan, then each
        member alone, each with its timeout, and a margin."""
        return app_config.yarax.scan_timeout * (len(self.searches) + 1) + 60

    def scan(
        self,
        data: bytes,
        externals: Dict[str, str],
        outputs: Optional[Dict[str, bytes]] = None,
    ) -> Dict[int, yarax.Outcome]:
        """The outcome per member (see SharedScanner.scan). A scan that
        outlasts every timeout it could have, or a child that dies, is a
        timeout or an error for everyone on this file."""
        if self.process is None or not self.process.is_alive():
            self.stop()
            self._start()
        assert self.conn is not None
        try:
            self.conn.send((data, externals, outputs))
            if self.conn.poll(self.limit()):
                return self.conn.recv()
            outcome = yarax.Outcome(yarax.TIMEOUT, "hard_timeout")
        except (EOFError, OSError):
            outcome = yarax.Outcome(yarax.ERROR, "engine_died")
        except BaseException:
            self.stop()
            raise
        self.stop()
        return {m.internal_id: outcome for m in self.searches}


_engine = Engine()


def engine(job: Job, searches: List[Member]) -> Engine:
    """The worker's engine, loaded with the rules of `searches`, for an
    attempt of `job`: a sweep, or a search of its own."""
    _engine.load(
        (
            job.internal_id,
            job.attempt_no,
            tuple((m.internal_id, m.raw_yara) for m in searches),
        ),
        searches,
    )
    return _engine


def scan_file(
    agent, sweep: Job, scanner: Engine, name: str
) -> Tuple[Optional[Dict[int, yarax.Outcome]], int, Optional[str]]:
    """Fetch, read and scan one file. Returns the outcome per member,
    the bytes scanned, and the path the file was scanned from. No
    outcomes means a filter plugin left the file out."""
    from .tasks import candidate

    def everyone(outcome: yarax.Outcome) -> Dict[int, yarax.Outcome]:
        return {m.internal_id: outcome for m in scanner.searches}

    path = None
    try:
        with candidate(agent.plugins, sweep, name) as opened:
            if opened is None:
                return None, 0, None
            path, handle, _ = opened
            data = yarax.read_file(handle, app_config.yarax.max_file_size)
            outcomes = scanner.scan(
                data, yarax.externals_for(name, admission.options())
            )
    except (StepTimeout, EngineError):
        raise
    except yarax.ReadFailed as failed:
        return everyone(failed.outcome), 0, path
    except CandidateChanged as exc:
        return everyone(yarax.Outcome(yarax.ERROR, str(exc)[:200])), 0, path
    except OSError as exc:
        reason = f"open_failed:{exc.errno}"
        return everyone(yarax.Outcome(yarax.ERROR, reason)), 0, path
    except Exception:
        logging.exception("Could not fetch %s", name)
        return everyone(yarax.Outcome(yarax.ERROR, "fetch_failed")), 0, path
    return outcomes, len(data), path


def scan_batch(agent, claim: Claim, renew) -> None:
    """Scan one batch of a shared sweep for all its members, and record
    each member's matches and files without a verdict. Each file gets
    the time it can take (Engine.limit), on the step's timer and its
    deadline. A member that has timed out on lanes.SWEEP_TIMEOUTS files
    of the sweep is not scanned for any more."""
    sweep = claim.job
    files = claim.files or []
    searches = members(agent.db, sweep)
    if not searches:
        logging.info("Shared sweep %s has no searches left", sweep.id)
        agent.db.cancel_job(sweep.id)
        return
    scanner = engine(sweep, searches)
    found: Dict[int, List[Match]] = {m.internal_id: [] for m in searches}
    errored = dict.fromkeys(found, 0)
    timeouts = dict.fromkeys(found, 0)
    filtered = scanned_bytes = 0
    by_id = {m.internal_id: m for m in searches}
    # Files that were not plainly scanned: [name, outcome] for a filtered
    # file, [name, outcome, search] for a file without a verdict for one
    # search.
    exceptions: List[List[str]] = []
    deadline = time.monotonic() + claim.timeout
    try:
        for name in files:
            # The engine gives up on a file first, so the step never does.
            budget = scanner.limit() + claim.timeout
            renew(budget)
            if time.monotonic() + budget > deadline:
                agent.db.renew_deadline(claim.token, budget)
                deadline = time.monotonic() + budget
            outcomes, size, path = scan_file(agent, sweep, scanner, name)
            if outcomes is None:
                filtered += 1
                exceptions.append([name, FILTERED])
                continue
            scanned_bytes += size
            for member_id, outcome in outcomes.items():
                if outcome.kind == yarax.MATCH:
                    found[member_id].append(
                        agent.make_match(
                            by_id[member_id].id,
                            name,
                            path or name,
                            list(outcome.rules),
                            outcome.context or {},
                        )
                    )
                elif not outcome.is_verdict:
                    errored[member_id] += 1
                    # The member's own scan timed out. Not so when the
                    # engine gave up on the file for everyone.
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
            slow = [
                m
                for m in searches
                if m.timeouts + timeouts[m.internal_id] >= lanes.SWEEP_TIMEOUTS
            ]
            if slow:
                searches = [m for m in searches if m not in slow]
                if not searches:
                    break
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
        fan_out={
            member_id: (
                found[member_id],
                errored[member_id],
                timeouts[member_id],
            )
            for member_id in found
        },
    )
