"""Fault cases: whole searches through a scratch ursadb, a Postgres queue,
the mquery web server and its daemon, each with one fault injected.

Each case says how its search has to end: done with exactly the files
YARA-X matches, or incomplete with an error that names the fault. So a
fault that never fires fails its case, and so does a search that ends done
short of the YARA-X matches, matches a file YARA-X does not, or never ends.

  python tools/equiv/ursadb_coverage.py faults --ursadb ~/ursadb/build \\
      --work /tmp/faults --database-url postgresql://localhost/mquery_faults

Everything in that database is dropped. The corpus is generated, and files
are read, never executed. Results go to WORK/faults.json, the output of
the servers to WORK/stack.log.
"""

import json
import os
import random
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Callable, Dict, NamedTuple, Optional

import yara_x

from check import REPO
from ursadb_coverage import Ursadb, free_port

PROBE = b"mquery-fault-probe"
# A regex with a one byte atom: YARA-X takes a few seconds on a batch of
# "abab..." files, long enough for a kill to land while a batch is being
# scanned.
RULES = {
    "probe": 'rule probe { strings: $p = "mquery-fault-probe" condition: $p }',
    "slow": 'rule slow { strings: $p = "mquery-fault-probe" '
    "$s = /a[ab]{0,30}c/ condition: $p and $s }",
}
BATCH = 50  # db.BATCH_SIZE
WORKERS = 2
FINISH_WITHIN = 90  # seconds a search may take, retries included
# YARA-X can't certify a file whose size + 2 is over its match cap.
YARAX_CAP = 65536


def make_corpus(root, seed):
    """Big "abab" files and small ones with the probe, about half of each
    with something the slow regex matches, and decoys without it."""
    rng = random.Random(seed)
    filler = bytes(range(ord("d"), ord("z") + 1))
    os.makedirs(root, exist_ok=True)
    paths = []

    def put(name, data):
        path = os.path.join(root, name)
        with open(path, "wb") as fh:
            fh.write(data)
        paths.append(path)

    def plant(data, extra):
        for piece in (PROBE, b"abc")[: 1 + extra]:
            at = rng.randrange(len(data))
            data = data[:at] + piece + data[at:]
        return data

    for i in range(200):
        put(f"big{i:03}", plant(b"ab" * 96 * 1024, i % 2))
    for i in range(20):
        small = bytes(rng.choice(filler) for _ in range(2048))
        put(f"small{i:02}", plant(small, i % 2))
    for i in range(40):
        put(f"other{i:02}", rng.randbytes(4096))
    return paths


def positives(paths):
    """{rule: the files YARA-X matches}."""
    out = {}
    for name, src in RULES.items():
        scanner = yara_x.Scanner(yara_x.compile(src))
        out[name] = {p for p in paths if scanner.scan_file(p).matching_rules}
    return out


def sql(url, statement):
    """Run one statement and return its first value, if it has one."""
    import sqlalchemy

    engine = sqlalchemy.create_engine(url)
    try:
        with engine.begin() as conn:
            result = conn.execute(sqlalchemy.text(statement))
            return result.scalar() if result.returns_rows else None
    finally:
        engine.dispose()


def children(pid):
    """The direct children of a process. The daemon forks its workers from
    its main thread, which is what makes them show up here."""
    try:
        with open(f"/proc/{pid}/task/{pid}/children") as fh:
            return [int(c) for c in fh.read().split()]
    except OSError:
        return []


class Stack:
    """The web server and the daemon of one case, with its environment.
    Each runs in a session of its own, which close() kills whole."""

    def __init__(self, work, name, database_url, backend, env):
        pkg = os.path.join(work, "pkg")
        os.makedirs(pkg, exist_ok=True)
        link = os.path.join(pkg, "mquery")
        if not os.path.islink(link):
            os.symlink(os.path.join(REPO, "src"), link)
        self.env = dict(
            os.environ,
            PYTHONPATH=pkg,
            DATABASE_URL=database_url,
            MQUERY_BACKEND=backend,
            QUEUE_LEASE="3",
            **env,
        )
        self.log = open(os.path.join(work, "stack.log"), "a")
        self.log.write(f"=== case {name} ===\n")
        self.log.flush()
        self.procs = []
        try:
            self._start_web()
            self.start_daemon()
        except BaseException:
            self.close()
            raise

    def _spawn(self, *args):
        proc = subprocess.Popen(
            [sys.executable, "-m", *args],
            env=self.env,
            stdout=self.log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        self.procs.append(proc)
        return proc

    def _start_web(self):
        """The web server, which brings the schema up to date. A port taken
        between picking and binding it means another try."""
        for _ in range(3):
            self.port = free_port()
            web = self._spawn(
                "uvicorn", "mquery.app:app", "--port", str(self.port)
            )
            deadline = time.time() + 60
            while web.poll() is None and time.time() < deadline:
                try:
                    self.call("GET", "/api/server")
                    return
                except OSError:
                    time.sleep(0.3)
        raise RuntimeError("the web server did not start")

    def start_daemon(self):
        self.daemon = self._spawn("mquery.daemon", "--scale", str(WORKERS))

    def close(self):
        for proc in self.procs:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
        self.log.close()

    def call(self, method, path, body=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            method=method,
            data=body and json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)

    def submit(self, rule, **extra):
        body = dict(raw_yara=rule, method="query", taints=None, **extra)
        deadline = time.time() + 60
        while True:
            try:
                return self.call("POST", "/api/query", body)["query_hash"]
            except urllib.error.HTTPError as e:
                # 503 until the daemon has registered its worker group.
                if e.code != 503 or time.time() > deadline:
                    raise
                time.sleep(0.5)

    def job(self, job_id):
        return self.call("GET", f"/api/job/{job_id}")

    def matches(self, job_id):
        out, after = set(), ""
        while True:
            page = self.call("GET", f"/api/matches/{job_id}?limit=500{after}")
            out.update(m["file"] for m in page["matches"])
            if page["next_cursor"] is None:
                return out
            after = f"&after={page['next_cursor']}"


def mid_batch(stack, job_id):
    """Wait until both workers hold a scan batch, and a little more, so
    that they are in the middle of it. False if that never happens."""
    deadline = time.time() + 60
    while time.time() < deadline:
        job = stack.job(job_id)
        if job["finished"] is not None:
            return False
        if job["files_in_progress"] >= WORKERS * BATCH:
            time.sleep(0.5)
            return stack.job(job_id)["files_in_progress"] >= WORKERS * BATCH
        time.sleep(0.1)
    return False


def kill_worker(stack, job_id):
    """kill -9 one worker mid-batch. The daemon stops the other one and
    exits; it is started again, as a supervisor would."""
    if not mid_batch(stack, job_id):
        return False
    workers = children(stack.daemon.pid)
    if len(workers) != WORKERS:
        return False
    os.kill(workers[0], signal.SIGKILL)
    stack.daemon.wait(60)
    stack.start_daemon()
    return True


def kill_daemon(group):
    """kill -9 the daemon mid-batch, alone (its workers carry on without a
    reaper) or with its workers, and start it again."""

    def inject(stack, job_id):
        if not mid_batch(stack, job_id):
            return False
        os.kill(
            -stack.daemon.pid if group else stack.daemon.pid, signal.SIGKILL
        )
        stack.daemon.wait()
        stack.start_daemon()
        return True

    return inject


def most_leases(stack):
    return sql(
        stack.env["DATABASE_URL"],
        "SELECT max(attempts) FROM jobdelivery WHERE part >= 0",
    )


def rescanned(stack, job_id):
    """The batches lost with a killed worker were scanned again: some batch
    was leased twice. Nothing else loses a lease here, so that is them."""
    if (most_leases(stack) or 0) < 2:
        return ["no batch was scanned again after the kill"]
    return []


def not_rescanned(stack, job_id):
    """The workers of a daemon killed on its own finish their batches, and
    those count: no batch was leased twice."""
    if most_leases(stack) != 1:
        return [
            "a batch was scanned again, the orphaned workers' did not count"
        ]
    return []


class Case(NamedTuple):
    """A search of `rule`, with `env` set for mquery. `remove` is a file
    taken away before it is submitted, `stuck` one that is made a FIFO
    nobody writes to, so reading it never ends, `inject` breaks something while it
    runs (False: it could not), `check` looks at it once it has ended. It
    has to end `status`, with `error` in its error."""

    name: str
    rule: str
    status: str
    error: str = ""
    env: Dict[str, str] = {}
    remove: Optional[str] = None
    stuck: Optional[str] = None
    inject: Optional[Callable] = None
    check: Optional[Callable] = None


def cases(paths):
    big = [p for p in paths if os.path.basename(p).startswith("big")]
    slow = "slow"
    return [
        Case("clean", slow, "done"),
        Case(
            "missing object",
            "probe",
            "incomplete",
            "No such file",
            remove=big[1],
        ),
        Case(
            "worker killed", slow, "done", inject=kill_worker, check=rescanned
        ),
        Case(
            "daemon killed",
            slow,
            "done",
            inject=kill_daemon(False),
            check=not_rescanned,
        ),
        Case(
            "daemon and workers killed",
            slow,
            "done",
            inject=kill_daemon(True),
            check=rescanned,
        ),
        # The big files are the probe's candidates over the cap.
        Case(
            "match cap",
            "probe",
            "incomplete",
            "match_cap_unverifiable",
            env={"YARAX_MATCH_CAP_LIMIT": str(YARAX_CAP)},
        ),
        Case(
            "stored match limit",
            "probe",
            "incomplete",
            "limit of 100 matches",
            env={"MQUERY_MATCH_LIMIT": "100"},
        ),
        Case(
            "hung file",
            "probe",
            "incomplete",
            "watchdog:fetch",
            env={"YARAX_HARD_TIMEOUT": "3", "YARAX_SCAN_TIMEOUT": "2"},
            stuck=big[2],
        ),
    ]


def verdict(case, job, found, expected, injected):
    """What is wrong with how a search ended: `found` are the files it
    matched, `expected` the ones YARA-X matches."""
    problems = []
    short, extra = expected - found, found - expected
    if job["finished"] is None:
        problems.append(f"still {job['status']} after {FINISH_WITHIN}s")
    elif job["status"] == "done" and short:
        problems.append(f"done, short of {len(short)} files YARA-X matches")
    elif job["status"] != case.status:
        problems.append(f"ended {job['status']}, not {case.status}")
    elif case.error not in (job["error"] or ""):
        problems.append(f"its error does not say {case.error!r}")
    if extra:
        problems.append(f"{len(extra)} matches YARA-X does not have")
    if not injected:
        problems.append("the fault could not be injected")
    return problems


def _build_s2_segments(s2_bin, work, paths):
    """Build a base segment and a delta segment covering `paths`."""
    s2dir = os.path.join(work, "s2db")
    os.makedirs(s2dir, exist_ok=True)
    mid = len(paths) // 2
    built = []
    for label, group, start_id in (
        ("base", paths[:mid], 1),
        ("delta", paths[mid:], mid + 1),
    ):
        manifest = os.path.join(s2dir, f"{label}.manifest")
        seg_path = os.path.join(s2dir, f"{label}.s2seg")
        if os.path.exists(seg_path):
            os.remove(seg_path)
        with open(
            manifest, "w", encoding="utf-8", errors="surrogateescape"
        ) as fh:
            for offset, path in enumerate(group):
                fh.write(f"{start_id + offset}\t{path}\n")
        subprocess.run(
            [s2_bin, "build", seg_path, manifest],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        built.append(seg_path)
    return built[0], built[1]


def _seed_s2_database(work, database_url, paths, s2_segments):
    """Register `paths` in catalogfile and publish the s2 generation."""
    import sqlalchemy

    pkg = os.path.join(work, "pkg")
    if pkg not in sys.path:
        sys.path.insert(0, pkg)
    from mquery.db import Database  # type: ignore[import-not-found]

    db = Database.__new__(Database)
    db.engine = sqlalchemy.create_engine(database_url)
    try:
        ids = db.register_catalog_files(
            "default", [(p, (), None, None) for p in paths]
        )
        assert ids == list(range(1, len(paths) + 1))
        db.publish_generation(
            "default",
            len(paths),
            [s2_segments[0]],
            [s2_segments[1]],
        )
    finally:
        db.engine.dispose()


def run_case(
    case,
    work,
    database_url,
    backend,
    expected,
    paths=None,
    s2_segments=None,
):
    t0 = time.time()
    sql(database_url, "DROP SCHEMA public CASCADE; CREATE SCHEMA public")
    gone = case.remove or case.stuck
    hidden = gone and gone + ".gone"
    stack = None
    try:
        if gone:
            os.rename(gone, hidden)
        if case.stuck:
            os.mkfifo(case.stuck)
        env = dict(case.env)
        if s2_segments is not None:
            env["MQUERY_INDEX_BACKEND"] = "s2"
        stack = Stack(work, case.name, database_url, backend, env)
        if s2_segments is not None:
            _seed_s2_database(work, database_url, paths, s2_segments)
        job_id = stack.submit(RULES[case.rule])
        injected = case.inject(stack, job_id) if case.inject else True
        deadline = time.time() + FINISH_WITHIN
        while True:
            job = stack.job(job_id)
            if job["finished"] is not None or time.time() > deadline:
                break
            time.sleep(0.5)
        found = stack.matches(job_id)
        problems = case.check(stack, job_id) if case.check else []
    finally:
        if hidden:
            os.replace(hidden, gone)
        if stack:
            stack.close()
    problems += verdict(case, job, found, expected, injected)
    return dict(
        case=case.name,
        rule=case.rule,
        status=job["status"],
        error=job["error"],
        positives=len(expected),
        matched=len(found),
        short=len(expected - found),
        extra=len(found - expected),
        seconds=round(time.time() - t0),
        ok=not problems,
        problems=problems,
    )


def run(
    ursadb_build,
    work,
    database_url,
    seed=20261206,
    backend="ursadb_v6",
    s2_bin=None,
):
    """Run every case. Returns their results, one dict each, and keeps
    WORK/faults.json up to date as they come in."""
    work = os.path.abspath(work)
    os.makedirs(work, exist_ok=True)
    paths = make_corpus(os.path.join(work, "corpus"), seed)
    expected = positives(paths)
    results = []
    ursa = None
    s2_segments = None
    address = "s2://local"
    if backend == "s2":
        if not s2_bin:
            raise SystemExit("--s2 is required with --backend s2")
        s2_segments = _build_s2_segments(s2_bin, work, paths)
    else:
        if not ursadb_build:
            raise SystemExit("--ursadb is required with --backend ursadb_v6")
        ursa = Ursadb(ursadb_build, work)
        ursa.index(paths, "faults")
        address = ursa.address
    try:
        for case in cases(paths):
            try:
                res = run_case(
                    case,
                    work,
                    database_url,
                    address,
                    expected[case.rule],
                    paths=paths,
                    s2_segments=s2_segments,
                )
            except Exception as e:
                res = dict(case=case.name, ok=False, problems=[repr(e)])
            print(json.dumps(res), flush=True)
            results.append(res)
            with open(os.path.join(work, "faults.json"), "w") as fh:
                json.dump(results, fh, indent=1)
    finally:
        if ursa is not None:
            ursa.close()
    return results
