"""Coverage harness: for every rule, the files YARA-X matches must be among
the files a real ursadb returns for the query mquery builds for that rule.

equiv.py checks the queries by evaluating them in Python. This goes through
the index instead, by rule and by file:

  1. Every rule file is compiled with the pinned YARA-X, on its own and with
     includes off, the way mquery compiles a submitted rule. The rules of
     the accepted files are the rule ids; a rule is `<set>:<file>:<name>`.
  2. Every file of the corpus is scanned once with all of them. The scan
     ledger gets one line per file, hits or not, tied to the exact rule
     list, so each (rule, file) pair has one outcome on record.
  3. A rule that matched nothing gets planted positives (plant.py), which
     are scanned and indexed like any other file.
  4. Everything is indexed into a scratch ursadb, in a fixed number of
     datasets. Each dataset holds a canary file with a canary rule of its
     own.
  5. Each rule's query is run per dataset through mquery's own client
     (select into an iterator, then pop), for the yx2ursa translation: the
     rule's own query, and the combined query of its file, which is the
     one mquery sends.

The run fails on a match that is not among the candidates, and also on
anything that would let one hide: a file without a scan outcome, with two,
or one nobody asked for; a file missing from the index or returned twice;
a rule the translator has no query for; a query ursadb rejects; an
iterator that hands out fewer files than it counted; a dataset without a
canary, or a canary that does not come back.

  python tools/equiv/ursadb_coverage.py run --yx2ursa yx2ursa/target/release/yx2ursa \\
      --ursadb ~/ursadb/build --work /tmp/cov \\
      --rules signator=~/signator-rules/rules --corpus malpedia=~/malpedia

`slice` writes the crafted and regression cases of equiv.py out as a rule
set and a corpus, which is what CI runs. Files are read, never executed.

`faults` runs whole searches with a fault injected in each (a missing
object, a killed worker or daemon, the match cap, a timeout), see
faults.py.
"""

import argparse
import collections
import hashlib
import importlib.metadata
import importlib.util
import json
import multiprocessing
import multiprocessing.pool
import os
import shutil
import socket
import subprocess
import sys
import time
import tomllib

import yara_x

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import plant  # noqa: E402
from check import (  # noqa: E402
    REPO,
    Report,
    compile_yx,
    scanner,
    yx2ursa_backend,
)

INDEX_TYPES = ["gram3", "text4", "wide8", "hash4"]  # utils/index.py default
EVERY_FILE = "{}"
LOCK_PATIENCE = 60  # seconds a pop may keep finding its iterator locked
CANARY, PLANTED = "canary", "planted"

# What a rule has to contain for a bug planted in the translator (yx2ursa
# built with the mutate feature) to be able to touch it. A miss on a rule
# without it is not the planted bug.
MUTATION_MARKS = {
    "size": "filesize",
    "not": "not",
    "eq0": "#",
    "rewide": "wide",
    "b64": "base64",
}
RULE_EXTENSIONS = (".yar", ".yara")


class Coverage(Report):
    """check.Report, where every kind of problem fails the run. It keeps
    the first few of each kind, so that a flood of one does not hide
    another."""

    KEEP = 50

    def __init__(self, label):
        super().__init__(label)
        self.kinds = set()
        self.missed = set()  # rules with a miss

    def fail(self, kind, rule, data=None, query=None, **extra):
        self.kinds.add(kind)
        self.stats[kind] += 1
        if self.stats[kind] <= self.KEEP:
            row = {"kind": kind, "rule": rule, **extra}
            if query is not None:
                row["query"] = query if len(query) < 4000 else query[:4000]
                row["query_sha256"] = hashlib.sha256(
                    query.encode()
                ).hexdigest()
            self.failures.append(row)

    def n_failures(self):
        return sum(self.stats[k] for k in self.kinds)

    def problem(self, kind, **extra):
        rule = extra.pop("rule", None)
        self.fail(kind, rule, query=extra.pop("query", None), **extra)


# ---- rule ids -------------------------------------------------------------


def declared_rules(src):
    """(name, private, global) of each rule a source declares, in order."""
    return [found[:3] for found in _declared(src)]


def rule_texts(src):
    """{rule name: its text}, from its name up to the next rule's."""
    found = _declared(src)
    ends = [at for _, _, _, at in found[1:]] + [len(src)]
    return {
        name: src[at:end]
        for (name, _, _, at), end in zip(found, ends, strict=True)
    }


def _declared(src):
    """(name, private, global, offset of the name) of each rule.

    A plain walk over the text that skips comments, strings and regexps and
    tracks braces. It is checked twice later: YARA-X must know every name,
    and the translator, which uses YARA-X's parser, must list the same
    rules.
    """
    out = []
    depth = 0
    rule_next = False
    flags = set()
    i, n = 0, len(src)
    while i < n:
        ch = src[i]
        two = src[i : i + 2]
        if two == "//":
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif two == "/*":
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif ch in '"/':  # a string or a regexp (division is \ in YARA)
            i += 1
            while i < n and src[i] != ch and src[i] != "\n":
                i += 2 if src[i] == "\\" else 1
            i += 1
        elif ch.isalpha() or ch == "_":
            j = i
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            word = src[i:j]
            if depth == 0:
                if rule_next:
                    out.append(
                        (word, "private" in flags, "global" in flags, i)
                    )
                    flags = set()
                elif word in ("private", "global"):
                    flags.add(word)
                rule_next = word == "rule"
            i = j
        else:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
    return out


class Unit:
    """One rule file: what mquery would get as one submitted rule."""

    def __init__(self, rule_set, rel, src):
        self.set = rule_set
        self.rel = rel
        self.src = src
        self.ns = f"{rule_set}:{rel}"
        self.rules = []  # (name, private, global)

    def rid(self, name):
        return f"{self.ns}:{name}"

    @property
    def public(self):
        return [self.rid(n) for n, private, _ in self.rules if not private]


def read_rule_set(name, root):
    units = []
    for d, _, files in sorted(os.walk(root)):
        for f in sorted(files):
            if f.lower().endswith(RULE_EXTENSIONS):
                p = os.path.join(d, f)
                with open(p, encoding="utf-8", errors="surrogateescape") as fh:
                    units.append(
                        Unit(name, os.path.relpath(p, root), fh.read())
                    )
    return units


def accept(units, report):
    """Compile every unit with YARA-X, drop what it rejects, and list the
    rules of the rest. Returns the accepted units and, per rule set, how
    many files YARA-X rejected and how many hold no rule at all."""
    kept = []
    rejected = collections.Counter()
    empty = collections.Counter()
    for u in units:
        try:
            compile_yx(u.src)
        except Exception:
            rejected[u.set] += 1
            continue
        u.rules = declared_rules(u.src)
        names = [n for n, _, _ in u.rules]
        if not names:
            # comments only, or everything commented out
            empty[u.set] += 1
            continue
        if len(set(names)) != len(names):
            report.problem("rule list not understood", unit=u.ns, names=names)
            continue
        probe = "coverage_probe"
        while probe in names:
            probe += "_"
        try:
            compile_yx(
                u.src
                + f"\nrule {probe} {{ condition: "
                + " or ".join(names)
                + " }\n"
            )
        except Exception as e:
            report.problem(
                "rule list not understood", unit=u.ns, error=str(e)[:300]
            )
            continue
        kept.append(u)
    return kept, rejected, empty


# Part of what a ledger line is tied to. Bump it whenever a scan could
# come out differently for the same rules and bytes, so that lines from
# the old scanner are not reused. 2: no limit on matches per string.
LEDGER_VERSION = 2


def ruleset_digest(units):
    h = hashlib.sha256(f"{LEDGER_VERSION} {yara_version()}".encode())
    for u in units:
        h.update(f"\0{u.ns}\0".encode("utf-8", "surrogateescape"))
        h.update(
            hashlib.sha256(u.src.encode("utf-8", "surrogateescape")).digest()
        )
    return h.hexdigest()


def yara_version():
    return importlib.metadata.version("yara-x")


def pinned_yara_version():
    with open(os.path.join(REPO, "pyproject.toml"), "rb") as fh:
        project = tomllib.load(fh)["project"]
    for dep in project["dependencies"]:
        if dep.startswith("yara-x=="):
            return dep.split("==")[1]
    return None


# ---- the scan ledger ------------------------------------------------------

_G = {}


def _scan_init(blob):
    with open(blob, "rb") as fh:
        _G["rules"] = yara_x.Rules.deserialize_from(fh)


def _scan(job):
    fid, path, timeout = job
    out = {"file": fid, "status": "scanned", "hits": []}
    try:
        st = os.stat(path)
        out["size"], out["mtime_ns"] = st.st_size, st.st_mtime_ns
        with open(path, "rb") as fh:
            data = fh.read()
        after = os.stat(path)
        if (after.st_size, after.st_mtime_ns) != (st.st_size, st.st_mtime_ns):
            raise RuntimeError("the file changed while it was read")
        out["sha256"] = hashlib.sha256(data).hexdigest()
        s = scanner(_G["rules"], data)
        s.set_timeout(timeout)
        res = s.scan(data)
        out["hits"] = sorted(
            f"{r.namespace}:{r.identifier}" for r in res.matching_rules
        )
    except yara_x.TimeoutError:
        out["status"] = "timeout"
    except Exception as e:
        out["status"] = "error"
        out["error"] = f"{type(e).__name__}: {str(e)[:200]}"
    return out


def unchanged(path, row):
    """Is the file still what the ledger line was written for? Size and
    time first, then the bytes: a copy can keep both and differ."""
    try:
        st = os.stat(path)
        if (st.st_size, st.st_mtime_ns) != (
            row.get("size"),
            row.get("mtime_ns"),
        ):
            return False
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
    except OSError:
        return False
    return h.hexdigest() == row.get("sha256")


def read_ledger(path):
    rows = []
    if os.path.exists(path):
        with open(path) as fh:
            for line in fh:
                if line.endswith("\n"):  # a killed run can leave half a line
                    rows.append(json.loads(line))
    return rows


def scan(files, units, ledger, workers, timeout, work):
    """Scan the files that have no usable line in the ledger yet."""
    digest = ruleset_digest(units)
    want = {fid: path for fid, path in files}
    keep = []
    for row in read_ledger(ledger):
        path = want.get(row["file"])
        if path is None or row.get("ruleset") != digest:
            continue
        if row.get("status") != "scanned":
            continue  # an error or a timeout gets another try
        if unchanged(path, row):
            keep.append(row)
            del want[row["file"]]
    with open(ledger + ".tmp", "w") as fh:
        for row in keep:
            fh.write(json.dumps(row) + "\n")
    os.replace(ledger + ".tmp", ledger)
    if not want:
        return
    compiler = yara_x.Compiler()
    compiler.enable_includes(False)
    for u in units:
        compiler.new_namespace(u.ns)
        compiler.add_source(u.src)
    blob = os.path.join(work, "rules.bin")
    with open(blob, "wb") as fh:
        compiler.build().serialize_into(fh)
    jobs = [(fid, path, timeout) for fid, path in want.items()]
    t = time.time()
    with (
        open(ledger, "a") as fh,
        multiprocessing.Pool(workers, _scan_init, (blob,)) as pool,
    ):
        for i, row in enumerate(pool.imap_unordered(_scan, jobs, chunksize=8)):
            row["ruleset"] = digest
            fh.write(json.dumps(row) + "\n")
            if i and i % 1000 == 0:
                fh.flush()
                print(
                    f"  scanned {i}/{len(jobs)}, {time.time() - t:.0f} s",
                    flush=True,
                )
    os.remove(blob)


def check_ledger(rows, expected, digest, rule_ids, report):
    """One outcome per expected file, for exactly this rule list. Returns
    {file: row} of the files with a sound outcome."""
    seen = {}
    for row in rows:
        fid = row.get("file")
        if fid not in expected:
            report.problem(
                "scan outcome for a file nobody asked for", file=fid
            )
        elif fid in seen:
            report.problem("two scan outcomes for one file", file=fid)
        elif row.get("ruleset") != digest:
            report.problem("scan outcome from another rule list", file=fid)
        elif row.get("status") != "scanned":
            seen[fid] = None
            report.problem(
                "file not scanned",
                file=fid,
                status=row.get("status"),
                error=row.get("error"),
            )
        else:
            foreign = [h for h in row["hits"] if h not in rule_ids]
            dup = len(set(row["hits"])) != len(row["hits"])
            if foreign or dup:
                seen[fid] = None
                report.problem(
                    "scan outcome names an unknown rule or one twice",
                    file=fid,
                    rules=foreign[:5],
                )
            else:
                seen[fid] = row
    for fid in expected:
        if fid not in seen:
            report.problem("file without a scan outcome", file=fid)
    return {fid: row for fid, row in seen.items() if row}


# ---- canaries -------------------------------------------------------------


def canary(i):
    """(file bytes, rule source) of canary i: an ascii, a wide and a binary
    marker that no other file has, behind some filler."""
    tag = hashlib.sha256(f"mquery coverage canary {i}".encode()).digest()
    text = f"mquery-coverage-canary-{i:04d}-{tag[:8].hex()}"
    wide = f"MQUERY-WIDE-CANARY-{i:04d}-{tag[8:16].hex()}"
    raw = tag[16:32]
    data = b"\x00".join(
        [tag * 8, text.encode(), plant._wide(wide.encode()), raw, tag[::-1]]
    )
    rule = (
        f"rule canary_{i:04d} {{\n  strings:\n"
        f'    $text = "{text}"\n    $wide = "{wide}" wide\n'
        f"    $raw = {{ {raw.hex()} }}\n  condition:\n    all of them\n}}\n"
    )
    return data, rule


# ---- ursadb ---------------------------------------------------------------


def load_client():
    """mquery's own ursadb client (src/lib/ursadb.py), so a select goes out
    and comes back the way it does in a search."""
    path = os.path.join(REPO, "src", "lib", "ursadb.py")
    spec = importlib.util.spec_from_file_location("coverage_ursadb", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def free_port():
    """A local TCP port that is free now. It may be taken by the time it is
    bound, so whoever binds it has to be ready to try another."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Ursadb:
    """A scratch ursadb daemon on a free local port."""

    def __init__(self, build, work):
        self.dir = os.path.join(work, "db")
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.dir)
        db = os.path.join(self.dir, "db.ursa")
        subprocess.run(
            [os.path.join(build, "ursadb_new"), db],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        self.mod = load_client()
        self.log = open(os.path.join(work, "ursadb.log"), "w")
        # The port is free when it is picked and may be taken by the time
        # ursadb binds it, so a daemon that dies gets another port.
        for _ in range(5):
            self.address = f"tcp://127.0.0.1:{free_port()}"
            self.proc = subprocess.Popen(
                [os.path.join(build, "ursadb"), db, self.address],
                stdout=self.log,
                stderr=subprocess.STDOUT,
            )
            self.client = self.mod.UrsaDb(self.address)
            for _ in range(60):
                try:
                    status = self.client.status()
                    self.version = status["result"]["ursadb_version"]
                    return
                except Exception:
                    if self.proc.poll() is not None:
                        break
                    time.sleep(0.5)
            self.close(keep_log=True)
        self.log.close()
        with open(self.log.name, errors="replace") as fh:
            said = fh.read()[-2000:]
        raise RuntimeError(
            f"ursadb did not start (exit {self.proc.returncode}):\n{said}"
        )

    def close(self, keep_log=False):
        self.proc.terminate()
        try:
            self.proc.wait(30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        if not keep_log:
            self.log.close()

    def datasets(self):
        """{dataset id: taints}. Raises if a dataset is quarantined."""
        # The client gives topology two seconds, and a daemon that is
        # busy merging takes longer.
        for attempt in range(300):
            try:
                ids = self.client.searchable_datasets()
                topology = self.client.topology()["datasets"]
                return {d: topology[d].get("taints", []) for d in ids}
            except Exception as e:
                if type(e).__name__ != "Again" or attempt == 299:
                    raise
                time.sleep(1)

    def index(self, paths, taint):
        """Index one batch and merge what ursadb split it into, so the
        batch (and its canary) ends up as one dataset. Merging as it
        goes: every dataset costs half a gigabyte on disk, however
        small."""
        for i in range(0, len(paths), 5000):
            self.client.index(
                paths[i : i + 5000],
                index_types=INDEX_TYPES,
                tags=[taint],
                verify_duplicates=False,
            )
            for _ in range(100):
                mine = [d for d, t in self.datasets().items() if taint in t]
                if len(mine) <= 1:
                    break
                res = self.client.execute_command("compact all;")
                if "error" in res:
                    raise RuntimeError(f"compact failed: {res['error']}")
            else:
                raise RuntimeError(f"batch {taint} did not merge")

    def files_of(self, dataset):
        res = self.client.execute_command(
            f"select with datasets [{self.mod.escape(dataset)}] {EVERY_FILE};"
        )
        if "error" in res:
            raise RuntimeError(f"listing {dataset} failed: {res['error']}")
        return res["result"]["files"]

    def candidates(self, query, datasets):
        """Files ursadb returns for a query, dataset by dataset the way a
        search does. Returns (paths, error): a rejected query or an
        iterator that comes up short is an error, not a short answer."""
        out = []
        for ds in datasets:
            res = self.client.query(query, dataset=ds)
            if "error" in res:
                return out, res["error"]
            total = res["file_count"]
            if not total:
                # Nothing to pop, but one pop makes ursadb drop the
                # iterator. Left alone they pile up by the hundred
                # thousand and slow every later select.
                self.client.execute_command(
                    f"iterator {self.mod.escape(res['iterator'])} pop 1;"
                )
            got = 0
            deadline = time.monotonic() + LOCK_PATIENCE
            while got < total:
                left = deadline - time.monotonic()
                try:
                    # one slow pop counts against the patience as well
                    pop = self.client.pop(
                        res["iterator"],
                        min(10000, total - got),
                        timeout_ms=max(1, int(left * 1000)),
                    )
                except Exception as e:
                    if not isinstance(e, RuntimeError) and (
                        type(e).__name__ != "Again"
                    ):
                        raise
                    return out, (
                        f"pop on dataset {ds} failed: {type(e).__name__} {e}"
                    )
                if pop.was_locked:
                    if time.monotonic() > deadline:
                        return out, f"iterator of dataset {ds} stayed locked"
                    time.sleep(0.05)
                    continue
                deadline = time.monotonic() + LOCK_PATIENCE
                got += len(pop.files)
                out += pop.files
                if (pop.iterator_pos, pop.total_files) != (got, total):
                    return out, (
                        f"iterator of dataset {ds} counted {total} files "
                        f"and is at {pop.iterator_pos} of "
                        f"{pop.total_files} after {got}"
                    )
        return out, None


class Bits:
    """A set of file numbers."""

    def __init__(self, n):
        self.bits = bytearray((n + 7) // 8)
        self.count = 0

    def add(self, i):
        """False if i was there already."""
        byte, bit = i >> 3, 1 << (i & 7)
        if self.bits[byte] & bit:
            return False
        self.bits[byte] |= bit
        self.count += 1
        return True

    def __contains__(self, i):
        return bool(self.bits[i >> 3] & (1 << (i & 7)))


def check_index(listing, expected_paths, canary_paths, report):
    """listing: {dataset: [paths]} from ursadb. Every expected file in
    exactly one dataset, nothing else, and a canary in each dataset."""
    seen = set()
    for ds, paths in listing.items():
        if not any(p in canary_paths for p in paths):
            report.problem("dataset without a canary", dataset=ds)
        for p in paths:
            if p not in expected_paths:
                report.problem("index holds a file nobody asked for", path=p)
            elif p in seen:
                report.problem("file indexed twice", path=p)
            seen.add(p)
    for p in expected_paths:
        if p not in seen:
            report.problem("file missing from the index", path=p)


class S2Index:
    """In-process stage-2 index built with the `s2` CLI and queried with s2py."""

    def __init__(self, s2_bin, work):
        import s2py

        self.s2_bin = s2_bin
        self.s2py = s2py
        self.dir = os.path.join(work, "s2db")
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.dir)
        self.version = "s2"
        self.next_id = 1
        self.catalog = {}
        self.segments = {}

    def close(self, keep_log=False):
        pass

    def datasets(self):
        return {name: [name] for name in self.segments}

    def index(self, paths, taint):
        manifest = os.path.join(self.dir, f"{taint}.manifest")
        seg_path = os.path.join(self.dir, f"{taint}.s2seg")
        with open(
            manifest, "w", encoding="utf-8", errors="surrogateescape"
        ) as fh:
            for path in paths:
                cid = self.next_id
                self.next_id += 1
                self.catalog[cid] = path
                fh.write(f"{cid}\t{path}\n")
        subprocess.run(
            [self.s2_bin, "build", seg_path, manifest],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        seg = self.s2py.open(seg_path)
        seg.verify()
        self.segments[taint] = seg

    def files_of(self, dataset):
        ids, complete = self.s2py.select([self.segments[dataset]], '"all"')
        if not complete:
            raise RuntimeError(f"listing {dataset} did not complete")
        return [self.catalog[cid] for cid in ids]

    def candidates(self, query, datasets):
        try:
            segs = [self.segments[d] for d in datasets]
            ids, complete = self.s2py.select(segs, query)
        except Exception as exc:
            return [], f"s2 select failed: {exc}"
        if not complete:
            return [], "s2 select did not complete"
        out = []
        for cid in ids:
            if cid not in self.catalog:
                return out, f"s2 returned unknown catalog id {cid}"
            out.append(self.catalog[cid])
        return out, None


def every_file(query):
    return query.strip() in (EVERY_FILE, '"all"')


def check_rule(
    rid, queries, positives, lookup, report, names=None, canaries=()
):
    """The subset check for one rule.

    queries: {kind: query text}; positives: file numbers YARA-X matched;
    lookup(query) -> (Bits, error). Returns the number of pairs checked.
    """
    checked = 0
    for kind, query in queries.items():
        cand, error = lookup(query)
        if error:
            report.problem(
                f"query failed ({kind})", rule=rid, query=query, error=error
            )
            continue
        report.stats[f"{kind}: rules"] += 1
        report.stats[f"{kind}: every-file queries"] += every_file(query)
        for f in positives:
            checked += 1
            report.stats[f"{kind}: positive pairs"] += 1
            if f in cand:
                continue
            name = names[f] if names else f
            report.missed.add(rid)
            report.problem(
                f"canary not returned ({kind})"
                if f in canaries
                else f"MISS ({kind})",
                rule=rid,
                query=query,
                file=name,
            )
    return checked


def cmd_faults(a):
    import faults

    results = faults.run(
        a.ursadb,
        a.work,
        a.database_url,
        backend=a.backend,
        s2_bin=a.s2,
    )
    failed = [r["case"] for r in results if not r["ok"]]
    print(f"{len(results) - len(failed)} fault cases passed, failed: {failed}")
    return 1 if failed else 0


# ---- one run --------------------------------------------------------------


def _pairs(specs, what):
    out = []
    for spec in specs:
        name, _, path = spec.partition("=")
        path = os.path.realpath(os.path.expanduser(path))
        if not name or not os.path.isdir(path):
            raise SystemExit(f"--{what} wants NAME=DIRECTORY, got {spec!r}")
        if name in (CANARY, PLANTED) or name in [n for n, _ in out]:
            raise SystemExit(f"--{what}: the name {name!r} is taken")
        if ":" in name or "/" in name:
            raise SystemExit(f"--{what}: no : or / in a name")
        out.append((name, path))
    return out


def _commit(path):
    r = subprocess.run(
        ["git", "-C", path, "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return r.stdout.strip() or None


def _corpus_files(name, root, limit, seed):
    paths = sorted(
        os.path.join(d, f)
        for d, _, fs in os.walk(root)
        for f in fs
        if not f.startswith(".") and os.path.isfile(os.path.join(d, f))
    )
    if limit and len(paths) > limit:
        order = sorted(
            paths,
            key=lambda p: hashlib.sha256(
                f"{seed}{p}".encode("utf-8", "surrogateescape")
            ).digest(),
        )
        paths = sorted(order[:limit])
    return [(f"{name}/{os.path.relpath(p, root)}", p) for p in paths]


def translate(units, backend, report, use_ir=False):
    """{rule id: {kind: query}} for every public rule, plus the pattern
    sources per unit for planting."""
    queries = collections.defaultdict(dict)
    patterns = {}
    trs = backend.translate_many([u.src for u in units])
    for u, tr in zip(units, trs, strict=True):
        if not report.translated(tr, u.src):
            continue
        by = {r["rule"]: r for r in tr["rules"]}
        mine = {n: (private, glob) for n, private, glob in u.rules}
        theirs = {
            n: (bool(r.get("private")), bool(r.get("global")))
            for n, r in by.items()
        }
        if theirs != mine and set(theirs) == set(mine):
            # A rule taken for private would never be checked.
            report.problem(
                "translator and harness disagree on private or global",
                unit=u.ns,
                rules=sorted(n for n in mine if mine[n] != theirs[n])[:5],
            )
            continue
        if set(by) != set(mine) or len(by) != len(tr["rules"]):
            report.problem(
                "translator and harness disagree on the rules of a file",
                unit=u.ns,
                only_translator=sorted(set(by) - set(mine))[:5],
                only_harness=sorted(set(mine) - set(by))[:5],
            )
            continue
        patterns[u.ns] = {
            n: [p["src"] for p in r.get("patterns", []) if "src" in p]
            for n, r in by.items()
        }
        for n, (private, _) in mine.items():
            if not private:
                queries[u.rid(n)]["yx2ursa rule"] = (
                    json.dumps(by[n]["ir"]) if use_ir else by[n]["query"]
                )
                queries[u.rid(n)]["yx2ursa combined"] = (
                    json.dumps(tr["combined_ir"]) if use_ir else tr["combined"]
                )
    return queries, patterns


def plant_missing(units, patterns, positives, out_dir, report):
    """Planted files for the public, non-global rules without a positive.
    Returns ([(fid, path)], {fid: rule id}, {rule id: outcome})."""
    shutil.rmtree(out_dir, ignore_errors=True)
    files, target, outcome = [], {}, {}
    n = 0
    for u in units:
        if u.set == CANARY or u.ns not in patterns:
            continue
        pats = patterns[u.ns]
        helpers = [
            s
            for name, private, glob in u.rules
            if private or glob
            for s in pats[name]
        ]
        heads = plant.magics(u.src)
        compiled = None  # big, so not kept past this file
        for name, private, glob in u.rules:
            rid = u.rid(name)
            if private or glob or positives.get(rid):
                continue
            compiled = compiled or compile_yx(u.src)
            built, note = plant.build(
                name, compiled, pats[name], helpers, seed=rid, heads=heads
            )
            outcome[rid] = {"built": sorted(built), "note": note}
            if not built:
                continue
            d = os.path.join(out_dir, f"{n // 1000:03d}", f"{n:06d}")
            os.makedirs(d)
            for place, data in built.items():
                p = os.path.join(d, place)
                with open(p, "wb") as fh:
                    fh.write(data)
                fid = f"{PLANTED}/{os.path.relpath(p, out_dir)}"
                files.append((fid, p))
                target[fid] = rid
            n += 1
    return files, target, outcome


def cmd_run(a):
    t0 = time.time()
    phases = {}

    def phase(name, since):
        phases[name] = round(time.time() - since, 1)
        return time.time()

    report = Coverage("coverage")
    st = report.stats
    work = os.path.realpath(a.work)
    os.makedirs(work, exist_ok=True)
    rule_sets = _pairs(a.rules, "rules")
    corpora = _pairs(a.corpus, "corpus")
    if yara_version() != pinned_yara_version() and not a.any_yara_x:
        raise SystemExit(
            f"YARA-X {yara_version()} is installed, pyproject.toml pins "
            f"{pinned_yara_version()} (--any-yara-x to run anyway)"
        )
    args = [] if a.filesize else ["--no-filesize"]
    backend = yx2ursa_backend(a.yx2ursa, a.mutate, args)

    # files, in a fixed number of batches, each with its canary
    corpus = []
    for name, root in corpora:
        corpus += _corpus_files(name, root, a.max_files, a.seed)
    n_batches = a.datasets + 1  # the last one is for the planted files
    canary_dir = os.path.join(work, CANARY)
    shutil.rmtree(canary_dir, ignore_errors=True)
    os.makedirs(canary_dir)
    canary_files, units = [], []
    for i in range(n_batches):
        data, rule = canary(i)
        p = os.path.join(canary_dir, f"canary-{i:04d}.bin")
        with open(p, "wb") as fh:
            fh.write(data)
        canary_files.append((f"{CANARY}/canary-{i:04d}.bin", p))
        units.append(Unit(CANARY, f"canary-{i:04d}.yar", rule))
    for name, root in rule_sets:
        units += read_rule_set(name, root)

    # rule ids and queries
    n_files = collections.Counter(u.set for u in units)
    units, rejected, empty = accept(units, report)
    rule_ids = {rid for u in units for rid in u.public}
    queries, patterns = translate(
        units, backend, report, use_ir=(a.backend == "s2")
    )
    for rid in rule_ids:
        if "yx2ursa rule" not in queries.get(rid, {}):
            report.problem("rule without a query", rule=rid)
    print(
        f"YARA-X {yara_version()}: {len(units)} rule files accepted, "
        f"{sum(rejected.values())} rejected, {sum(empty.values())} without "
        f"a rule, {len(rule_ids)} rules; "
        f"{len(corpus)} files",
        flush=True,
    )

    t = phase("compile and translate", t0)

    # scan, plant, scan the planted files
    ledger = os.path.join(work, "scan.jsonl")
    digest = ruleset_digest(units)
    scan(corpus + canary_files, units, ledger, a.workers, a.timeout, work)
    positives = collections.defaultdict(list)
    for row in read_ledger(ledger):
        if row.get("status") == "scanned":
            for rid in row["hits"]:
                positives[rid].append(row["file"])
    t = phase("scan", t)
    planted, target, plant_outcome = [], {}, {}
    if a.plant:
        planted, target, plant_outcome = plant_missing(
            units, patterns, positives, os.path.join(work, PLANTED), report
        )
        print(f"planted {len(planted)} files", flush=True)
    files = corpus + canary_files + planted
    scan(files, units, ledger, a.workers, a.timeout, work)
    expected = dict(files)
    outcomes = check_ledger(
        read_ledger(ledger), expected, digest, rule_ids, report
    )
    for fid, rid in target.items():
        if fid in outcomes and rid not in outcomes[fid]["hits"]:
            report.problem(
                "planted file does not match its rule", rule=rid, file=fid
            )
    for i, (fid, _) in enumerate(canary_files):
        rid = f"{CANARY}:canary-{i:04d}.yar:canary_{i:04d}"
        if fid in outcomes and rid not in outcomes[fid]["hits"]:
            report.problem(
                "YARA-X does not match a canary", rule=rid, file=fid
            )

    t = phase("plant and scan the planted files", t)

    # index
    names = list(expected)
    number = {expected[fid]: i for i, fid in enumerate(names)}
    per = -(-len(corpus) // a.datasets) or 1
    batches = [corpus[i * per : (i + 1) * per] for i in range(a.datasets)]
    batches.append(planted)
    if a.backend == "s2":
        if not a.s2:
            raise SystemExit("--s2 is required with --backend s2")
        ursa = S2Index(a.s2, work)
        every_query = '"all"'
    else:
        if not a.ursadb:
            raise SystemExit("--ursadb is required with --backend ursadb_v6")
        ursa = Ursadb(a.ursadb, work)
        every_query = EVERY_FILE
    try:
        for i, batch in enumerate(batches):
            ursa.index(
                [p for _, p in batch] + [canary_files[i][1]], f"cov{i:04d}"
            )
        datasets = ursa.datasets()
        listing = {d: ursa.files_of(d) for d in datasets}
        for fid, row in outcomes.items():
            # ursadb must have indexed the bytes YARA-X scanned
            if not unchanged(expected[fid], row):
                report.problem("file changed since it was scanned", file=fid)
        t = phase("index", t)
        print(
            f"{a.backend} {ursa.version}: {len(datasets)} datasets", flush=True
        )
        canary_paths = {p for _, p in canary_files}
        check_index(listing, set(number), canary_paths, report)
        if len(datasets) != n_batches:
            report.problem(
                "wrong number of datasets", want=n_batches, got=len(datasets)
            )

        # every distinct query once, a few at a time
        cache = {}
        todo = sorted(
            {q for kinds in queries.values() for q in kinds.values()}
        )
        with multiprocessing.pool.ThreadPool(a.workers) as pool:
            answers = pool.imap(lambda q: ursa.candidates(q, datasets), todo)
            for query, (paths, error) in zip(todo, answers, strict=True):
                bits = Bits(len(names))
                for p in paths:
                    if p not in number:
                        error = error or f"index returned an unknown file {p}"
                    elif not bits.add(number[p]):
                        error = error or f"index returned {p} twice"
                cache[query] = (bits, error)
                if len(cache) % 1000 == 0:
                    print(f"  {len(cache)}/{len(todo)} queries", flush=True)

        def lookup(query):
            return cache[query]

        canary_numbers = {number[p] for p in canary_paths}
        by_rule = collections.defaultdict(list)
        for fid, row in outcomes.items():
            for rid in row["hits"]:
                by_rule[rid].append(number[expected[fid]])
        rows = []
        for rid in sorted(rule_ids):
            hits = by_rule.get(rid, [])
            check_rule(
                rid,
                queries.get(rid, {}),
                hits,
                lookup,
                report,
                names,
                canary_numbers if rid.startswith(CANARY + ":") else (),
            )
            real = sum(not names[f].startswith(PLANTED + "/") for f in hits)
            rows.append(
                {
                    "rule": rid,
                    "positives": real,
                    "planted_positives": sum(
                        names[f].startswith(PLANTED + "/") for f in hits
                    ),
                    "planted": plant_outcome.get(rid),
                    "queries": {
                        kind: {
                            "sha256": hashlib.sha256(q.encode()).hexdigest()[
                                :16
                            ],
                            "candidates": cache[q][0].count,
                            "error": cache[q][1],
                        }
                        for kind, q in queries.get(rid, {}).items()
                        if q in cache
                    },
                }
            )
        # the canaries once more, on their own: each must come back from
        # its own dataset for the every-file query too
        for d in listing:
            got, error = ursa.candidates(every_query, [d])
            if error or not canary_paths & set(got):
                report.problem(
                    "canary not returned (every-file query)",
                    dataset=d,
                    error=error,
                )
        st["queries sent"] = len(cache)
        phase("query and check", t)
    finally:
        ursa.close()
        if not a.keep_db:
            shutil.rmtree(ursa.dir, ignore_errors=True)

    with open(os.path.join(work, "rules.jsonl"), "w") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")
    summary = summarise(
        rows,
        units,
        n_files,
        (rejected, empty),
        rule_sets,
        corpora,
        corpus,
        planted,
        report,
    )
    summary.update(
        yara_x=yara_version(),
        ursadb=ursa.version,
        translator=backend.name + ("" if a.filesize else " --no-filesize"),
        index_types=INDEX_TYPES,
        datasets=len(datasets),
        seconds=round(time.time() - t0),
        phases=phases,
        failures=report.failures,
        failure_counts={k: st[k] for k in sorted(report.kinds)},
    )
    with open(a.report or os.path.join(work, "report.json"), "w") as fh:
        json.dump(summary, fh, indent=1)
    print(
        json.dumps(
            {k: v for k, v in summary.items() if k != "failures"}, indent=1
        )
    )
    report.print()
    if a.mutate:
        # A translator with a bug planted in it: the run is good only if
        # it shows up as misses, and as nothing else.
        sources = {
            u.rid(n): text
            for u in units
            for n, text in rule_texts(u.src).items()
        }
        why = mutation_verdict(
            a.mutate, report.kinds, [sources[rid] for rid in report.missed]
        )
        if why:
            print(f"the planted bug {a.mutate} was not caught cleanly: {why}")
            return 1
        n = report.n_failures()
        print(f"OK: the planted bug {a.mutate} shows up as {n} misses")
        return 0
    if report.n_failures():
        msg = f"{report.n_failures()} problems, see above"
        if os.environ.get("GITHUB_ACTIONS"):
            print(f"::error title=coverage::{msg}")
        print(msg)
        return 1
    print("OK: every YARA-X match is among the ursadb candidates")
    return 0


def mutation_verdict(switch, kinds, missed_sources):
    """None if a run with a planted bug went the way it should: yx2ursa
    misses and nothing else, all on rules the bug can touch. Otherwise
    what is wrong."""
    if not kinds:
        return "no misses"
    other = sorted(k for k in kinds if not k.startswith("MISS (yx2ursa"))
    if other:
        return "other problems: " + ", ".join(other)
    mark = MUTATION_MARKS.get(switch)
    if mark is None:
        return f"no known mark for {switch}"
    stray = sum(mark not in src for src in missed_sources)
    if stray:
        return f"{stray} rules with a miss do not use `{mark}`"
    return None


def summarise(
    rows, units, n_files, dropped, rule_sets, corpora, corpus, planted, report
):
    rejected, empty = dropped
    n_canaries = n_files[CANARY]
    sets = {}
    roots = dict(rule_sets)
    for name in [CANARY, *roots]:
        mine = [r for r in rows if r["rule"].startswith(name + ":")]
        none = [r for r in mine if not r["positives"]]
        tried = [r for r in none if r["planted"]]
        sets[name] = {
            "commit": _commit(roots[name]) if name in roots else None,
            "rule_files": n_files[name],
            "rule_files_rejected_by_yara_x": rejected[name],
            "rule_files_without_a_rule": empty[name],
            "rules": len(mine),
            "private_rules": sum(
                private
                for u in units
                if u.set == name
                for _, private, _ in u.rules
            ),
            "positive_pairs": sum(r["positives"] for r in mine),
            "rules_with_a_positive": len(mine) - len(none),
            "rules_without_a_positive": len(none),
            "planted": {
                "rules_with_a_planted_positive": sum(
                    bool(r["planted"]["built"]) for r in tried
                ),
                "at_all_three_places": sum(
                    len(r["planted"]["built"]) == 3 for r in tried
                ),
                "positive_pairs": sum(r["planted_positives"] for r in mine),
                "rules_nothing_could_be_built_for": sum(
                    not r["planted"]["built"] for r in tried
                ),
                "rules_not_tried": len(none) - len(tried),
            },
        }
    kinds = sorted(
        {
            k.split(":")[0]
            for k in report.stats
            if k.endswith(": positive pairs")
        }
    )
    return {
        "rule_sets": sets,
        "corpora": {
            name: {
                "dir": root,
                "files": sum(fid.startswith(name + "/") for fid, _ in corpus),
            }
            for name, root in corpora
        },
        "files": len(corpus),
        "planted_files": len(planted),
        "rules": len(rows),
        "canary_files": n_canaries,
        "pairs": len(rows) * (len(corpus) + len(planted) + n_canaries),
        "checked": {
            k: {
                "rules": report.stats[f"{k}: rules"],
                "positive_pairs": report.stats[f"{k}: positive pairs"],
                "every_file_queries": report.stats[f"{k}: every-file queries"],
                "misses": report.stats[f"MISS ({k})"],
            }
            for k in kinds
        },
    }


def cmd_slice(a):
    """equiv.py's crafted and regression cases as rule files and samples."""
    import crafted
    from equiv import load_regressions

    cases = list(load_regressions()) + crafted.generate(a.seed)[:: a.every]
    rules, samples = set(), set()
    for c in cases:
        r = hashlib.sha256(
            c["rule"].encode("utf-8", "surrogateescape")
        ).hexdigest()
        if r not in rules:
            rules.add(r)
            d = os.path.join(a.out, "rules", r[:2])
            os.makedirs(d, exist_ok=True)
            with open(
                os.path.join(d, r[:24] + ".yar"),
                "w",
                encoding="utf-8",
                errors="surrogateescape",
            ) as fh:
                fh.write(c["rule"])
        s = hashlib.sha256(c["sample"]).hexdigest()
        if s not in samples:
            samples.add(s)
            d = os.path.join(a.out, "corpus", s[:2])
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, s), "wb") as fh:
                fh.write(c["sample"])
    print(f"{len(rules)} rule files, {len(samples)} samples in {a.out}")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("run", help="rule sets against a corpus, on ursadb")
    sp.add_argument(
        "--rules", action="append", required=True, metavar="NAME=DIR"
    )
    sp.add_argument(
        "--corpus", action="append", required=True, metavar="NAME=DIR"
    )
    sp.add_argument("--yx2ursa", required=True, help="binary path or 'module'")
    sp.add_argument(
        "--backend", choices=("ursadb_v6", "s2"), default="ursadb_v6"
    )
    sp.add_argument("--ursadb", help="directory with ursadb and ursadb_new")
    sp.add_argument("--s2", help="path to the stage-2 s2 CLI binary")
    sp.add_argument(
        "--work", required=True, help="scratch and output directory"
    )
    sp.add_argument("--report", help="default: WORK/report.json")
    sp.add_argument(
        "--no-filesize",
        dest="filesize",
        action="store_false",
        help="translate without ursadb's filesize filter",
    )
    sp.add_argument("--no-plant", dest="plant", action="store_false")
    sp.add_argument("--datasets", type=int, default=8)
    sp.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    sp.add_argument(
        "--timeout", type=int, default=300, help="per file, seconds"
    )
    sp.add_argument(
        "--max-files", type=int, help="seeded subset of each corpus"
    )
    sp.add_argument("--seed", type=int, default=20261206)
    sp.add_argument("--any-yara-x", action="store_true")
    sp.add_argument("--keep-db", action="store_true")
    sp.add_argument(
        "--mutate",
        metavar="SWITCH",
        help="plant a bug in a yx2ursa built with --features mutate; the "
        "run then passes only if it reports the misses",
    )
    sp.set_defaults(func=cmd_run)
    sp = sub.add_parser("faults", help="only the fault cases")
    sp.add_argument(
        "--backend", choices=("ursadb_v6", "s2"), default="ursadb_v6"
    )
    sp.add_argument("--ursadb")
    sp.add_argument("--s2", help="path to the stage-2 s2 CLI binary")
    sp.add_argument("--work", required=True)
    sp.add_argument("--database-url", required=True, help="wiped")
    sp.set_defaults(func=cmd_faults)
    sp = sub.add_parser("slice", help="write the crafted cases as a corpus")
    sp.add_argument("--out", required=True)
    sp.add_argument("--seed", type=int, default=20261205)
    sp.add_argument(
        "--every", type=int, default=1, help="every Nth crafted case"
    )
    sp.set_defaults(func=cmd_slice)
    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
