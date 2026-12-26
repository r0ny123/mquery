"""Searches for hashes, answered from what earlier scans told of the files."""

import hashlib
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from random import Random
from types import SimpleNamespace

import pytest
import yara_x
from sqlalchemy import text

from .. import (
    app,
    costestimate,
    explain,
    lanes,
    library,
    scanworker,
    sweep,
    tasks,
)
from ..lib import filerecord, indexbackend, learned, samples, yarax
from ..models.generation import CatalogFile
from ..models.job import JobStatus
from .test_filerecord import IMPHASH, KERNEL32, pe
from .test_index_backend import (  # noqa: F401 (fixtures)
    canary_miss,
    dbmodule,
    fake_ursadb,
    huntcanary,
    huntcertificate,
    ursadb_hunt,
)

PROGRAM = pe(KERNEL32, 0x200)
IMPORTS = f'pe.imphash() == "{IMPHASH.hexdigest()}"'


def md5(data):
    return hashlib.md5(data).hexdigest()


def rule(condition, strings=""):
    return (
        'import "hash" import "pe" import "console"'
        f" rule r {{ {strings} condition: {condition} }}"
    )


def has(data, name="md5"):
    return f'hash.{name}(0, filesize) == "{getattr(hashlib, name)(data).hexdigest()}"'


# What YARA-X tells of a file


@pytest.mark.parametrize("data", [b"", b"text", PROGRAM])
def test_yarax_tells_the_values_of_a_file(data):
    names = tuple(yarax.TOLD)
    rules = yarax.compile_rules(rule("true"), learns=names).rules
    scanner = yarax.FileScanner(rules, learns=True)
    assert scanner.scan(data).rules == ("r",)
    assert scanner.told == {
        "imphash": IMPHASH.hexdigest() if data == PROGRAM else None,
        **{n: getattr(hashlib, n)(data).hexdigest() for n in names[1:]},
    }
    # Of this file, whatever became of the next one.
    kept = scanner.told
    assert scanner.scan(b"other").is_verdict and scanner.told != kept
    assert not yarax.FileScanner(rules).told


def test_rules_match_as_if_nothing_was_told():
    """Their names, imports, logs and global rules neither change what is
    told nor change by it."""
    source = """
        import "hash" import "console"
        global rule small { condition: filesize < 9 }
        rule md5 { condition: true }
        rule teller { condition: console.log("sha1=", "0a") }
        private rule imphash { condition: true }
        rule uses { condition: imphash and hash.md5(0, 1) != "" }
        rule never { condition: false }
    """
    plain = yarax.FileScanner(yarax.compile_rules(source).rules)
    told = yarax.FileScanner(
        yarax.compile_rules(source, learns=("imphash", "md5")).rules,
        learns=True,
    )
    for data in (b"short", b"a long text"):
        assert told.scan(data) == plain.scan(data)
        assert told.told == {"imphash": None, "md5": md5(data)}
    bad = "rule r { condition: nothing }"
    said = set()
    for learns in ((), ("md5",)):
        with pytest.raises(yarax.RuleRejected) as refused:
            yarax.compile_rules(bad, learns=learns)
        said.add(str(refused.value))
    assert len(said) == 1


@pytest.mark.parametrize(
    "case, kept",
    [
        ("raw", True),
        ("no match", True),
        ("stored", True),
        ("another stamp", False),
        ("no stamp", False),
        ("just written", False),
        ("no match, just written", False),
        ("filtered", False),
        ("no verdict", False),
    ],
)
def test_values_are_kept_of_the_registered_bytes_alone(
    tmp_path, monkeypatch, case, kept
):
    path = tmp_path / ("a" + samples.SUFFIX)
    path.write_bytes(samples.encode(b"data"))
    fetched = tmp_path / "b"
    os.link(path, fetched)
    name, stamp = str(path), filerecord.stamp(path.stat())
    recent = case.endswith("just written")
    now = time.time_ns() + (0 if recent else 3600 * 10**9)
    monkeypatch.setattr(scanworker.time, "time_ns", lambda: now)
    fetcher = SimpleNamespace(is_extractor=False)
    plugins = SimpleNamespace(
        active_plugins=[fetcher] if case == "filtered" else [],
        pin=lambda pin: None,
        cleanup=lambda: None,
        filter=lambda name: str(fetched) if case == "filtered" else name,
    )
    if case == "another stamp":
        stamp = "1" + stamp
    if case == "no verdict":
        verdict = yarax.Outcome(yarax.TIMEOUT, "scan")
        result = yarax.FileScanner.result
        monkeypatch.setattr(
            yarax.FileScanner,
            "result",
            lambda *args, **kwargs: result(*args, **kwargs) and verdict,
        )
    job = scanworker.ScanJob(
        "query",
        rule("false" if case.startswith("no match") else "true"),
        now + 10**10,
        stored={name: "a"} if case == "stored" else {},
        raw_stamps={} if case in ("stored", "no stamp") else {name: stamp},
        learns=("md5",),
    )
    state = scanworker.ProcessState(None, plugins)
    # Another search with the same rules has its own.
    other = scanworker.scan_batch(state, job._replace(learns=()), [name], {})
    assert other[1:] == (None, {}, other[3], {}, 1)
    reply = scanworker.scan_batch(state, job, [name], {})
    data = b"data" if case == "stored" else path.read_bytes()
    assert reply[1] is None
    assert reply[4] == ({name: {"md5": md5(data)}} if kept else {})
    # A sweep that has such a search does the same.
    asks = sweep.Member(1, "a", rule("true"), learns=["md5"])
    scanner = sweep.SharedScanner([asks], yarax.Options(), 5)
    stamp = job.raw_stamps.get(name)
    file = sweep.ScanPath(
        plugins.filter(name), name, job.pin, 0, name in job.stored, stamp
    )
    assert sweep.scan_path(scanner, file, {}).told == reply[4].get(name, {})


# What Postgres knows of them


def test_a_file_is_left_out_only_for_a_value_it_has(
    ursadb_hunt,  # noqa: F811
    monkeypatch,
):
    """Files of two groups come, are told, retired and distrusted, and the
    watermark moves up, in any order: a search finds those a plain model
    of them does, whatever its pin, and few it need not."""
    monkeypatch.setattr(learned, "PIECE", 10)
    # When it moves is a matter of time alone, so here it always may.
    monkeypatch.setattr(learned, "_MOSTLY_TOLD", text("SELECT true"))
    rng, wanted = Random(4), "a" * 32
    asked = {"ir": None, "values": [["md5", wanted]]}
    files, left_out = {}, 0
    retire = text("UPDATE catalogfile SET retired_ns = :now WHERE id = :id")
    with ursadb_hunt.db.session() as session:
        for now in range(1, 400):
            step = rng.choice("new new tell tell retire distrust move".split())
            if step == "new":
                row = CatalogFile(agent_group=rng.choice("gh"), path=f"{now}")
                session.add(row)
                session.flush()
                files[row.id] = SimpleNamespace(
                    group=row.agent_group, value="untold", retired=None
                )
            id = rng.choice(list(files) or [0])
            file = files.get(id)
            if step == "tell" and file:
                value = rng.choice([wanted, "b" * 32, "c" * 32, None])
                learned.save(session, {id: {"md5": value}})
                if file.value == "untold":
                    file.value = value
            elif step == "retire" and file and not file.retired:
                file.retired = now
                session.execute(retire, dict(now=now, id=id))
            elif step == "distrust" and file and file.value != "untold":
                learned.distrust(session, ["md5"], id)
                file.value = "distrusted"
            elif step == "move":
                group, last = rng.choice("gh"), max(files, default=0)
                for _ in range(rng.choice([1, 99])):
                    learned.advance(session, group, ["md5"], last)

            pin, upto = rng.randint(0, now), rng.choice([30, 60, 999])
            plan = learned.plan("all", asked, ["md5"], pin)
            found = learned.may_have(session, "g", upto, plan, 999)
            scope = {
                id
                for id, f in files.items()
                if f.group == "g" and id <= upto and (f.retired or 999) > pin
            }
            may = (wanted, "untold", "distrusted")
            must = {id for id in scope if files[id].value in may}
            assert must <= found
            assert all(files[id].retired for id in found - must)
            assert all(files[id].group == "g" and id <= upto for id in found)
            left_out += len(scope - found)
            # One that is retired and has the value counts twice.
            few = learned.may_have(session, "g", upto, plan, 20)
            assert few == found if len(found) <= 10 else few in (None, found)
            assert few is None or len(few) <= 20
        marks = text(
            "SELECT count(*) FROM learnedvalue WHERE name LIKE '%of%'"
        )
        assert session.execute(marks).scalar_one() > 9
        session.rollback()
    assert left_out > 1000


def test_two_searches_tell_the_same_files_at_once(ursadb_hunt):  # noqa: F811
    """The second waits for the first, whatever the order of its files."""
    db, one, two = ursadb_hunt.db, {"md5": "a" * 32}, {"md5": "b" * 32}
    claim = SimpleNamespace(ids=[2, 1], files=["two", "one"])
    waiting = text(
        "SELECT count(*) FROM pg_stat_activity"
        " WHERE wait_event_type = 'Lock' AND datname = current_database()"
    )
    with ThreadPoolExecutor() as pool, db.session() as first:
        learned.save(first, {1: one})
        second = pool.submit(db.save_told, claim, {"one": two, "two": two})
        with db.session() as session:
            while not session.execute(waiting).scalar_one():
                session.rollback()
                assert not second.done()
        learned.save(first, {2: one})
        first.commit()
        second.result()
        values = text("SELECT DISTINCT value FROM learnedvalue")
        assert first.execute(values).scalar_one() == learned._number("a" * 16)


# Searches


DATA = {
    "one": b"one",
    "two": b"two AAAA",
    "three": b"three AAAA",
    "big": b"big AAAA" + bytes(100),
    "program": PROGRAM,
    "last": b"last",
}
OTHERS = {f"other{i}": b"other %d" % i for i in range(4)}
A = 'strings: $a = "AAAA"'
TWO = has(DATA["two"])
# Finds nothing, but has every value of every file told.
ALL = " or ".join(has(b"", name) for name in ("md5", "sha1", "sha256"))
ALL = rule(f'{ALL} or pe.imphash() == ""')


def admits(ir, data):
    """Whether the index has a file with the `data` in answer to `ir`."""
    if ir == "all":
        return True
    ((key, value),) = ir.items()
    if key in ("and", "or"):
        every = {"and": all, "or": any}[key]
        return every(admits(part, data) for part in value)
    if key == "filesize_lt":
        return len(data) < value
    assert key == "lit", ir
    return bytes.fromhex(value) in data


@pytest.fixture
def hunt(ursadb_hunt, fake_ursadb, monkeypatch):  # noqa: F811
    """Ten stored files, all indexed, and workers that do every select."""
    hunt, contents, omitted = ursadb_hunt, {}, set()

    def add(files, stored=True, index=True):
        """With `index`, a generation has them, and leaves out those that
        were added without."""
        ids, _ = hunt.add_files(list(files.items()), stored=stored)
        contents.update(zip(ids, files.values(), strict=True))
        if index:
            segment = hunt.segment(f"s{ids[-1]}", contents.keys() - omitted)
            hunt.db.publish_generation(
                "default", ids[-1], [segment], not_indexed=sorted(omitted)
            )
        else:
            omitted.update(ids)
        return ids

    def select(segments, ir, deadline):
        ids = sorted({id for s in segments for id in s.ids})
        ir = json.loads(ir)
        return [id for id in ids if admits(ir, contents[id])], True

    def search(source, scanned=None, **options):
        """The names of the files that match, once it is done."""
        job_id = hunt.submit(source, **options)
        hunt.drain()
        job = hunt.db.get_job(job_id)
        swept = job.lane == lanes.SWEEP and hunt.db.now() + 3601
        if later := swept or job.retry_at:
            hunt.db.watch_searches(later)
            hunt.drain()
        job = app.certifier.submit(int).result() or hunt.db.get_job(job_id)
        assert job.status == JobStatus.done, job.error
        assert job.certificate["coverage_ok"]
        if scanned is not None:
            assert job.total_files == scanned
        hunt.last = job_id
        return {
            os.path.basename(f).split(".")[0] for f in hunt.matched(job_id)
        }

    fake_ursadb.select = select
    hunt.add, hunt.search, hunt.contents = add, search, contents
    add(DATA | OTHERS)
    return hunt


def told(hunt):
    with hunt.db.session() as session:
        return session.execute(
            text("SELECT count(*) FROM learnedvalue WHERE name !~ ' of '")
        ).scalar_one()


@pytest.mark.parametrize(
    "condition, strings, scanned, found",
    [
        (has(b"one"), "", 1, {"one"}),
        (has(b"one", "sha1"), "", 1, {"one"}),
        (has(b"one", "sha256"), "", 1, {"one"}),
        (has(b"none"), "", 0, set()),
        (has(b"one").replace(md5(b"one"), md5(b"one").upper()), "", 1, set()),
        (
            f'hash.md5(0, filesize) iequals "{md5(b"one").upper()}"',
            "",
            1,
            {"one"},
        ),
        (f"{has(b'one')} or {has(b'last', 'sha1')}", "", 2, {"one", "last"}),
        (IMPORTS, "", 1, {"program"}),
        ('pe.imphash() == "not a hash"', "", 0, set()),
        # What matches without a hash is found by the index.
        (f"$a or {has(b'one')}", A, 4, {"one", "two", "three", "big"}),
        (f"$a and {TWO}", A, 1, {"two"}),
        (f"$a and {has(b'one')}", A, 0, set()),
        (
            f"filesize < 50 and ($a or {has(b'one')} or {IMPORTS})",
            A,
            3,
            {"one", "two", "three"},
        ),
        (f"2 of ({TWO}, $a, filesize < 50)", A, 3, {"two", "three"}),
        # A comparison that has to be false says nothing.
        (f"not {has(b'one')} and filesize < 5", "", 2, {"last"}),
    ],
)
def test_a_later_search_scans_only_what_can_match(
    hunt, condition, strings, scanned, found
):
    assert hunt.search(ALL, 10) == set()
    assert hunt.search(rule(condition, strings), scanned) == found
    full = hunt.search(rule(condition, strings), full_run=True)
    assert full == found


def test_private_global_and_several_rules(hunt):
    """Which of them asks for a hash makes no difference."""
    source = f"""
        import "hash"
        private rule inner {{ {A} condition: $a or {has(b"one")} }}
        private global rule small {{ condition: filesize < 99 or {has(DATA["big"])} }}
        rule outer {{ condition: inner }}
        rule other {{ condition: {has(b"last")} }}
    """
    everything = hunt.search(source, full_run=True)
    assert everything == {"one", "two", "three", "big", "last"}
    hunt.search(ALL)
    assert hunt.search(source, 5) == everything


def test_files_nobody_has_told_are_scanned(hunt):
    """The ones added since: in the index, left out of it, and not yet in
    it. A file changed on disk and added again is another file."""
    hunt.search(ALL, 10)
    hunt.add({"omitted": b"wanted"}, index=False)
    hunt.add({"raw": b"wanted", "same": b"other"}, stored=False)
    hunt.add({"tail": b"wanted"}, index=False)
    wanted = rule(has(b"wanted"))
    assert hunt.search(wanted, 4) == {"raw", "omitted", "tail"}
    # Those that are not in the index always are.
    assert hunt.search(rule(has(b"one")), 1 + 2) == {"one"}
    hunt.add({"raw": b"changed", "same": b"wanted"}, stored=False)
    assert hunt.search(wanted, full_run=True) == {"same", "omitted", "tail"}
    assert hunt.search(wanted, 2 + 2) == {"same", "omitted", "tail"}


@pytest.mark.parametrize("admitted, chunk", [(-1, 1), (99, 10_000)])
def test_a_raw_file_written_over_is_scanned(
    hunt, monkeypatch, admitted, chunk
):
    """A scan reads the bytes on disk, so a raw file is left out for its
    hash only while it is the file registered. The web server may not see
    it: a worker looks, when a submission did not do the select."""
    monkeypatch.setattr(dbmodule, "ADMIT_FILES", admitted)
    monkeypatch.setattr(indexbackend, "RAW_CHUNK", chunk)
    files = {"raw": b"old AAAA", "same": b"same AAAA", "gone": b"gone"}
    ids = hunt.add(files, stored=False)
    hunt.search(ALL, 13)
    new, stat, seen = has(b"new AAAA"), os.stat, []
    changed = yara_x.changed_rows
    assert hunt.search(rule(new), 0) == set()
    with hunt.db.session() as session:
        raw, same, gone = (session.get(CatalogFile, id).path for id in ids)
    with open(raw, "wb") as file:
        file.write(b"new AAAA")

    def looks(path, *args, **kwargs):
        seen.append(os.fsdecode(path))
        return stat(path, *args, **kwargs)

    def looks_at_all(paths, stamps, count, before):
        seen.extend(os.fsdecode(path) for path in paths.split(b"\0"))
        return changed(paths, stamps, count, before)

    monkeypatch.setattr(os, "stat", looks)
    monkeypatch.setattr(yara_x, "changed_rows", looks_at_all)
    for source, looked in [
        (rule(new), {raw, same, gone}),
        (rule(f"$a and {new}", A), {raw, same}),
    ]:
        seen.clear()
        job_id = hunt.submit(source)
        assert not {raw, same, gone} & {*seen}
        hunt.drain()
        assert hunt.db.get_job(job_id).total_files == 1
        assert hunt.matched(job_id) == {raw}
        assert {raw, same, gone} & {*seen} == looked
    # The index has its old bytes, so it leaves the file out itself.
    assert (
        hunt.search(rule(f"$b and {new}", 'strings: $b = "new"'), 0) == set()
    )
    # One that can't be read ends a search as it does without values.
    os.remove(gone)
    ends = []
    for full_run in (True, False):
        job_id = hunt.submit(rule(has(b"none")), full_run=full_run)
        hunt.drain()
        ends.append((job := hunt.db.get_job(job_id)).status)
        assert job.files_errored == 1
    assert ends[0] == ends[1]
    # Stored files don't change: a search that finds no other is done.
    hunt.submit(rule(f"$c and {new}", 'strings: $c = "other"'))
    assert (hunt.db.lease("default") is None) == (admitted > 0)


def test_a_hash_select_checks_chunks_together(hunt, monkeypatch):
    """Two changed files in different chunks must both be scanned, even
    when a later chunk is checked while the first is outstanding."""
    ids = hunt.add({f"sample{i}": b"old" for i in range(10)}, stored=False)
    hunt.search(ALL, 20)
    with hunt.db.session() as session:
        paths = [session.get(CatalogFile, i).path for i in (ids[0], ids[-1])]
    for path in paths:
        with open(path, "wb") as file:
            file.write(b"new")
    together, checked = threading.Event(), []
    changed = filerecord.changed_rows

    def check(chunk, names, stamps):
        if ids[0] in chunk:
            checked.append(together.wait(3))
        else:
            together.set()
        return changed(chunk, names, stamps)

    monkeypatch.setattr(indexbackend, "RAW_CHUNK", 2)
    monkeypatch.setattr(filerecord, "changed_rows", check)
    assert hunt.search(rule(has(b"new")), 2) == {"sample0", "sample9"}
    assert checked == [True]


def test_a_hash_select_on_a_slow_disk_says_that_it_goes_on(hunt, monkeypatch):
    """A disk that answers for one file after another: no more than one
    RAW_CHUNK is asked for at once, and each answer is progress."""
    ids = hunt.add({f"file{i}": b"raw" for i in range(12)}, stored=False)
    hunt.search(ALL, 22)
    monkeypatch.setattr(indexbackend, "RAW_CHUNK", 4)
    changed, disk = filerecord.changed_rows, threading.Lock()
    lock, asked, most, answers = threading.Lock(), [0], [0], []

    def one_at_a_time(chunk, *args):
        with lock:
            asked[0] += len(chunk)
            most[0] = max(most[0], asked[0])
        with disk:
            time.sleep(0.02)
        with lock:
            asked[0] -= len(chunk)
            answers.append(time.monotonic())
        return changed(chunk, *args)

    monkeypatch.setattr(filerecord, "changed_rows", one_at_a_time)
    told = []
    monkeypatch.setattr(
        hunt.db,
        "deadline_keeper",
        lambda *args: lambda budget: told.append(time.monotonic()),
    )
    assert hunt.search(rule(has(b"none")), 0) == set()
    assert len(answers) == len(ids) and most[0] <= 4
    assert sum(at > answers[0] for at in told) >= len(ids) - 1


def test_a_failed_chunk_cannot_certify_an_empty_answer(hunt, monkeypatch):
    ids = hunt.add({f"file{i}": b"raw" for i in range(6)}, stored=False)
    hunt.search(ALL, 16)
    monkeypatch.setattr(indexbackend, "RAW_CHUNK", 2)
    changed = filerecord.changed_rows

    def fail_one(chunk, paths, stamps):
        if ids[-1] in chunk:
            raise OSError("checking the last chunk")
        return changed(chunk, paths, stamps)

    job_id = hunt.submit(rule(has(b"missing")))
    with monkeypatch.context() as patch:
        patch.setattr(filerecord, "changed_rows", fail_one)
        hunt.drain()
    job = hunt.db.get_job(job_id)
    assert job.status == JobStatus.incomplete and job.retry_at
    assert job.certificate is None
    hunt.db.watch_searches(job.retry_at + 1)
    hunt.drain()
    assert hunt.db.get_job(job_id).status == JobStatus.done


def test_raw_files_are_looked_at_by_their_own_name_and_stamp(hunt):
    """Beside those with names that aren't UTF-8, one from before stamps were
    kept, one that is retired and one of another group."""
    new, names = b"new", ["a \udcff", "b \udcff", "legacy", "retired", "z"]
    with hunt.db.session() as session:
        session.add(CatalogFile(agent_group="other", path="/none"))
        session.commit()
    ids = hunt.add({name: os.fsencode(name) for name in names}, stored=False)
    hunt.search(ALL, 15)
    with hunt.db.session() as session:
        rows = [session.get(CatalogFile, id) for id in ids]
        files = [row.path for row in rows]
        rows[2].raw_stamp, rows[3].retired_ns = None, 1
        session.commit()
    for name in files[1], files[3]:
        with open(name, "wb") as file:
            file.write(new)
    (name,) = hunt.search(rule(has(new)), 2)
    assert name.startswith("b ")


def test_a_file_retired_since_the_pin_is_scanned(hunt):
    """Also when another search moved the watermark past it: that one asks
    for no row of it."""
    hunt.search(ALL)
    (late,) = hunt.add({"late": b"late"})
    job_id = hunt.submit(rule(has(b"late")))
    claim = hunt.db.lease("default")
    with hunt.db.session() as session:
        path = session.get(CatalogFile, late).path
    hunt.db.retire_catalog_files([path])
    hunt.search(rule(has(b"one")), 1)
    tasks.run_claim(hunt.db, "default", claim)
    hunt.drain()
    assert hunt.matched(job_id) == {path}


def test_too_few_values_do_not_make_a_search(hunt):
    """A search does not list more than half of the files: it streams them
    all, and has their values told."""
    hunt.search(rule(f"$a and {TWO}", A), 3)
    assert hunt.search(rule(has(b"one")), 10) == {"one"}
    assert hunt.search(rule(has(b"last")), 1) == {"last"}


def test_a_search_cut_short_told_what_it_scanned(hunt, monkeypatch):
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 1)
    job_id = hunt.submit(ALL)
    for scanned in range(8):
        tasks.run_claim(hunt.db, "default", hunt.db.lease("default"))
        assert told(hunt) == 4 * scanned
    hunt.db.cancel_job(job_id)
    assert hunt.search(rule(has(OTHERS["other3"])), 3) == {"other3"}
    assert hunt.search(rule(has(OTHERS["other2"])), 1) == {"other2"}


@pytest.mark.parametrize("swept", [False, True])
@pytest.mark.parametrize("together", [False, True])
def test_two_files_of_one_path(hunt, monkeypatch, together, swept):
    """A stored sample, also added as a raw file. A batch with both reads
    the path as one of them, so what it tells is not of both."""
    monkeypatch.setattr(lanes, "enabled", lambda: swept)
    if not together:
        monkeypatch.setattr(dbmodule, "BATCH_SIZE", 1)
        monkeypatch.setattr(dbmodule, "SWEEP_BATCH_BYTES", 1)
    with hunt.db.session() as session:
        path = session.get(CatalogFile, 1).path
    (raw,) = hunt.db.register_catalog_files("default", [path])
    hunt.contents[raw] = b""
    hunt.db.publish_generation(
        "default", raw, [hunt.segment("s", range(1, raw + 1))]
    )
    hunt.search(ALL, 11)
    if together:
        assert told(hunt) == 0
        return
    with open(path, "rb") as file:
        encoded = file.read()
    assert hunt.search(rule(has(b"one")), 1) == {"one"}
    assert hunt.search(rule(has(encoded)), 1) == {"one"}


@pytest.mark.parametrize("works", range(3))
def test_a_lookup_that_fails_costs_a_scan_of_every_file(
    hunt, monkeypatch, works
):
    """At once, or after some that `works`: the submission's, and the one
    of the worker's select. No watermark moves either, which costs time."""
    hunt.search(ALL)
    may_have, calls = learned.may_have, []

    def fails(session, *args):
        session.execute(text("SELECT 1 / 0"))

    def fails_late(*args):
        calls.append(args)
        return (fails if len(calls) > works else may_have)(*args)

    monkeypatch.setattr(learned, "advance", fails)
    monkeypatch.setattr(learned, "may_have", fails_late)
    one = has(b"one")
    assert hunt.search(rule(one), 1 if works > 1 else 10) == {"one"}
    calls.clear()
    small = rule(f"filesize < 50 and {one}")
    assert hunt.search(small, 1 if works > 1 else 8) == {"one"}


@pytest.mark.parametrize("fails_at", [1, 3, 99])
def test_moving_a_watermark_never_ends_a_search(hunt, monkeypatch, fails_at):
    """It takes a big collection longer than a step may: it goes piece by
    piece, and what was done before one takes too long stays."""
    hunt.search(ALL)
    advance, pieces = learned.advance, []

    def slow(session, *args):
        pieces.append(args)
        time.sleep(0.8 if fails_at == 99 else 0)
        if len(pieces) == fails_at:
            session.execute(text("SELECT pg_sleep(60)"))
        return advance(session, *args)

    queue = type(app.app_config.queue)
    monkeypatch.setattr(queue, "job_timeout", property(lambda _: 2))
    monkeypatch.setattr(learned, "advance", slow)
    monkeypatch.setattr(learned, "PIECE", 4)
    assert hunt.search(rule(has(b"one")), 1) == {"one"}
    known = dict(mark="md5 of default")
    with hunt.db.session() as session:
        moved = session.execute(learned._WATERMARK, known).scalar_one()
    assert moved == min(4 * (fails_at - 1), 10)
    hunt.search(rule(has(b"last")), 1)
    with hunt.db.session() as session:
        assert session.execute(learned._WATERMARK, known).scalar_one() == 10


def test_a_watermark_passes_files_that_nobody_can_tell(hunt, monkeypatch):
    """Also when they lie side by side, as those of one folder. Not when
    most of the group is not told: a row for each file, before a search
    has read it, only costs time."""
    monkeypatch.setattr(learned, "PIECE", 5)

    def moved(name):
        known = dict(mark=f"{name} of default")
        with hunt.db.session() as session:
            return session.execute(learned._WATERMARK, known).scalar_one()

    ids = hunt.add({f"raw{i}": b"raw" for i in range(4)}, stored=False)
    hunt.add({f"more{i}": b"more" for i in range(4)})
    for id in ids:
        with hunt.db.session() as session:
            path = session.get(CatalogFile, id).path
        with open(path, "wb") as file:
            file.write(b"written over")
    assert hunt.search(rule(has(b"none")), 18) == set()
    assert (told(hunt), moved("md5")) == (14, 0)
    assert hunt.search(rule(has(b"one")), 1 + 4) == {"one"}
    assert (told(hunt), moved("md5")) == (18, 18)
    for data in (b"none", b"one"):
        hunt.search(rule(f"$a and {has(data, 'sha1')}", A), 3)
    assert (told(hunt), moved("sha1")) == (18 + 3, 0)


def test_a_full_run_neither_tells_nor_uses_values(hunt):
    assert hunt.search(rule(has(b"one")), 10, full_run=True) == {"one"}
    assert told(hunt) == 0
    hunt.search(ALL)
    assert told(hunt) == 4 * 10
    assert hunt.search(rule(has(b"one")), 10, full_run=True) == {"one"}


@pytest.mark.parametrize("swept", [False, True])
def test_a_worker_that_changes_the_bytes_scans_every_file(
    hunt, monkeypatch, swept
):
    """What its filters make of a file has another hash."""
    monkeypatch.setattr(lanes, "enabled", lambda: swept)
    with monkeypatch.context() as patch:
        changes = property(lambda _: True)
        patch.setattr(tasks.PluginManager, "changes_bytes", changes)
        hunt.search(ALL, 10)
        assert told(hunt) == 0
    hunt.search(ALL.replace("console", "math"), 10)
    monkeypatch.setattr(tasks.PluginManager, "changes_bytes", changes)
    assert hunt.search(rule(has(b"one")), 10) == {"one"}


@pytest.mark.parametrize("admitted", [-1, 99])
def test_an_import_hash_is_of_the_build_that_told_it(
    hunt, monkeypatch, admitted
):
    """Another build may read the file in another way. The hashes of its
    bytes stay the same."""
    monkeypatch.setattr(dbmodule, "ADMIT_FILES", admitted)
    hunt.search(ALL)
    asked = {"facts": {"values": [["imphash", ""], ["md5", ""]]}}
    with monkeypatch.context() as patch:
        patch.setattr(yarax, "engine_build_hash", lambda: "other")
        assert learned.names(asked) == ["imphash other", "md5"]
        hunt.search(ALL.replace("console", "math"), 10)
        # One that a web server of that build takes in.
        job_id = hunt.submit(rule(IMPORTS))
    # This worker's build is not that one: it neither uses what was told
    # there, nor tells for it.
    hunt.drain()
    assert hunt.db.get_job(job_id).total_files == 10
    assert len(hunt.matched(job_id)) == 1
    assert hunt.search(rule(f"{IMPORTS} and 1 == 1"), 1) == {"program"}


def test_slow_searches_are_those_no_value_narrows(hunt, monkeypatch):
    def refused(source, **options):
        data = app.QueryRequestSchema(
            method="query", raw_yara=source, **options
        )
        try:
            app.query(data, app.User(None))
            return False
        except app.HTTPException as exc:
            assert "require a full Yara scan" in exc.detail
            return True

    one = rule(has(b"one"))
    entry = dict(raw_yara=one, name="n", owner="o", id=1)
    assert refused(one) and library._search(hunt.db, entry)[0] is None
    hunt.search(ALL)
    assert not refused(one)
    assert refused(one, full_run=True)
    assert library._search(hunt.db, entry)[0]
    # Some files of a size have the hash, or the index finds the others by
    # content. With another rule many are left, whatever their hash.
    small = "filesize < 999"
    content = rule(f"$a or {has(b'one')}", A)
    assert refused(rule(small))
    for source in (one, content, rule(f"{small} and {has(b'one')}")):
        assert not refused(source)
        assert refused(source + f" rule b {{ condition: {small} }}")
    # Whether each file that is left holds one of the strings.
    near = property(lambda _: 64)
    monkeypatch.setattr(type(app.app_config.yarax), "translator_near", near)
    sizes = """
        private rule small { condition: filesize < 999 }
        private rule tiny { condition: filesize < 99 }
    """
    for condition, holds in [
        ("$_a or small", False),
        ("$_a or $_b and small", True),
        ("2 of ($_a, $_b, small, tiny)", False),
        ("3 of ($_a, $_b, small, tiny)", True),
    ]:
        strings = 'strings: $_a = "AAAA" $_b = "BBBB"'
        source = sizes + rule(f"{condition} or {has(b'one')}", strings)
        assert refused(source) != holds, condition


def test_the_preview_goes_by_the_values(hunt, monkeypatch):
    def cost():
        source = rule(has(DATA["big"]))
        return app.yara_check(app.RuleCheckSchema(raw_yara=source))["cost"]

    monkeypatch.setattr(costestimate, "PREVIEW_RETRY_SECONDS", 0)
    assert cost()["bytes"] == sum(map(len, (DATA | OTHERS).values()))
    hunt.search(ALL)
    assert cost()["bytes"] == len(DATA["big"])
    with hunt.db.session() as session:
        learned.distrust(session, ["md5"], 1)
        session.commit()
    assert cost()["bytes"] == len(DATA["big"]) + len(DATA["one"])


def test_a_search_no_value_narrows_waits_for_a_sweep(hunt, monkeypatch):
    """There it goes by the index alone: the values of files may change
    while the sweep runs. The sweep has them told for the next one."""
    monkeypatch.setattr(lanes, "enabled", lambda: True)
    assert hunt.search(rule(has(b"one"))) == {"one"}
    assert hunt.db.get_job(hunt.last).sweep_id and told(hunt) == 10
    # In a big collection, seeing that all are told can take a submission
    # too long. The sweep it gets moves the watermark, so the next one can.
    with monkeypatch.context() as patch:
        patch.setattr(learned, "may_have", lambda *args: None)
        assert hunt.search(rule(has(b"none"))) == set()
    with hunt.db.session() as session:
        known = dict(mark="md5 of default")
        assert session.execute(learned._WATERMARK, known).scalar_one() == 10
    assert hunt.search(rule(has(b"last")), 1) == {"last"}
    assert not hunt.db.get_job(hunt.last).sweep_id


@pytest.fixture
def audited(hunt, monkeypatch):
    """Has the canary audit the last search, and gives its report."""
    canary = SimpleNamespace(canary=SimpleNamespace(enabled=True))
    monkeypatch.setattr(huntcertificate, "app_config", canary)
    run, read = huntcanary._run, huntcanary._read
    monkeypatch.setattr(huntcanary, "_bounded", lambda a: run(hunt.db, a))

    def read_stored(file):
        # These are not named by their hash, as those of a real store.
        if file.source is None:
            return read(file)
        with open(file.path, "rb") as stored:
            return samples.decode(stored.read()), None

    monkeypatch.setattr(huntcanary, "_read", read_stored)

    def audited():
        report = {"status": "pending"}
        while report["status"] == "pending":
            huntcanary._tick(hunt.db, "default")
            certificate = hunt.db.get_job(hunt.last).certificate
            report = certificate["canary"]["default"]
        return report

    audited.canary = canary.canary
    return audited


def test_a_canary_checks_what_the_values_leave_out(hunt, audited, monkeypatch):
    """A file with a wrong value: the audit finds it, and from then on it
    is scanned by every search that asks for one."""
    hunt.search(ALL, 10)
    assert "canary" not in hunt.db.get_job(hunt.last).certificate
    assert hunt.search(rule(has(b"one")), 1) == {"one"}
    report = audited()
    assert (report["status"], report["scanned"]) == ("complete", 9)
    with hunt.db.session() as session:
        session.execute(
            text("UPDATE learnedvalue SET value = 5 WHERE catalog_file_id = 2")
        )
        session.commit()
    # Of searches like these, later ones take over the outcomes. One of them
    # is removed since.
    audited.canary.enabled = False
    others = [
        rule(condition).replace('import "console"', "")
        for condition in (f"{TWO} and 1 == 1", f"{TWO} and true")
    ]
    assert [hunt.search(source) for source in others] == [set(), set()]
    hunt.db.remove_query(hunt.last)
    audited.canary.enabled = True
    two = rule(TWO)
    assert hunt.search(two, 0) == set()
    report = audited()
    assert report["status"] == "miss"
    assert report["miss"]["catalog_file_id"] == 2
    for source in (two, *others):
        assert hunt.search(source, 1) == {"two"}
    assert hunt.search(rule(has(b"one") + " and true"), 2) == {"one"}
    # Told again, and still not trusted.
    assert hunt.search(rule(has(b"none")), 1) == set()
    with monkeypatch.context() as patch:
        patch.setattr(learned, "may_have", lambda *args: None)
        assert audited()["status"] == "unavailable"


def test_a_canary_goes_by_the_raw_files_that_are_registered(hunt, audited):
    """One written over since was scanned for its new bytes, so it is no
    miss that it matches: nothing is wrong with its value."""
    raw, same = hunt.add({"raw": b"old", "same": b"same"}, stored=False)
    hunt.search(ALL, 12)
    with hunt.db.session() as session:
        path = session.get(CatalogFile, raw).path
    with open(path, "wb") as file:
        file.write(b"new")
    assert hunt.search(rule(has(b"new")), 1) == {"raw"}
    report = audited()
    assert report["status"] == "complete", report
    assert (report["scanned"], report["skipped"]) == (11, 1)
    wrong = "UPDATE learnedvalue SET value = 5 WHERE catalog_file_id = :id"
    with hunt.db.session() as session:
        session.execute(text(wrong), dict(id=same))
        session.commit()
    assert hunt.search(rule(has(b"same")), 1) == set()
    report = audited()
    assert report["status"] == "miss"
    assert report["miss"]["catalog_file_id"] == same


def test_a_canary_miss_counts_when_its_search_is_gone(
    hunt, audited, monkeypatch
):
    hunt.search(ALL, 10)
    with hunt.db.session() as session:
        session.execute(
            text("UPDATE learnedvalue SET value = 5 WHERE catalog_file_id = 2")
        )
        session.commit()
    assert hunt.search(rule(TWO), 0) == set()
    run = huntcanary._bounded

    def removed_meanwhile(audit):
        report = run(audit)
        hunt.db.remove_query(hunt.last)
        return report

    monkeypatch.setattr(huntcanary, "_bounded", removed_meanwhile)
    huntcanary._tick(hunt.db, "default")
    assert hunt.search(rule(TWO), 1) == {"two"}


def test_an_explanation_goes_by_the_index_alone(hunt):
    """It does not say that the search read the file."""

    def why(id):
        plugins = tasks.PluginManager("", hunt.db)
        return explain.explain(hunt.db, hunt.last, str(id), plugins)

    hunt.search(ALL)
    hunt.search(rule(has(b"one")), 1)
    assert why(2)["stage"] == "condition_false"
    assert "by it or by one that told its hash" in why(2)["reason"]
    hunt.search(rule(f"$a and {has(b'one')}", A), 0)
    assert why(2)["stage"] == "condition_false"
    assert why(1)["index"]["missing"][0]["lit"] == b"AAAA".hex()


def test_the_values_of_a_translation_are_kept_whole_or_not_at_all():
    facts = {"ir": None, "values": [["md5", "a" * 32]] * 9}
    size = len(json.dumps(facts))
    result = {"combined": "{}", "rules": [], "facts": facts}
    assert yarax.slim_translation(result, size)["facts"] == facts
    assert "facts" not in yarax.slim_translation(result, size - 1)
    dropped = dict(result, combined="x" * (size + 1))
    assert "facts" not in yarax.slim_translation(dropped, size)
