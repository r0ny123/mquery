"""Rules answered from a per-file record (module output, first 4 KiB and
size) must match exactly what a fresh scan of the whole file matches."""

import hashlib
import importlib
import json
import os
import struct
import time
from time import time_ns
from types import SimpleNamespace

import pytest
import yara_x
from sqlalchemy import create_engine, event
from sqlmodel import SQLModel, select

from .. import indexer, metadata, scanworker, tasks
from ..db import Database
from ..lib import filerecord, yarax
from ..models.yarax import YaraxFilePath, YaraxFileRecord
from ..plugins import PluginManager
from . import test_admission
from .test_admission import configure

env = test_admission.env

if os.environ.get("MQUERY_REQUIRE_YX2URSA"):
    importlib.import_module("yx2ursa")
else:
    pytest.importorskip("yx2ursa")


def pe(imports, code_size):
    """A PE32+ whose import table sits right after `code_size` bytes of
    code, so with a large one the imports are beyond the stored header."""
    text = b"\xcc" * code_size
    idata_rva = 0x1000 + (code_size + 0xFFF) // 0x1000 * 0x1000
    names, strings = [], b""
    for dll, funcs in imports.items():
        hints = []
        for func in funcs:
            hints.append(len(strings))
            strings += (
                b"\0\0" + func.encode() + b"\0" + b"\0" * (len(func) % 2)
            )
        names.append((len(strings), hints))
        strings += dll.encode() + b"\0"
    descriptors = 20 * (len(imports) + 1)
    thunks_at = descriptors + len(strings)
    idata, thunks = bytearray(), bytearray()
    for name, hints in names:
        table = descriptors + len(strings) + len(thunks)
        thunks += b"".join(
            struct.pack("<Q", idata_rva + descriptors + h) for h in hints
        )
        thunks += bytes(8)
        rva = idata_rva + table
        idata += struct.pack(
            "<5I", rva, 0, 0, idata_rva + descriptors + name, rva
        )
    idata += bytes(20) + strings + thunks
    assert thunks_at <= len(idata)
    idata += bytes(-len(idata) % 0x200)
    image = idata_rva + (len(idata) + 0xFFF) // 0x1000 * 0x1000
    sections = b""
    for name, rva, size, at, flags in (
        (b".text", 0x1000, len(text), 0x400, 0x60000020),
        (b".idata", idata_rva, len(idata), 0x400 + len(text), 0xC0000040),
    ):
        sections += struct.pack(
            "<8s6I2HI", name, size, rva, size, at, 0, 0, 0, 0, flags
        )
    directories = bytearray(128)
    directories[8:16] = struct.pack("<2I", idata_rva, descriptors)
    optional = struct.pack(
        "<HBB5IQ2I6H4I2H4Q2I",
        *(0x20B, 14, 0, len(text), len(idata), 0, 0x1000, 0x1000),
        *(0x140000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0),
        *(0, image, 0x400, 0, 3, 0x8160, 1 << 20, 1 << 12, 1 << 20),
        *(1 << 12, 0, 16),
    )
    coff = struct.pack("<2H3I2H", 0x8664, 2, 0, 0, 0, 240, 0x22)
    head = bytearray(0x400)
    head[0:2], head[0x3C:0x40] = b"MZ", struct.pack("<I", 0x40)
    tail = b"PE\0\0" + coff + optional + bytes(directories) + sections
    head[0x40 : 0x40 + len(tail)] = tail
    return bytes(head) + text + idata


KERNEL32 = {"KERNEL32.dll": ["ExitProcess", "GetTickCount"]}
USER32 = {"USER32.dll": ["MessageBoxA"]}
IMPHASH = hashlib.md5(b"kernel32.exitprocess,kernel32.gettickcount")

FILES = {
    "kernel32_big": pe(KERNEL32, 0x3000),
    "user32_big": pe(USER32, 0x3000),
    "kernel32_small": pe(KERNEL32, 0x200),
    "user32_big_again": pe(USER32, 0x5000),
    "text": b"MZ but not a PE" * 400,
    "tiny": b"\x7fELF",
    "empty": b"",
}

RULES = f"""
import "pe"
import "math"
rule imphash {{ condition: pe.imphash() == "{IMPHASH.hexdigest()}" }}
rule imports {{ condition: pe.imports("user32.dll", "MessageBoxA") }}
rule header {{ condition: uint16(0) == 0x5a4d and uint32(0x3c) == 0x40 }}
rule late {{ condition: pe.is_pe and uint8(4095) == 0xcc and filesize > 8KB }}
rule sections {{
    condition: for any s in pe.sections : (s.name == ".idata")
}}
rule two {{ condition: math.max(pe.number_of_sections, 1) == 2 }}
private rule pe_file {{ condition: pe.is_pe }}
rule not_pe {{ condition: not pe_file and filesize < 64 }}
"""


def fresh(rules, data):
    """The truth: a new scanner parses the whole file itself."""
    matched = yara_x.Scanner(rules).scan(data).matching_rules
    return sorted(rule.identifier for rule in matched)


def test_rules_that_read_only_the_record_are_eligible():
    assert filerecord.eligible(RULES)
    assert filerecord.eligible("rule a { condition: filesize > 1 }")
    for rule in (
        'rule a { strings: $a = "x" condition: $a }',
        "rule a { condition: uint32(uint32(0x3c)) == 0x4550 }",
        "rule a { condition: uint32(4094) == 0 }",
        "rule a { condition: float64be(4090) == 0.0 }",
        'import "math" rule a { condition: math.entropy(0, 64) > 7 }',
        'import "pe" rule a { condition: pe.calculate_checksum() == 0 }',
        'import "hash" rule a { condition: hash.md5(0, 2) == "x" }',
        'import "math" private rule a { condition: math.count(0) > 3 }\n'
        "rule b { condition: a }",
        'import "dex" rule a { condition: filesize > 1 }',
        "rule a { condition: ",
    ):
        assert not filerecord.eligible(rule), rule
    # One rule that reads the data keeps the whole source off records.
    assert not filerecord.eligible(
        RULES + "rule data { condition: uint8(9000) == 1 }"
    )


def test_record_answers_exactly_what_a_fresh_scan_does():
    rules = yara_x.compile(RULES)
    scanner = yarax.FileScanner(rules)
    truth = {name: fresh(rules, data) for name, data in FILES.items()}
    stored = {
        name: filerecord.unpack("-", len(data), filerecord.extract(data))
        for name, data in FILES.items()
    }
    seen = {}
    # Back to back, as a worker does, and twice round, so every file
    # follows one with other imports.
    for name, record in list(stored.items()) * 2:
        filerecord.reset()
        outcome = scanner.scan(
            filerecord.replica(record), outputs={"pe": record.outputs["pe"]}
        )
        assert outcome.is_verdict and outcome.size == record.size
        seen[name] = sorted(outcome.rules)
    assert seen == truth
    # The fixtures are worth something: every rule matches somewhere,
    # and the large files need their stored output to be answered.
    assert {rule for names in truth.values() for rule in names} == {
        "imphash",
        "imports",
        "header",
        "late",
        "sections",
        "two",
        "not_pe",
    }
    assert "imphash" in truth["kernel32_big"]
    assert "imphash" not in truth["user32_big"]
    data = FILES["user32_big"]
    bare = filerecord.replica(
        filerecord.unpack("-", len(data), filerecord.extract(data))
    )
    assert fresh(rules, bare) != truth["user32_big"]


def test_stored_output_reads_back_as_yara_x_made_it():
    rules = yara_x.compile('import "pe" rule a { condition: true }')
    for data in FILES.values():
        record = filerecord.unpack("-", len(data), filerecord.extract(data))
        replay = yara_x.Scanner(rules)
        replay.set_module_output("pe", record.outputs["pe"])
        replayed = replay.scan(filerecord.replica(record)).module_outputs
        assert replayed == yara_x.Scanner(rules).scan(data).module_outputs


# In the worker


SOURCE = 'import "pe"\nrule big_pe { condition: pe.is_pe and filesize > 8KB }'


def test_changed_files_are_those_that_may_have_been_written(tmp_path):
    names = ["same", "written", "gone", "same \udcff", "written \udcff", "new"]
    files = [str(tmp_path / name) for name in names]
    for name in files:
        with open(name, "wb") as file:
            file.write(b"x")
    stamps = [filerecord.stamp(os.stat(name)) for name in files]
    for name in files[1], files[4]:
        with open(name, "ab") as file:
            file.write(b"x")
    os.remove(files[2])
    stamps[5] = None
    assert [*filerecord.changed(files, stamps)] == [1, 2, 4, 5]

    paths = b"\0".join(map(os.fsencode, files))
    packed = " ".join(s or "" for s in stamps)
    assert filerecord.changed_rows(list(range(10, 16)), paths, packed) == [
        11,
        12,
        14,
        15,
    ]

    # A write may not show in a stamp from shortly before the pin.
    for name, known in (files[0], stamps[0]), (files[3], stamps[3]):
        since = os.stat(name).st_ctime_ns
        for slack in metadata.FINE_SLACK_NS, metadata.COARSE_SLACK_NS:
            for pin in since + slack - 1, since + slack, since + slack + 1:
                found = [*filerecord.changed([name], [known], pin)] == [0]
                assert found == metadata.changed_since(since, pin)
                assert filerecord.changed_rows(
                    [7], os.fsencode(name), known, pin
                ) == ([7] if found else [])


@pytest.fixture
def records(env, monkeypatch):
    configure(monkeypatch, file_records="true")
    read_paths = []
    read, read_all = yarax.scan_open, yarax.FileScanner.scan_files

    def counting_read(fd, *args, **kwargs):
        # The worker reads the file it has open, by its descriptor.
        read_paths.append(os.path.realpath(f"/proc/self/fd/{fd}"))
        return read(fd, *args, **kwargs)

    def counting_all_read(scanner, files, stamps, at, *args):
        ended = read_all(scanner, files, stamps, at, *args)
        read_paths.extend(files[at : ended[0]])
        if ended[1] is not None:
            read_paths.append(files[ended[0]])
        return ended

    monkeypatch.setattr(yarax, "scan_open", counting_read)
    monkeypatch.setattr(yarax.FileScanner, "scan_files", counting_all_read)
    env.read_paths = read_paths
    return env


def outcomes(env, files, source=SOURCE):
    """A worker's scan of a batch of `files`: the outcome of each, with
    the rules of its match row."""
    agent = object.__new__(tasks.Agent)
    agent.db = env.db
    # Pinned well after the samples were written.
    job = SimpleNamespace(raw_yara=source)
    env.read_paths.clear()
    state = scanworker.ProcessState(env.db, PluginManager("", env.db))
    clean = yarax.Outcome(yarax.NO_MATCH)
    listed = scanworker.settle(
        scanworker.scan_batch(
            state,
            scanworker.ScanJob(
                "JOB",
                source,
                time_ns() + 60 * 10**9,
                raw_stamps={
                    name: filerecord.stamp(os.stat(name))
                    for name in files
                    if os.path.exists(name)
                },
            ),
            files,
            agent.records(job, files),
        )
    )
    return dict.fromkeys(files, clean) | {
        files[at]: outcome._replace(rules=json.loads(row)["matches"])
        if row
        else outcome
        for at, outcome, row in listed
    }


def scan(env, files, source=SOURCE):
    """What a worker's scan of a batch of `files` matches, by file."""
    found = outcomes(env, files, source)
    assert all(outcome and outcome.is_verdict for outcome in found.values())
    return {
        name: outcome.rules
        for name, outcome in found.items()
        if outcome.kind == yarax.MATCH
    }


def test_batch_looks_up_its_records_in_one_query(records, tmp_path):
    files = [tmp_path / name for name in ("first", "second", "wrong-build")]
    contents = [
        FILES["kernel32_big"],
        FILES["user32_big"],
        FILES["user32_big_again"],
    ]
    with records.db.session() as session:
        for path, data, build in zip(
            files,
            contents,
            [filerecord.build()] * 2 + ["older"],
            strict=True,
        ):
            path.write_bytes(data)
            name = str(path)
            digest = hashlib.sha256(data).hexdigest()
            session.add(
                YaraxFilePath(
                    path=name,
                    sha256=digest,
                    stamp=filerecord.stamp(os.stat(name)),
                )
            )
            session.add(
                YaraxFileRecord(
                    sha256=digest,
                    build=build,
                    size=len(data),
                    record=filerecord.extract(data),
                )
            )
        session.commit()

    queries = []
    event.listen(
        records.db.engine,
        "before_cursor_execute",
        lambda *args: queries.append(args[2]),
    )
    found = scan(records, [str(path) for path in files])
    assert len(queries) == 1
    assert records.read_paths == [str(files[-1])]
    assert list(found.values()) == [["big_pe"]] * 3


def test_name_that_is_not_utf8_does_not_stop_the_lookup(tmp_path):
    db = Database()
    db.engine = create_engine("sqlite://")
    SQLModel.metadata.create_all(
        db.engine, tables=[YaraxFileRecord.__table__, YaraxFilePath.__table__]
    )
    data = FILES["kernel32_big"]
    digest = hashlib.sha256(data).hexdigest()
    with db.session() as session:
        session.add(YaraxFilePath(path="/ok", sha256=digest, stamp="s"))
        session.add(
            YaraxFileRecord(
                sha256=digest,
                build=filerecord.build(),
                size=len(data),
                record=filerecord.extract(data),
            )
        )
        session.commit()
    found = db.file_records(["/ok", "/caf\udce9"], filerecord.build())
    assert list(found) == ["/ok"]


def test_indexed_file_is_answered_from_its_record(records):
    big = records.sample("big", FILES["kernel32_big"])
    small = records.sample("small", FILES["kernel32_small"])
    unindexed = records.sample("unindexed", FILES["user32_big"])
    for path in (big, small):
        filerecord.save(records.db, path)
    found = scan(records, [big, small, unindexed])
    assert records.read_paths == [unindexed]
    assert found == {big: ["big_pe"], unindexed: ["big_pe"]}


def test_added_files_get_their_records_once(records):
    paths = [
        records.sample("big", FILES["kernel32_big"]),
        records.sample("small", FILES["kernel32_small"]),
    ]
    for _ in range(2):  # Adding the files again changes no record.
        indexer.add_files(records.db, "default", paths)
        with records.db.session() as session:
            assert len(session.exec(select(YaraxFilePath)).all()) == 2
            assert len(session.exec(select(YaraxFileRecord)).all()) == 2
    found = scan(records, paths)
    assert records.read_paths == [] and list(found) == [paths[0]]


def test_record_of_another_release_is_not_used(records, monkeypatch):
    path = records.sample("old", FILES["kernel32_big"])
    with monkeypatch.context() as patch:
        patch.setattr(yarax, "build_version", lambda: "1.24.0")
        filerecord.save(records.db, path)
    found = scan(records, [path])
    assert records.read_paths == [path] and found == {path: ["big_pe"]}


def test_record_of_a_file_changed_since_is_not_used(records):
    path = records.sample("changed", FILES["kernel32_big"])
    filerecord.save(records.db, path)
    with open(path, "r+b") as handle:
        handle.write(b"XX")  # Same length, no longer a PE.
    found = scan(records, [path])
    assert records.read_paths == [path] and not found


def test_record_is_tied_to_the_file_its_bytes_came_from(records, monkeypatch):
    pe_file = records.sample("pe", FILES["kernel32_big"])
    other = records.sample("other", bytes(len(FILES["kernel32_big"])))
    link = records.sample("link", b"")
    os.remove(link)
    os.symlink(pe_file, link)
    read = yarax.read_file_stat

    def retargeted(path, *args):
        # The link points elsewhere for exactly the read.
        os.replace(_symlink(other, link + ".new"), link)
        try:
            return read(path, *args)
        finally:
            os.replace(_symlink(pe_file, link + ".new"), link)

    with monkeypatch.context() as patch:
        patch.setattr(yarax, "read_file_stat", retargeted)
        filerecord.save(records.db, link)
    found = scan(records, [link])
    assert records.read_paths == [pe_file] and found == {link: ["big_pe"]}


def _symlink(target, path):
    os.symlink(target, path)
    return path


def test_record_that_cannot_be_replayed_falls_back_to_the_file(
    records, monkeypatch
):
    big = records.sample("big", FILES["kernel32_big"])
    damaged = records.sample("damaged", FILES["user32_big"])
    for path in (big, damaged):
        filerecord.save(records.db, path)
    unpack = filerecord.unpack

    def broken(sha256, size, blob):
        record = unpack(sha256, size, blob)
        if sha256 == hashlib.sha256(FILES["user32_big"]).hexdigest():
            record.outputs["pe"] = b"\xff not a pe message"
        return record

    def no_memory(record):
        raise MemoryError

    monkeypatch.setattr(filerecord, "unpack", broken)
    found = scan(records, [big, damaged])
    assert records.read_paths == [damaged]
    assert found == {big: ["big_pe"], damaged: ["big_pe"]}
    monkeypatch.setattr(filerecord, "replica", no_memory)
    found = scan(records, [big])
    assert records.read_paths == [big] and found == {big: ["big_pe"]}


def test_failed_replay_past_the_deadline_does_not_read_the_file(
    records, monkeypatch
):
    path = records.sample("big", FILES["kernel32_big"])
    filerecord.save(records.db, path)
    configure(monkeypatch, file_records="true", hard_timeout=1)

    def slow_failure(*args):
        time.sleep(1.1)

    monkeypatch.setattr(scanworker, "replay", slow_failure)
    (outcome,) = outcomes(records, [path]).values()
    assert records.read_paths == []
    assert outcome == yarax.Outcome(yarax.TIMEOUT, "deadline:record")


def test_rule_that_reads_the_data_never_uses_records(records):
    path = records.sample("big", FILES["kernel32_big"])
    filerecord.save(records.db, path)
    source = SOURCE + "\nrule data { condition: uint8(0x3000) == 0xcc }"
    found = scan(records, [path], source)
    assert records.read_paths == [path]
    assert found == {path: ["big_pe", "data"]}


def test_records_stay_off_by_default(records, monkeypatch):
    monkeypatch.delenv("YARAX_FILE_RECORDS")
    configure(monkeypatch)
    path = records.sample("big", FILES["kernel32_big"])
    filerecord.save(records.db, path)
    assert tasks.app_config.yarax.file_records is False
    scan(records, [path])
    assert records.read_paths == [path]
