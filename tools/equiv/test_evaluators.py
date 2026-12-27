"""The evaluators decide what ursadb would select, so they get their own tests:
a lenient evaluator would hide false negatives."""

import hashlib
import random

import pytest
from check import Report
from crafted import plant_across_cut
from irev import Chunker, ev_ir, ev_text, has

D = b"xxabcxxdefxx"
A, B, Z = "{616263}", "{646566}", "{7a7a7a}"


def test_text_and_or_grouping():
    assert ev_text(f"{A} & {B}", D) and not ev_text(f"{A} & {Z}", D)
    # equal precedence, grouped to the right: z & a | a == z & (a | a)
    assert not ev_text(f"{Z} & {A} | {A}", D)
    assert ev_text(f"({Z} & {A}) | {A}", D)
    assert ev_text(f"{A} | {Z} & {Z}", D)
    assert not ev_text(f"({A} | {Z}) & {Z}", D)


def test_text_min_and_filesize():
    assert ev_text(f"(min 2 of ({A}, {Z}, {B}))", D)
    assert not ev_text(f"(min 3 of ({A}, {Z}, {B}))", D)
    assert ev_text(f"({A} & filesize < 13)", D)
    assert not ev_text(f"({A} & filesize < 12)", D)
    assert ev_text(f"({A} & filesize <= 12)", D)
    assert not ev_text(f"({A} & filesize > 12)", D)
    assert ev_text(f"({A} & filesize >= 12)", D)
    # an unbracketed bound after an OR binds as a | (b & size)
    assert ev_text(f"{A} | {B} & filesize < 3", D)
    assert not ev_text(f"({A} | {B}) & filesize < 3", D)
    assert ev_text("{}", b"")


@pytest.mark.parametrize(
    "bad",
    ["()", "{6162}", f"{A} &", "filesize == 3",
     f"(min 0 of ({A}))", f"{A} {B}", '"abc"'],
)  # fmt: skip
def test_text_rejects(bad):
    with pytest.raises(ValueError):
        ev_text(bad, D)


@pytest.mark.parametrize(
    "bad",
    [{"x": 1}, {"lit": "6162"}, {"and": []}, {"min": 0, "of": ["all"]},
     "everything"],
)  # fmt: skip
def test_ir_rejects(bad):
    with pytest.raises(ValueError):
        ev_ir(bad, D)


def test_ir():
    assert ev_ir({"and": [{"lit": "616263"}, {"filesize_le": 12}]}, D)
    assert not ev_ir({"and": [{"lit": "616263"}, {"filesize_lt": 12}]}, D)
    assert ev_ir({"size": [[12, 2**64 - 1]]}, D)
    assert not ev_ir({"size": [[13, 2**64 - 1]]}, D)
    assert ev_ir(
        {"min": 2, "of": [{"lit": "616263"}, "all", {"lit": "7a7a7a"}]}, D
    )


def test_chunker_matches_the_reference_cuts():
    r = random.Random(1)
    d = bytes(r.randrange(256) for _ in range(20000))
    assert Chunker().cuts(d) == [4975, 6323, 8418, 9703, 11978, 15142]
    assert Chunker(16, 64).cuts(d[:600]) == [142, 182, 257, 332, 424, 446, 531]
    with pytest.raises(ValueError):
        Chunker(300, 1024)


def _near(lit, span):
    return {"near": {"lit": lit.hex()}, "span": span}


def test_near_per_unit():
    r = random.Random(2)
    c = Chunker()
    m = r.randbytes(257)
    for k in (1, 256):
        f, m = plant_across_cut(
            c, r, lambda m=m: m, k, None if k == 1 else (254, 255)
        )
        # a seam holds every 256 bytes across the cut, never all 257
        assert ev_ir(_near(m[:256], 256), f, c)
        assert ev_ir(_near(m[1:], 256), f, c)
        assert not ev_ir(_near(m, 256), f, c)
        # spans over the index's w are answered per file
        assert ev_ir(_near(m, 257), f, c)
    d = r.randbytes(20000)
    both = {"near": {"and": [{"lit": d[:4].hex()}, {"lit": d[-4:].hex()}]}}
    assert not ev_ir({**both, "span": 256}, d, c)
    assert ev_ir({**both, "span": 20000}, d, c)


@pytest.mark.parametrize(
    "bad",
    [{"near": {"lit": "616263"}}, {"near": "all", "span": 4},
     {"near": {"min": 1, "of": [{"lit": "616263"}]}, "span": 4},
     {"near": {"filesize_le": 9}, "span": 4},
     {"near": {"lit": "616263"}, "span": 0}],
)  # fmt: skip
def test_near_rejects(bad):
    with pytest.raises(ValueError):
        ev_ir(bad, D, Chunker())


def test_near_needs_a_unit_model():
    with pytest.raises(ValueError):
        ev_ir({"near": {"lit": "616263"}, "span": 3}, D)


def test_literals_as_grams():
    # ursadb has every g4 gram of ABCDE in ABCDxBCDE, not the string
    assert has(b"ABCDE", b"ABCDxBCDE") and not has(
        b"ABCDE", b"ABCDxBCDE", False
    )
    assert ev_ir({"lit": "4142434445"}, b"ABCDxBCDE", Chunker())
    assert not ev_ir({"lit": "4142434445"}, b"ABCDxBCDE")
    assert ev_text("{4142434445}", b"ABCDxBCDE", True)
    # repeated grams: one AAAA stands for any run of A
    assert has(b"A" * 300, b"xAAAAx")
    # w4: 4 printable UTF-16LE characters in an 8-byte window
    wide = "ABCDE".encode("utf-16le")
    assert has(wide, wide) and not has(wide, wide[:8] + b"-" + wide[8:])
    # a 3-byte literal is a g3 gram of the file, also inside near
    q = {"near": {"and": [{"lit": "414243"}, {"lit": "58595a5a"}]}, "span": 4}
    d = b"ABC" + bytes(5000) + b"XYZZ" + bytes(5000)
    assert ev_ir(q, d, Chunker(8, 32))


def test_window_under_the_span():
    # { 41 42 43 44 [0-3] 57 58 59 5A } matches 11 bytes: cut after the A,
    # a window of 11 keeps both literals in one seam, a window of 10 does not
    q = {"and": [{"lit": "41424344"}, {"lit": "5758595a"}]}
    for w in (10, 11):
        c = Chunker(w, 64)
        f, _ = plant_across_cut(c, random.Random(w), lambda: b"ABCDxxxWXYZ", 1)
        assert ev_ir({"near": q, "span": 11}, f, c)
        assert ev_ir({"near": q, "span": 10}, f, c) == (w == 11)


def test_facts():
    """A matched file has a value they name, or is in the query left."""
    everything = {"rule": "r", "ir": "all", "query": "{}"}
    answer = {"combined": "{}", "combined_ir": "all", "rules": [everything]}

    def failures(ir, *values):
        report = Report("facts")
        facts = {"ir": ir, "values": values}
        report.yx2ursa({**answer, "facts": facts}, {"r"}, D, "")
        return [row["kind"] for row in report.failures]

    miss = ["FALSE NEGATIVE (facts)"]
    md5, sha1 = hashlib.md5(D).hexdigest(), hashlib.sha1(D).hexdigest()
    assert failures(None, ["md5", "0a"], ["sha1", sha1]) == []
    assert failures({"lit": "616263"}, ["md5", "0a"]) == []
    assert failures({"lit": "7a7a7a"}, ["md5", md5]) == []
    assert failures({"lit": "7a7a7a"}, ["sha1", md5]) == miss
    assert failures(None, ["md5", md5.upper()], ["imphash", md5]) == miss
    assert failures(None, ["crc32", md5]) == ["bad query"]
