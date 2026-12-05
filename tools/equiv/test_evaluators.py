"""The evaluators decide what ursadb would select, so they get their own tests:
a lenient evaluator would hide false negatives."""

import pytest
from irev import ev_ir, ev_text
from ursaeval import UrsaSyntaxError, evaluate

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
    # an unbracketed bound after an OR binds as a | (b & size)
    assert ev_text(f"{A} | {B} & filesize < 3", D)
    assert not ev_text(f"({A} | {B}) & filesize < 3", D)
    assert ev_text("{}", b"")


@pytest.mark.parametrize(
    "bad",
    ["()", "{6162}", f"{A} &", "filesize > 3", "filesize == 3",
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
    assert ev_ir(
        {"min": 2, "of": [{"lit": "616263"}, "all", {"lit": "7a7a7a"}]}, D
    )


def test_legacy_literals():
    assert evaluate("{616263}", b"xxabcxx")
    assert not evaluate("{616263}", b"xxabxcxx")
    assert evaluate('"abc"', b"abc")
    assert evaluate('"a\\x62c"', b"abc")
    assert evaluate('w"abc"', b"a\0b\0c\0")
    assert not evaluate('w"abc"', b"abc")


def test_legacy_short_and_empty():
    assert evaluate("{6162}", b"zzz")
    assert evaluate("{}", b"zzz")
    assert evaluate("", b"") and evaluate(None, b"")
    assert not evaluate("{616263} & {6162}", b"zzz")


def test_legacy_wildcards_and_alternatives():
    assert evaluate("{61 ?? 63}", b"aXc")
    assert not evaluate("{61 ?? 63}", b"ac")
    assert evaluate("{61 6? 63}", b"abc") and not evaluate(
        "{61 6? 63}", b"aXc"
    )
    assert evaluate("{61 ?2 63}", b"abc")
    assert not evaluate("{61 ?2 63}", b"a\x03c")
    assert evaluate("{(61|41) 62 63}", b"Abc")
    assert not evaluate("{(61|41) 62 63}", b"zbc")
    assert evaluate("{(61 62|63) 64 65 66}", b"cdef")
    assert evaluate("{(61|41) (62|42)}", b"zz")  # 2 bytes: not indexable


def test_legacy_grouping_and_min():
    assert evaluate("{616161} | {626262} & {636363}", b"aaa")
    q = "{616161} & {626262} | {636363}"  # a & (b | c)
    assert not evaluate(q, b"ccc") and evaluate(q, b"aaaccc")
    q = "(min 2 of ({616161}, {626262}, {636363}))"
    assert evaluate(q, b"aaa bbb") and not evaluate(q, b"aaa")


@pytest.mark.parametrize(
    "bad",
    ["{61 [2] 63}", "{616", "({616161}", "foo", '"a\\qb"',
     "{616161} ^ {626262}", "{zz zz zz}", "min 2 of", "({616161} & )",
     "{(61|62}"],
)  # fmt: skip
def test_legacy_rejects(bad):
    with pytest.raises(UrsaSyntaxError):
        evaluate(bad, b"aaabbb")
