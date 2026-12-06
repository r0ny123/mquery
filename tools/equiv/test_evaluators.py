"""The evaluators decide what ursadb would select, so they get their own tests:
a lenient evaluator would hide false negatives."""

import pytest
from irev import ev_ir, ev_text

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
