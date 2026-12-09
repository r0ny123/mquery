"""The rule speed check: why YARA-X finds a pattern or a loop slow, in
plain words, and a faster rewrite only where the same files match."""

import logging
import re

import pytest
from fastapi import HTTPException
import yara_x
from sqlmodel import SQLModel, create_engine, select

from .. import admission, app
from ..db import Database
from ..lib import rulespeed, yarax
from ..models.yarax import YaraxRuleset
from ..schema import RuleCheckSchema
from .conftest import reset_database

BASE64 = (
    "rule b64 { strings: "
    r"$a = /([A-Za-z0-9+\/]{4}){3,}([A-Za-z0-9+\/]{2}==|[A-Za-z0-9+\/]{3}=)?/"
    " condition: $a }"
)
LOOP = (
    'rule loop { strings: $a = "abcd" '
    "condition: for all i in (1..#a): (@a[i] > 10) }"
)


@pytest.fixture
def db(database_url, monkeypatch):
    db = Database()
    db.engine = create_engine(database_url)
    reset_database(db.engine)
    SQLModel.metadata.create_all(db.engine)
    monkeypatch.setattr(app, "db", db)
    yield db
    db.engine.dispose()


def refusal(source):
    with pytest.raises(yarax.RuleRejected) as caught:
        yarax.compile_isolated(source)
    return caught.value


def test_refusal_of_a_slow_regex_says_why_and_how_to_fix_it():
    refused = refusal(BASE64)
    (error,) = refused.errors
    assert error["code"] == "E018"
    for text in (str(refused), error["message"]):
        assert "no fixed text" in text
        assert "open-ended loop ({3,})" in text
        assert r"`$a = /([A-Za-z0-9+\/]{4}){3}/`" in text


@pytest.mark.parametrize(
    "pattern, reason",
    [
        ("{ 00 00 00 00 }", "Its fixed bytes (00 00 00 00) are ones most"),
        ("{ 00 }", "Its fixed bytes (00) are ones most files"),
        ("{ 4D ?? [0-] 5A }", "the jump [0-] then looks far ahead"),
        ('"a" wide nocase', "only 1 byte long, and nocase + wide multiply"),
        (r"/(\d{1,3}\.){3}\d{1,3}/", r"`$a = /(\d{1,3}\.){3}\d/`"),
    ],
)
def test_each_slow_pattern_gets_its_own_reason(pattern, reason):
    source = f"rule r {{ strings: $a = {pattern} condition: $a }}"
    errors = refusal(source).errors
    assert [e["code"] for e in errors] == ["E018"]
    assert reason in errors[0]["message"]


@pytest.mark.parametrize(
    "condition",
    ["#a > 1", "$a at 0", "$a in (0..10)", "!a[1] == 3", "@a[1] == 0"],
)
def test_no_rewrite_when_the_condition_could_tell_it_apart(condition):
    source = (
        r"rule r { strings: $a = /[A-Za-z0-9+\/]{100,}/ "
        f"condition: {condition} }}"
    )
    message = refusal(source).errors[0]["message"]
    assert "open-ended loop" in message
    assert "Faster" not in message


def test_no_rewrite_for_fullword():
    source = r"rule r { strings: $a = /[A-Za-z0-9+\/]{100,}/ fullword condition: $a }"
    assert "Faster" not in refusal(source).errors[0]["message"]


@pytest.mark.parametrize(
    "regex",
    [
        r"([A-Za-z0-9+\/]{4}){3,}([A-Za-z0-9+\/]{2}==|[A-Za-z0-9+\/]{3}=)?",
        r"([A-Za-z0-9]{4})*([A-Za-z0-9]{2}==|[A-Za-z0-9]{3}=|[A-Za-z0-9]{4})",
        r"(\d{1,3}\.){3}\d{1,3}",
        r"([\w\.-]+)",
        r"a+[b\]]*c{2,5}d?",
        r"x{0,3}?[^y]+?z+?",
    ],
)
def test_rewrite_matches_the_same_texts(regex):
    shorter = rulespeed._shortest(regex)
    assert shorter and shorter != regex

    def rules(r):
        compiler = yara_x.Compiler()
        compiler.add_source(f"rule r {{ strings: $a = /{r}/ condition: $a }}")
        return yara_x.Scanner(compiler.build())

    before, after = rules(regex), rules(shorter)
    texts = [
        b"",
        b"abcd",
        b"QUJD==",
        b"abcdefghijkl",
        b"abcdefghijk==",
        b"1.2.3.4",
        b"1.2.3.",
        b"abccd",
        b"zz",
        b"xxxyz",
        b"abbbbccccccd",
        b"\x00\x01",
        b"-",
    ]
    for text in texts:
        assert bool(before.scan(text).matching_rules) == bool(
            after.scan(text).matching_rules
        ), text


def test_rewrite_keeps_alternation_and_anchors_whole():
    assert rulespeed._shortest("ab+|cd*") is None
    assert rulespeed._shortest("^ab*") == "^a"


def test_slow_loop_is_a_warning_with_a_reason_and_never_refused(db):
    compiled = yarax.compile_isolated(LOOP)
    assert compiled.warnings == 1
    result = app.yara_check(RuleCheckSchema(raw_yara=LOOP))
    assert result["errors"] == []
    (warning,) = result["warnings"]
    assert warning["code"] == "potentially_slow_loop"
    assert LOOP[warning["start"] : warning["end"]] == "(1..#a)"
    assert "runs once for every match of $a" in warning["message"]


def test_submission_carries_the_slow_loop_warning(db, monkeypatch):
    first = admission.admit(db, LOOP)
    assert first.error is None
    assert first.slow
    assert first.slow[0].startswith("potentially slow loop: ")
    monkeypatch.setattr(yarax, "compile_isolated", None)
    assert admission.admit(db, LOOP).slow == first.slow
    assert app.yara_check(RuleCheckSchema(raw_yara=LOOP))["warnings"]


SLOW_RE = r"/[0-9]*[a-z]+/"


def suggested(source):
    """The rewrites a refusal suggests, as (start, end, declaration)."""
    try:
        yarax.compile_rules(source, serialize=False)
    except yarax.RuleRejected as refused:
        return [
            (e["start"], e["end"], found.group(1))
            for e in refused.errors
            if (found := re.search(r"match: `(.*?)` \(", e["message"]))
        ]
    return []


def same_files(source, texts):
    """Apply the suggested rewrites; both rules must match the same
    texts. Returns the rewritten source."""
    rewrites = suggested(source)
    assert rewrites
    new = source.encode()
    for start, end, decl in sorted(rewrites, reverse=True):
        new = new[:start] + decl.encode() + new[end:]

    def scanner(text):
        return yara_x.Scanner(yara_x.compile(text))

    before, after = scanner(source), scanner(new.decode())
    for text in texts:
        assert [r.identifier for r in before.scan(text).matching_rules] == [
            r.identifier for r in after.scan(text).matching_rules
        ], text
    return new.decode()


@pytest.mark.parametrize(
    "condition",
    [
        "any of them in (0..1)",
        "all of them at 0",
        "100% of them in (0..0)",
        "any of ($a) at 0",
        "any of ($a*) in (0..1)",
        "for any of them : ( $ at 0 )",
        "for any of them : ( @ [1] == 0 )",
        "with o = 0 : ( $a at o )",
    ],
)
def test_no_rewrite_when_a_set_or_a_loop_tests_offsets(condition):
    for name in ("$a", "$"):
        source = (
            f"rule r {{ strings: {name} = {SLOW_RE} condition: {condition} }}"
        )
        if name == "$" and "$a" in condition:
            continue
        assert suggested(source) == [], source


@pytest.mark.parametrize(
    "condition",
    [
        "/* rule x */ $a and @a[1] == 0",
        "$a // rule x\n and @a[1] == 0",
        '$a and "rule x" != "" and @a[1] == 0',
        '$a and "x" matches /}/ and @a[1] == 0',
    ],
)
def test_the_whole_condition_is_read_past_comments_and_strings(condition):
    source = f"rule r {{ strings: $a = {SLOW_RE} condition: {condition} }}"
    assert suggested(source) == []


def test_the_condition_is_found_past_comments_and_strings_before_it():
    source = (
        f"rule r {{ strings: $a = {SLOW_RE} "
        '$b = "condition: $a }" $c = { 00 /* } */ 01 } '
        "condition: any of them at 0 }"
    )
    assert suggested(source) == []
    # Presence only: still offered, past the same comments and strings.
    offered = source.replace("any of them at 0", "$a or $b or $c")
    assert same_files(offered, [b"12345abc", b"abc", b"1"])


def test_rewrite_keeps_an_inline_flag_in_its_group():
    assert rulespeed._shortest("[a-c]((?s).).+") == "[a-c]((?s).)."
    assert rulespeed._shortest("x(a(?i)b)c*") == "x(a(?i)b)"
    same_files(
        r"rule r { strings: $a = /[a-c]((?s).).+/ condition: $a }",
        [b"a\n\n", b"a\nb", b"ab\n", b"abc"],
    )


def test_rewrite_of_posix_classes_compiles_and_matches_the_same():
    new = same_files(
        r"rule r { strings: $a = /[[:alpha:]]+[[:digit:]]?/ condition: $a }",
        [b"a1", b"ab", b"1", b""],
    )
    assert "/[[:alpha:]]/" in new
    assert rulespeed._shortest("[a[0-9]]+x?") == "[a[0-9]]"


def test_a_rewrite_that_does_not_compile_is_not_offered(monkeypatch):
    monkeypatch.setattr(rulespeed, "_shortest", lambda regex: "[a-z")
    source = f"rule r {{ strings: $a = {SLOW_RE} condition: $a }}"
    with pytest.raises(yarax.RuleRejected) as caught:
        yarax.compile_rules(source, serialize=False)
    message = caught.value.errors[0]["message"]
    assert "open-ended loop" in message
    assert "Faster" not in message


@pytest.mark.parametrize(
    "pattern", ["{ 00 /* [a-b] */ }", "{ 00 // [x-y]\n }"]
)
def test_hex_comments_keep_the_refusal(pattern):
    source = f"rule r {{ strings: $a = {pattern} condition: $a }}"
    refused = refusal(source)
    assert [e["code"] for e in refused.errors] == ["E018"]
    assert "error[E018]: slow pattern" in str(refused)


def test_a_failing_reason_never_changes_the_verdict(monkeypatch, caplog):
    def broken(*args, **kwargs):
        raise ValueError("bug")

    monkeypatch.setattr(rulespeed, "explain", broken)
    source = f"rule r {{ strings: $a = {SLOW_RE} condition: $a }}"
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(yarax.RuleRejected) as caught:
            yarax.compile_rules(source, serialize=False)
    assert "= why" not in str(caught.value)
    assert caught.value.errors[0]["code"] == "E018"
    assert "no reason for E018" in caplog.text
    compiled = yarax.compile_rules(LOOP, serialize=False)
    assert compiled.warnings == 1
    assert compiled.slow == ()


def test_many_slow_patterns_give_a_small_refusal():
    count = 2000
    source = "\n".join(
        f"rule r{i} {{ strings: $a = {SLOW_RE} condition: $a }}"
        for i in range(count)
    )
    refused = refusal(source)
    message = str(refused)
    assert message.count("= why: ") == 1
    assert f"= and {count - 1} more slow patterns" in message
    assert len(message) < 2048
    assert refused.error_count == count
    assert len(refused.errors) == 100
    assert all("Faster" in e["message"] for e in refused.errors)


def test_verdict_stored_before_the_reasons_gets_them_once(db, monkeypatch):
    with db.session() as session:
        for source, status, error in (
            (LOOP, "compiled", None),
            (BASE64, "rejected", "error[E018]: slow pattern (old message)"),
        ):
            session.add(
                YaraxRuleset(
                    status=status,
                    error=error,
                    imports=[],
                    **admission._ruleset_key(source, admission.options()),
                )
            )
        session.commit()
    loop = admission.admit(db, LOOP)
    assert loop.slow and "every match of $a" in loop.slow[0]
    refused = admission.admit(db, BASE64)
    assert refused.error and "= why: " in refused.error
    monkeypatch.setattr(yarax, "compile_isolated", None)
    assert admission.admit(db, LOOP).slow == loop.slow
    assert admission.admit(db, BASE64).error == refused.error
    shown = app.yara_check(RuleCheckSchema(raw_yara=BASE64))
    assert "explained" not in shown
    assert "Faster" in shown["errors"][0]["message"]
    with db.session() as session:
        rows = session.exec(select(YaraxRuleset)).all()
    assert {r.diagnostics["explained"] for r in rows} == {rulespeed.VERSION}


def test_check_keeps_the_reasons_of_an_older_verdict(db, monkeypatch):
    with db.session() as session:
        session.add(
            YaraxRuleset(
                status="compiled",
                imports=[],
                **admission._ruleset_key(LOOP, admission.options()),
            )
        )
        session.commit()
    live = app.yara_check(RuleCheckSchema(raw_yara=LOOP))
    assert live["warnings"]
    monkeypatch.setattr(yarax, "compile_isolated", None)
    assert app.yara_check(RuleCheckSchema(raw_yara=LOOP)) == live


def _old_row(db, source=LOOP):
    with db.session() as session:
        session.add(
            YaraxRuleset(
                status="compiled",
                imports=[],
                **admission._ruleset_key(source, admission.options()),
            )
        )
        session.commit()


def _marker(db):
    with db.session() as session:
        (row,) = session.exec(select(YaraxRuleset)).all()
    return (row.diagnostics or {}).get("explained")


def test_check_of_an_older_verdict_with_a_busy_slot_serves_the_stored_one(
    db, monkeypatch
):
    _old_row(db)
    monkeypatch.setattr(yarax, "compile_isolated", None)
    assert admission._check_slot.acquire(blocking=False)
    try:
        shown = app.yara_check(RuleCheckSchema(raw_yara=LOOP))
    finally:
        admission._check_slot.release()
    assert shown == {"errors": []}
    assert _marker(db) is None


def test_check_whose_refresh_times_out_serves_the_stored_verdict_once(
    db, monkeypatch
):
    _old_row(db)
    monkeypatch.setattr(admission, "_refresh_timeouts", {})
    calls = []

    def times_out(*args, **kwargs):
        calls.append(1)
        raise yarax.CompileTimeout("simulated")

    monkeypatch.setattr(yarax, "compile_isolated", times_out)
    assert app.yara_check(RuleCheckSchema(raw_yara=LOOP)) == {"errors": []}
    assert app.yara_check(RuleCheckSchema(raw_yara=LOOP)) == {"errors": []}
    assert calls == [1]
    assert _marker(db) is None


def test_check_without_a_stored_verdict_still_reports_a_timeout(
    db, monkeypatch
):
    def times_out(*args, **kwargs):
        raise yarax.CompileTimeout("simulated")

    monkeypatch.setattr(yarax, "compile_isolated", times_out)
    with pytest.raises(HTTPException) as caught:
        app.yara_check(RuleCheckSchema(raw_yara=LOOP))
    assert caught.value.status_code == 422


def test_a_newer_marker_is_fresh_and_is_not_compiled_again(db, monkeypatch):
    _old_row(db)
    with db.session() as session:
        (row,) = session.exec(select(YaraxRuleset)).all()
        row.diagnostics = {"errors": [], "explained": rulespeed.VERSION + 1}
        session.add(row)
        session.commit()
    monkeypatch.setattr(yarax, "compile_isolated", None)
    assert app.yara_check(RuleCheckSchema(raw_yara=LOOP)) == {"errors": []}
    assert not admission.admit(db, LOOP).slow
    assert _marker(db) == rulespeed.VERSION + 1
