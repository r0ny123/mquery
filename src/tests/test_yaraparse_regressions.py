"""Regression tests: the YARA prefilter must never drop a real match."""

import sys
from importlib import import_module
from pathlib import Path

import pytest  # type: ignore
import yara  # type: ignore
from fastapi import HTTPException

from lib.yaraparse import UrsaExpression, combine_rules, main, parse_yara


def string_query(string, condition="$a"):
    (rule,) = parse_yara(
        f"rule t {{ strings: $a = {string} condition: {condition} }}"
    )
    return rule.parse().query


@pytest.mark.parametrize(
    "modifier",
    [
        "base64",
        "base64wide",
        "wide base64",
        'base64("ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210-_")',
    ],
)
def test_c6_1_base64_needs_full_scan(modifier):
    assert string_query(f'"abcdef" {modifier}') == "{}"


def test_c6_2_wildcard_counts_unknown_members():
    strings = '"hello" $a2 = /[0-9]+/'
    assert string_query(strings, "any of ($a*)") == "{}"
    assert string_query(strings, "any of them") == "{}"
    assert string_query(strings, "2 of ($a*)") == "(min 1 of ({68656c6c6f}))"


def test_c6_3_wildcard_includes_each_anonymous_string():
    strings = '"hello" $ = "world" $ = "third"'
    assert string_query(strings, "1 of ($*)") == (
        "(min 1 of ({68656c6c6f}, {776f726c64}, {7468697264}))"
    )
    assert string_query(strings, "all of ($*)") == "(min 1 of ({68656c6c6f}))"
    assert string_query(strings, "all of them") == (
        "(min 3 of ({68656c6c6f}, {776f726c64}, {7468697264}))"
    )


@pytest.mark.parametrize(
    "modifier,expected",
    [
        ("", "{(61|41) (62|42) (63|43)}"),
        (" wide", "{(61|41) 00 (62|42) 00 (63|43) 00}"),
    ],
)
def test_c6_4_regex_i_suffix(modifier, expected):
    assert expected in string_query(f"/abc/i{modifier}")


def test_c6_5_count_comparison_requires_a_nonnegative_literal_bound():
    for condition in ("#a > -1", "-1 < #a", "#a > #a - 1", "#a < 1"):
        assert string_query('"hello"', condition) == "{}", condition
    for condition in ("#a > 0", "0 < #a"):
        assert string_query('"hello"', condition) == "{68656c6c6f}", condition


def test_c6_6_hex_negation_preserves_byte_boundaries():
    assert (
        string_query("{ 41 42 43 ~?A 12 34 56 5? ~?B [1-2] 44 45 46 }")
        == "({414243} & {444546})"
    )
    assert string_query("{ ~?A ?? 12 34 56 ?? ~?B }") == "{}"


@pytest.mark.parametrize("escape", ["w", "W", "s", "S", "d", "D"])
def test_c6_7_class_escape_after_literal_backslash(escape):
    assert string_query(rf"/foo\\\{escape}bar/") == "(({666f6f5c} & {626172}))"


def test_c6_8_unknown_escape_splits_literals():
    for escape in (r"\v", r"\A", r"\z", r"\u0041", r"\U00000041", r"\x{4a}"):
        assert string_query(f"/foo{escape}bar/") == "(({666f6f} & {626172}))"
    assert string_query(r"/foo\u{1f600}bar/") == "(({666f6f} & {626172}))"
    assert string_query(r"/foo\u0041?bar/") == "({666f6f} & {626172})"


@pytest.mark.parametrize(
    "char_class",
    ["[[:alpha:]]", "[[a-z]]", "[a-z&&[^a]]", "[a-z--[a]]", "[a-z~~[a]]"],
)
def test_c6_9_unsupported_regex_classes(char_class):
    assert string_query(f"/foo{char_class}bar/") == "{}"


@pytest.mark.parametrize("quantifier", ["{ 0 }", "{0, 2 }"])
def test_c6_10_spaced_regex_quantifier(quantifier):
    assert string_query(f"/abc{quantifier}def/") == "{}"


def test_c6_11_public_global_rule_can_be_the_only_match():
    source = """
        global rule g { strings: $a = "hello" condition: $a }
        rule r { strings: $a = "world" condition: $a }
    """
    matches = yara.compile(source=source).match(data=b"hello")
    assert [match.rule for match in matches] == ["g"]
    assert combine_rules(parse_yara(source)).query == (
        "(({776f726c64} | {68656c6c6f}) & {68656c6c6f})"
    )


def test_k8_1_nocase_preserves_non_ascii_bytes():
    expected = "{(61|41) b5 (63|43)}"
    assert string_query(r'"a\xb5c" nocase') == expected
    assert expected in string_query(r"/a\xb5c/i")


def test_k8_2_empty_expressions_match_everything():
    for expression in (
        UrsaExpression.and_(),
        UrsaExpression.or_(),
        UrsaExpression.min_of(1),
    ):
        assert expression.query == "{}"
        assert expression.is_degenerate
    assert string_query("/[0-9]+/", "1 of ($a*)") == "{}"
    assert (
        combine_rules(parse_yara("private rule t { condition: true }")).query
        == "({})"
    )


def test_k8_3_negated_hex_bytes_do_not_crash():
    assert string_query("{ 41 42 43 ~00 44 45 46 }") == "({414243} & {444546})"
    assert string_query("{ ~00 ~FF }") == "{}"


@pytest.mark.parametrize(
    "condition",
    ["#a in (0..10) > 0", "none of them", "50% of them", "(1) of ($a, $b)"],
)
def test_k8_4_unsupported_condition_handlers_match_everything(condition):
    assert string_query('"hello" $b = "world"', condition) == "{}"


def test_k8_5_parser_gap_falls_back_when_building_a_prefilter(
    tmp_path, monkeypatch, capsys
):
    source = tmp_path / "rule.yar"
    source.write_text(
        "rule t { strings: $a = /foo(?:bar|baz)qux/ condition: $a }"
    )
    monkeypatch.setattr(sys, "argv", ["yaraparse", "--combine", str(source)])
    main()
    assert capsys.readouterr().out == "{}\n"


@pytest.mark.parametrize("method", ["parse", "query"])
def test_k8_6_translation_errors_return_http_400(method, monkeypatch):
    # The test container copies src/ to /app, which is also a package.
    source_dir = Path(__file__).resolve().parents[1]
    monkeypatch.syspath_prepend(str(source_dir.parent))
    app = import_module(f"{source_dir.name}.app")
    source = 'rule t { strings: $a = "hello" condition: $a }'
    (rule,) = app.parse_yara(source)

    def fail(self):
        raise ValueError("translation failed")

    monkeypatch.setattr(type(rule), "parse", fail)
    request = app.QueryRequestSchema(raw_yara=source, method=method)

    with pytest.raises(HTTPException) as error:
        app.query(request, app.User(None))
    assert error.value.status_code == 400
    assert "translation failed" in error.value.detail
