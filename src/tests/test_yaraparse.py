"""Unit tests for yaraparse."""

import base64

import yara
import yara_x
import yaramod

from lib.yaraparse import (
    engine_differences,
    parse_yara,
    ursify_hex,
    ursify_plain_string,
)


def test_literal():
    hex_str = "3F2504E0"
    result = ursify_hex(hex_str)

    assert result.query == "({3f2504e0})"


def test_literal_wildcard():
    hex_str = "3F25??04E0"
    result = ursify_hex(hex_str)

    assert result.query == "({3f25} & {04e0})"


def test_literal_alternative():
    hex_str = "11(22|33)44"
    result = ursify_hex(hex_str)

    assert result.query == "({11} & {44})"


def test_literal_to_hex():
    rule = yaramod.YaraRuleBuilder().with_plain_string("$str", "abc").get()

    new_file = yaramod.YaraFileBuilder()
    yara_file = new_file.with_rule(rule).get()

    ascii_str = yara_file.rules[0].strings[0]
    result = ursify_plain_string(ascii_str.pure_text, is_ascii=True)

    assert result.query == "{616263}"


def rule_to_query(rule):
    result = parse_yara(rule)
    (rule,) = result
    parsed = rule.parse()
    return parsed.query


def test_condition_gt():
    query = rule_to_query(
        """
    rule test {
        strings:
            $x = "test"
        condition:
            #x > 1
    }"""
    )
    assert query == "{74657374}"


def test_condition_lt():
    query = rule_to_query(
        """
    rule test {
        strings:
            $x = "test"
        condition:
            1 < #x
    }"""
    )
    assert query == "{74657374}"


def test_condition_ge():
    query = rule_to_query(
        """
    rule test {
        strings:
            $x = "test"
        condition:
            #x >= 1
    }"""
    )
    assert query == "{74657374}"


def test_condition_gt_reversed():
    query = rule_to_query(
        """
    rule test {
        strings:
            $x = "test"
        condition:
            1 < #x
    }"""
    )
    assert query == "{74657374}"


def test_condition_eq():
    query = rule_to_query(
        """
    rule test {
        strings:
            $x = "test"
        condition:
            #x == 1
    }"""
    )
    assert query == "{74657374}"


def test_condition_eq_rev():
    query = rule_to_query(
        """
    rule test {
        strings:
            $x = "test"
        condition:
            1 == #x
    }"""
    )
    assert query == "{74657374}"


def test_condition_eq0():
    query = rule_to_query(
        """
    rule test {
        strings:
            $x = "test"
        condition:
            #x == 0
    }"""
    )
    assert query == "{}"


def test_condition_eq_syms():
    query = rule_to_query(
        """
    rule test {
        strings:
            $x = "test"
            $y = "welp"
        condition:
            #x == #y
    }"""
    )
    assert query == "{}"


def scan_both(source, data):
    """(libyara matches, YARA-X matches) for one buffer."""
    scanner = yara_x.Scanner(yara_x.compile(source))
    scanner.max_matches_per_pattern(len(data) + 2)
    return (
        bool(yara.compile(source=source).match(data=data)),
        bool(scanner.scan(data).matching_rules),
    )


XOR_FULLWORD = (
    'rule r { strings: $a = "mississippi" xor(1) fullword condition: $a }'
)


def test_xor_fullword_differs_both_ways():
    """Why such rules are refused. If this stops holding after an engine
    update, the lint has to be looked at again."""
    xored = bytes(c ^ 1 for c in b"mississippi")
    # libyara sees "{" and "}" around it, YARA-X their XORed "z".
    assert scan_both(XOR_FULLWORD, b"{" + xored + b"}") == (True, False)
    # libyara sees "a", YARA-X its XORed "`".
    assert scan_both(XOR_FULLWORD, b"a" + xored + b"a") == (False, True)
    # Without fullword both match both.
    plain = XOR_FULLWORD.replace(" fullword", "")
    for data in (b"{" + xored + b"}", b"a" + xored + b"a"):
        assert scan_both(plain, data) == (True, True)


def test_base64_yarax_only_drops_libyara_false_positives():
    source = (
        'rule r { strings: $a = "This program cannot" base64 condition: $a }'
    )
    lookalike = base64.b64encode(b"aDhis program cannow")
    assert scan_both(source, lookalike) == (True, False)
    real = base64.b64encode(b"a This program cannot be run")
    assert scan_both(source, real) == (True, True)


# Regexes both engines compile but read differently, each with a buffer
# only one of them matches.
REGEX_DIFFERENCES = [
    (r"/a\vb/", b"avb"),
    (r"/a\Ab/", b"aAb"),
    (r"/a\zb/", b"azb"),
    (r"/a\u0041b/", b"aAb"),
    (r"/a\U00000041b/", b"aAb"),
    (r"/[[:digit:]]x/", b"5x"),
    (r"/[[a]]x/", b"ax"),
    (r"/[a&&b]x/", b"&x"),
    (r"/[a~~b]x/", b"~x"),
    (r"/a{ 1}b/", b"ab"),
    (r"/a{1,2 }b/", b"ab"),
    ("/a{1\t}b/", b"ab"),
    ("/a{1,\t2}b/", b"ab"),
    ("/a{1, 2\t}b/", b"ab"),
    ("/a{1\x0b}b/", b"ab"),
    (r"/a\b{start}b/", b"a{start}b"),
    (r"/a\b{end}b/", b"a{end}b"),
    (r"/a\b{start-half}b/", b"a{start-half}b"),
    (r"/a\b{end-half}b/", b"a{end-half}b"),
    ("/x\u00e9{2}/", b"x\xc3\xa9\xa9"),
    ("/\u00e9+x/", b"\xc3\xa9\xa9x"),
]
# Look alike, but both engines read them the same way.
REGEX_SAME = [
    r"/a\\vb/",
    r"/a[]b]c/",
    r"/a[^]b]c/",
    r"/a[a-]b/",
    r"/a[\[]b/",
    r"/ab{,2}c/",
    r"/ab{1, 2}c/",
    r"/ab{1 ,2}c/",
    r"/a\x41b/",
    "/caf\u00e9/",
]


def regex_rule(regex):
    return f"rule r {{ strings: $a = {regex} condition: $a }}"


def test_regex_differences_are_refused():
    for regex, data in REGEX_DIFFERENCES:
        source = regex_rule(regex)
        libyara, yarax = scan_both(source, data)
        assert libyara != yarax, regex
        refused, _ = engine_differences(parse_yara(source))
        assert refused, regex


def test_regexes_in_conditions_are_linted_too():
    source = 'rule r { condition: "avb" matches /a\\vb/ }'
    assert scan_both(source, b"") == (True, False)
    refused, _ = engine_differences(parse_yara(source))
    assert refused == [
        "r: the condition has the escape \\v in a regex, which libyara and "
        "YARA-X read differently (spell it the same for both, like [0-9] "
        "or \\x0b)"
    ]
    same = 'rule r { condition: "avb" matches /a\\x0bb/ }'
    assert engine_differences(parse_yara(same)) == ([], [])


def test_regex_look_alikes_are_taken():
    for regex in REGEX_SAME:
        assert engine_differences(parse_yara(regex_rule(regex))) == ([], [])


def test_engine_differences():
    refused, warned = engine_differences(
        parse_yara(
            XOR_FULLWORD
            + """
    rule s {
        strings:
            $x = "abc" xor fullword wide
            $y = "abc" xor
            $z = "abc" fullword
            $b = "abcd" base64
            $w = "abcd" base64wide
        condition:
            any of them
    }"""
        )
    )
    assert [line.split(" uses")[0] for line in refused] == ["r: $a", "s: $x"]
    assert [line.split(" uses")[0] for line in warned] == ["s: $b", "s: $w"]
    assert engine_differences(
        parse_yara(XOR_FULLWORD.replace("xor(1) ", ""))
    ) == ([], [])
