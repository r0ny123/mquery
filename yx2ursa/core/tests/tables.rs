mod common;

use common::{pattern, run, selects};
use serde_json::json;

#[test]
fn pattern_table_4_2() {
    // Each selective pattern must also reject a file with none of its literals.
    let cases: &[(&str, &[&[u8]])] = &[
        (r#""abc""#, &[b"-abc-"]),
        (r#""abc" wide"#, &[b"a\0b\0c\0"]),
        (r#""abc" ascii wide"#, &[b"abc", b"a\0b\0c\0"]),
        (r#""a\x80b" nocase"#, &[b"A\x80B", b"a\x80b"]),
        (
            r#""abc" wide xor(1-2)"#,
            &[b"`\x01c\x01b\x01", b"c\x02`\x02a\x02"],
        ),
        (r#""abc" xor"#, &[b"abc", b"\x9e\x9d\x9c"]),
        (r#""ipsum" base64"#, &[b"aXBzdW", b"lwc3Vt", b"pcHN1b"]),
        (r#""abc" fullword private"#, &[b" abc "]),
        ("{ ab cd ef }", &[b"\xab\xcd\xef"]),
        (
            "{ 12 ?a ab cd ef a? ?? }",
            &[b"\x12\xfa\xab\xcd\xef\xaf\x1f"],
        ),
        (
            "{ 12 ~10 ~?a ~a? ab cd ef }",
            &[b"\x12\xff\xff\xff\xab\xcd\xef"],
        ),
        (
            "{ de ad 00 [1-] ab cd ef }",
            &[b"\xde\xad\0---\xab\xcd\xef"],
        ),
        ("{ 61 (62 | (63 | 64) 65) 66 }", &[b"abf", b"acef", b"adef"]),
        (
            r"/^ab(c|[de])f{2,4}g?\b/",
            &[b"abcff", b"abdfffg", b"abeffff"],
        ),
        (r"/a.c/is wide", &[b"A\0\n\0C\0"]),
        (r"/\<abc\>/", &[b"<abc>"]),
    ];
    for &(source, positives) in cases {
        let q = pattern(source);
        // A dot splits the three bytes of a.c, even when widened.
        if source != "/a.c/is wide" {
            assert!(!selects(&q, b""), "{source}: {q}");
        }
        for bytes in positives {
            assert!(selects(&q, bytes), "{source} {bytes:?}: {q}");
        }
    }
    assert_eq!(pattern(r#""abc" wide"#)["lit"], "610062006300");
    assert_eq!(pattern(r#""ab""#), "all");
    // Unicode classes need an inline flag, and inline flags are not trusted:
    // the atoms YARA-X extracts take over.
    assert_eq!(
        pattern(r"/(?u:[éa])xyz/"),
        json!({"or": [{"lit": "6178797a"}, {"lit": "c3a97879"}]})
    );
}

#[test]
fn condition_table_4_5() {
    let cases = [
        ("$a and $b", "(A & B)"),
        ("$a or $b", "(A | B)"),
        ("$a at @b", "(A & B)"),
        ("$a in (@b..@c)", "(A & B & C)"),
        ("#a", "A"),
        ("@a", "A"),
        ("!a", "A"),
        ("#a > #b + #c", "A"),
        ("0 < #a", "A"),
        ("#a >= 1", "A"),
        ("1 <= #a", "A"),
        ("#a == 2", "A"),
        ("1 == #a", "A"),
        ("#a > -1", "{}"),
        ("#a >= 0", "{}"),
        ("#a == 0", "{}"),
        ("#a < 1", "{}"),
        ("#a <= 2", "{}"),
        ("#a != 1", "{}"),
        ("#a > #b - 1", "{}"),
        ("uint16be(@a + !b) != 0", "(A & B)"),
        ("#a >= (1 + #b)", "A"),
        ("(@a << 1) ^ (!b % 3) == 10", "(A & B)"),
        ("2 of them", "(min 2 of (A, B, C))"),
        ("any of ($a*, $b)", "(A | B)"),
        ("all of them", "(A & B & C)"),
        ("34% of them", "(min 2 of (A, B, C))"),
        ("any of ($a) at @b", "(A & B)"),
        ("1 of ($a) in (0..10)", "A"),
        ("2 of ($a, #b > 0, $c)", "(min 2 of (A, B, C))"),
        ("none of them", "{}"),
        ("0 of them", "{}"),
        ("filesize of them", "{}"),
        (
            "for 2 of them : ($ and # > 0 and @ >= 0 and ! > 0)",
            "(min 2 of (A, B, C))",
        ),
        ("for any i in (1..3) : ($a and i > 0)", "A"),
        ("for 2 i in (1..3) : ($a)", "A"),
        ("for any helper in (1..3) : (helper)", "{}"),
        ("for all i in (1..3) : ($a)", "{}"),
        ("for none i in (1..3) : ($a)", "{}"),
        ("for 10% i in (1..3) : ($a)", "{}"),
        ("with helper = 1 : (helper and $b)", "B"),
        ("helper", "H"),
        ("not $a", "{}"),
        ("defined @b", "{}"),
        ("false", "{}"),
        ("true", "{}"),
        ("filesize", "{}"),
        ("entrypoint", "{}"),
        ("pe.is_pe", "{}"),
        ("uint8(0)", "{}"),
        ("external_id", "{}"),
        (r#""abc" contains "a""#, "{}"),
        ("42", "{}"),
        ("filesize + 1", "{}"),
    ];
    for (condition, expected) in cases {
        let src = format!(
            r#"import "pe"
            private rule helper {{ strings: $s="old" condition: $s }}
            rule r {{ strings: $a="abc" $b="def" $c="ghi"
            condition: ({condition}) and (true or any of them) }}"#
        );
        let result = run(&src);
        let row = &result["rules"][1];
        assert_ne!(
            row["fallbacks"],
            serde_json::json!(["rule parse error"]),
            "{condition}"
        );
        let expected = expected
            .replace('A', "{616263}")
            .replace('B', "{646566}")
            .replace('C', "{676869}")
            .replace('H', "{6f6c64}");
        assert_eq!(row["query"], expected, "{condition}");
    }
    let anonymous = run(r#"rule r { strings: $="abc" $="def" condition: all of them }"#);
    assert_eq!(anonymous["combined"], "({616263} & {646566})");
}
