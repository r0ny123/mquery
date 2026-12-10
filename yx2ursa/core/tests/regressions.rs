mod common;
use common::{pattern, run, selects};
use serde_json::json;
use yx2ursa_core::{translate, Limits, Options};

#[test]
fn inline_flags_never_lose_a_scanner_match() {
    // YARA-X 1.25.0 matches all three against `abcdef`: its literal path
    // ignores the inline -i.
    for source in ["/(?-i:ABCDEF)/i", "/(?-i:ABCDEF)/ nocase", "/(?-i)ABCDEF/i"] {
        let q = pattern(source);
        assert!(selects(&q, b"ABCDEF"), "{source}");
        assert!(selects(&q, b"abcdef"), "{source}");
    }
    // Any inline flag gives up the lowering, also the ones that are harmless
    // today. The atoms YARA-X extracts take over.
    for (source, sample) in [
        ("/(?-i:ABCDEF)/", &b"ABCDEF"[..]),
        ("/(?i)abcdef/", b"aBcDeF"),
        ("/abc(?i:def)ghi/", b"abcDEFghi"),
        ("/(abc(?s:def))+/", b"abcdef"),
        ("/abc|(?x: d e f )/", b"def"),
        ("/(?-i:ABC|DEF)/i", b"abc"),
    ] {
        let q = pattern(source);
        assert_ne!(q, "all", "{source}");
        assert!(selects(&q, sample), "{source}: {q}");
        assert!(!selects(&q, b"xyz"), "{source}: {q}");
    }
    // A plain group is not a flag.
    assert_eq!(pattern("/(?:ABC)DEF/"), json!({"lit":"414243444546"}));
}

#[test]
fn filesize_bound_only_from_a_top_level_conjunct() {
    let q = |cond: &str| {
        run(&format!(
            r#"rule r {{ strings: $a="abc" $b="def" condition: {cond} }}"#
        ))["combined"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(q("$a and filesize < 100"), "({616263} & filesize < 100)");
    assert_eq!(q("filesize <= 2KB and $a"), "({616263} & filesize <= 2048)");
    assert_eq!(
        q("($a or $b) and (filesize < 1MB)"),
        "(({616263} | {646566}) & filesize < 1048576)"
    );
    assert_eq!(
        q("$a and ($b and filesize < 0x10) and filesize <= 9"),
        "({616263} & {646566} & filesize < 16 & filesize <= 9)"
    );
    for cond in [
        "$a or filesize < 100",
        "$a and (filesize < 100 or $b)",
        "$a and not filesize < 100",
        "$a and not (filesize >= 1 and filesize <= 3)",
        "$a and ((filesize == 3 and $b) or filesize > 64)",
        "$a and filesize != 100",
        "$a and 100 > filesize",
        "$a and filesize < #b",
        "$a and filesize < 100 + 1",
        "$a and filesize < -1",
        "$a and filesize < 1.5",
        "$a and for any i in (1..2) : (filesize < 100)",
        "$a and any of (filesize < 100, $b)",
    ] {
        assert!(!q(cond).contains("filesize"), "{cond}: {}", q(cond));
    }
    let off = Options {
        filesize: false,
        ..Options::default()
    };
    let src = br#"rule r { strings: $a="abc" condition: $a and filesize < 100 }"#;
    assert_eq!(translate(src, &off)["combined"], "{616263}");
    assert_eq!(
        translate(src, &Options::default())["combined_ir"],
        json!({"and":[{"lit":"616263"},{"filesize_lt":100}]})
    );
}

#[test]
fn size_only_bound_keeps_empty_files_and_works_without_a_literal() {
    let src = r#"import "pe" rule r {
        strings: $a = "abc"
        condition: filesize < 64 and (pe.imphash() == "hash" or 1 of them)
    }"#;
    let result = run(src);
    assert_eq!(result["combined"], "filesize < 64");
    assert_eq!(result["rules"][0]["query"], "filesize < 64");
    assert!(selects(&result["combined_ir"], b""));
    assert!(!selects(&result["combined_ir"], &[0; 64]));

    let off = Options {
        filesize: false,
        ..Options::default()
    };
    assert_eq!(translate(src.as_bytes(), &off)["combined"], "{}");
}

#[test]
fn filesize_comparisons_keep_their_boundaries() {
    for (condition, query, accepts) in [
        ("filesize > 3", "filesize > 3", vec![4, 63, 64, 65]),
        ("filesize >= 3", "filesize >= 3", vec![3, 4, 63, 64, 65]),
        ("filesize == 0", "(filesize >= 0 & filesize <= 0)", vec![0]),
        (
            "filesize == 64",
            "(filesize >= 64 & filesize <= 64)",
            vec![64],
        ),
        (
            "filesize >= 1 and (filesize <= 3 and true)",
            "(filesize >= 1 & filesize <= 3)",
            vec![1, 2, 3],
        ),
    ] {
        let result = run(&format!("rule r {{ condition: {condition} }}"));
        assert_eq!(result["combined"], query, "{condition}");
        for size in [0, 1, 2, 3, 4, 63, 64, 65] {
            assert_eq!(
                selects(&result["combined_ir"], &vec![0; size]),
                accepts.contains(&size),
                "{condition} with {size} bytes"
            );
        }
    }
}

#[test]
fn filesize_bound_follows_rule_references_and_globals() {
    let result = run(r#"
        private rule small { strings: $a="abc" condition: $a and filesize < 10 }
        global rule g { strings: $g="ggg" condition: $g and filesize <= 500 }
        rule r { strings: $b="def" condition: $b and small }
        rule s { strings: $c="xyz" condition: 2 of ($c, small, g) }"#);
    assert_eq!(
        result["rules"][2]["query"],
        "({646566} & {616263} & filesize < 10 & {676767} & filesize <= 500)"
    );
    assert_eq!(
        result["rules"][3]["query"],
        "((min 2 of ({78797a}, ({616263} & filesize < 10), ({676767} & filesize <= 500))) & {676767} & filesize <= 500)"
    );
    assert!(!selects(&result["combined_ir"], b""));
}

#[test]
fn three_byte_windows_when_four_are_too_wide() {
    // 16 * 1 * 1 * 16 literals do not fit, 16 on either side do.
    let q = pattern("/[0-9a-f]AB[0-9a-f]/");
    assert_eq!(q["and"].as_array().unwrap().len(), 2, "{q}");
    assert!(selects(&q, b"0ABf"));
    assert!(selects(&q, b"aAB9"));
    assert!(!selects(&q, b"0AB"));
    assert!(!selects(&q, b"AB0"));
    // No three positions fit: YARA-X's atoms, three bytes each, take over.
    let q = pattern("/[0-9a-f]{2}A[0-9a-f]{2}/");
    assert_eq!(q["or"].as_array().unwrap().len(), 256, "{q}");
    assert!(selects(&q, b"00A"));
}

#[test]
fn modifier_combinations_yara_x_rejects_are_not_guessed() {
    for decl in [
        r#""abcdef" xor nocase"#,
        r#""abcdef" base64 nocase"#,
        r#""abcdef" base64 xor"#,
        r#""abcdef" base64wide fullword"#,
    ] {
        let result = run(&format!("rule r {{ strings: $a={decl} condition: $a }}"));
        assert_eq!(result["combined"], "{}", "{decl}");
        assert_eq!(
            result["rules"][0]["fallbacks"],
            json!(["unsupported pattern modifier"])
        );
    }
}

#[test]
fn rule_budget_discards_the_entire_query_even_inside_and() {
    let src = br#"rule big { strings: $a="abc" $b="long text" xor condition: $a and $b }
        rule small { strings: $a="xyz" condition: $a }"#;
    let opts = Options {
        limits: Limits {
            max_rule_size: 100,
            ..Limits::default()
        },
        ..Options::default()
    };
    let result = translate(src, &opts);
    assert_eq!(result["rules"][0]["query"], "{}");
    assert_eq!(
        result["rules"][0]["fallbacks"],
        json!(["rule size budget exceeded"])
    );
    assert_eq!(result["rules"][1]["query"], "{78797a}");
    assert_eq!(result["combined_ir"], "all");
    assert_ne!(translate(src, &Options::default())["rules"][0]["ir"], "all");
}

#[test]
fn nested_expansions_and_references_share_the_rule_budget() {
    let opts = Options {
        limits: Limits {
            max_rule_size: 400,
            ..Limits::default()
        },
        ..Options::default()
    };
    let mut src = String::from(r#"rule r0 { strings: $a="abc" condition: $a }"#);
    for n in 1..24 {
        let prev = n - 1;
        src.push_str(&format!(
            r#" rule r{n} {{ strings: $a="tag{n}" condition: r{prev} or (r{prev} and $a) }}"#
        ));
    }
    src.push_str(" rule repeats { strings: $a=/((((a{8}){8}){8}){8}){8}/ condition: $a }");
    let result = translate(src.as_bytes(), &opts);
    let rows = result["rules"].as_array().unwrap();
    assert_eq!(rows.len(), 25);
    assert!(rows[1..24]
        .iter()
        .any(|r| r["fallbacks"] == json!(["rule size budget exceeded"])));
    assert_eq!(rows[24]["fallbacks"], json!(["rule size budget exceeded"]));
}

#[test]
fn unknown_construct_and_parse_error_are_local_to_the_rule() {
    for decl in [r#"$b="def" futureflag"#, r#"$b=/def/ xor"#, r#"$b=/bad\R/"#] {
        let src = format!(
            r#"rule a {{ strings: $s="abc" condition: $s }}
            private rule bad {{ strings: $a="old" {decl} condition: $a and $b }}
            rule c {{ strings: $s="xyz" condition: $s }}"#
        );
        let result = run(&src);
        assert_eq!(result["rules"].as_array().unwrap().len(), 3);
        assert_eq!(result["rules"][1]["rule"], "bad");
        assert_eq!(result["rules"][1]["private"], true);
        assert_eq!(result["rules"][1]["query"], "{}");
        assert_eq!(result["combined"], "({616263} | {78797a})");
        assert_eq!(
            run(&src.replace("private rule bad", "rule bad"))["combined"],
            "{}"
        );
    }
}

#[test]
fn arithmetic_in_boolean_position_keeps_the_rest_of_the_rule() {
    let q = |cond: &str| {
        run(&format!(
            r#"import "pe" rule r {{ strings: $a="abc" $b="def" condition: {cond} }}"#
        ))["combined"]
            .clone()
    };
    assert_eq!(q("$a and (filesize + 1) and (true or $b)"), "{616263}");
    assert_eq!(
        q("$a and pe.characteristics & pe.DLL and (true or $b)"),
        "{616263}"
    );
    // An offset or length inside it must be defined for the value to be.
    assert_eq!(q("$a and (@b + 1)"), "({616263} & {646566})");
    assert_eq!(q("(!a << 2) or -@b"), "({616263} | {646566})");
    // Counts are always defined, and may be zero.
    assert_eq!(q("(#a + 1) and (true or any of them)"), "{}");
}

#[test]
fn masked_hex_constrains_only_contiguous_known_bytes() {
    for p in ["{ 1? 22 33 ?4 }", "{ 01 ?a 02 03 }", "{ ab ~cd ef 01 }"] {
        assert_eq!(pattern(p), "all", "{p}");
    }
    assert_eq!(pattern("{ ?a 11 22 33 a? }"), json!({"lit":"112233"}));
    assert_eq!(
        pattern("{ de ad be [1-3] ?a 11 22 33 }"),
        json!({"and":[{"lit":"deadbe"},{"lit":"112233"}]})
    );
}

#[test]
fn empty_files_and_absence_branches_need_no_string() {
    for condition in ["filesize == 0 or $a", "not $a", "0 of them", "#a == 0"] {
        let src =
            format!(r#"rule r {{ strings: $a="abc" condition: ({condition}) and (true or $a) }}"#);
        let result = run(&src);
        assert_eq!(result["combined_ir"], "all");
        assert!(selects(&result["combined_ir"], b""));
    }
}

#[test]
fn base64_uses_every_alignment_and_both_widening_stages() {
    let ascii = pattern(r#""ipsum" base64"#);
    let base64wide = pattern(r#""ipsum" base64wide"#);
    for s in [b"aXBzdW".as_slice(), b"lwc3Vt", b"pcHN1b"] {
        assert!(selects(&ascii, s));
        let wide: Vec<_> = s.iter().flat_map(|b| [*b, 0]).collect();
        assert!(selects(&base64wide, &wide));
    }
    // Encode with a rotated alphabet after widening the plaintext.
    let custom = pattern(
        r#""abc" wide base64("BCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/A")"#,
    );
    assert!(selects(&custom, b"ZRCjBHNB"));
    assert_eq!(pattern(r#""ab" base64"#), "all");
}

#[test]
fn includes_and_global_private_rules_widen_safely() {
    let result = run(r#"global rule g { strings: $a="abc" condition: $a }
        private rule h { strings: $b="def" condition: $b } rule r { condition: h }"#);
    assert!(selects(&result["combined_ir"], b"abc"));
    assert_eq!(result["rules"][2]["query"], "({646566} & {616263})");
    let includes = run(r#"include "other.yar" rule r { strings: $a="abc" condition: $a }"#);
    assert_eq!(includes["combined_ir"], "all");
    assert_eq!(includes["rules"][0]["query"], "{616263}");
}

#[test]
fn regexes_without_a_lowering_fall_back_to_scanner_atoms() {
    let rule = |decl: &str| run(&format!("rule r {{ strings: $p = {decl} condition: $p }}"));
    let result = rule("/(?i)abc[0-9]xyz/");
    assert_eq!(result["rules"][0]["all"], false);
    assert_eq!(result["rules"][0]["patterns"][0]["atoms"], true);
    // A regex the translator lowers itself is left alone.
    let result = rule("/abc[0-9]xyz/");
    assert!(result["rules"][0]["patterns"][0].get("atoms").is_none());
    // One atom under three bytes leaves the pattern unconstrained.
    assert_eq!(pattern("/(?i)a.*b/"), "all");
    assert_eq!(pattern("/a.*b/"), "all");
    // A regex that does not parse is not YARA-X's either.
    assert_eq!(pattern("/(?i)ab[c/"), "all");
    // Only the patterns that need it are compiled, so an import of a module
    // this crate does not build cannot get in the way.
    let result = run(r#"import "pe"
        rule r { strings: $p = /(?i)abcd/ condition: pe.is_dll() and $p }"#);
    assert_eq!(result["rules"][0]["patterns"][0]["atoms"], true);
    // Repeated anonymous patterns each get their own atoms.
    let result = run(r#"rule r { strings: $ = /(?i)abcd/ $ = /(?i)wxyz/ condition: all of them }"#);
    let q = result["rules"][0]["query"].as_str().unwrap().to_string();
    assert!(q.contains("{61626364}") && q.contains("{7778797a}"), "{q}");
}
