//! Comparisons of a file's own hash or import hash with a text: the query
//! that is left when none of them is true, and the values they ask for.
#[allow(dead_code)]
mod common;
use common::run;
use serde_json::{json, Value};

const HEAD: &str = r#"import "hash" import "pe" "#;

fn facts(source: &str) -> Value {
    run(&format!("{HEAD}{source}"))["facts"].take()
}

/// Of a rule with the strings `$a` "AAAA", `$b` "BBBB" and `$c` "CCCC".
fn of(condition: &str) -> Value {
    facts(&format!(
        r#"rule r {{ strings: $a="AAAA" $b="BBBB" $c="CCCC" condition: {condition} }}"#
    ))
}

fn lit(c: char) -> Value {
    json!({"lit": format!("{:02x}", c as u32).repeat(4)})
}

#[test]
fn a_comparison_with_a_file_value_is_a_fact() {
    for (condition, name, value) in [
        (r#"hash.md5(0, filesize) == "0a1b""#, "md5", "0a1b"),
        (r#"hash.sha1(0, filesize) == "0a1b""#, "sha1", "0a1b"),
        (r#"hash.sha256(0, filesize) == "0a1b""#, "sha256", "0a1b"),
        (r#"pe.imphash() == "0a1b""#, "imphash", "0a1b"),
        (r#""0A1B" == hash.md5(0x0, filesize)"#, "md5", "0a1b"),
        (r#"pe.imphash() iequals "0A1B""#, "imphash", "0a1b"),
        (r#""0A1B" iequals pe.imphash()"#, "imphash", "0a1b"),
        (
            r#"with p = pe : (p.imphash() == "0a1b")"#,
            "imphash",
            "0a1b",
        ),
        (
            r#"for any i in (1..2) : (pe.imphash() == "0a1b" and i > 0)"#,
            "imphash",
            "0a1b",
        ),
    ] {
        let found = facts(&format!("rule r {{ condition: {condition} }}"));
        assert_eq!(
            found,
            json!({"ir": null, "values": [[name, value]]}),
            "{condition}"
        );
    }
    for condition in [
        // Of a part of the file, or of a text.
        r#"hash.md5(1, filesize) == "0a1b""#,
        r#"hash.md5(0, 100) == "0a1b""#,
        r#"hash.md5(0, filesize - 1) == "0a1b""#,
        r#"hash.md5("0a1b") == "0a1b""#,
        // Not a text that is known, and not an equality.
        r#"pe.imphash() == pe.pdb_path"#,
        r#"pe.imphash() == "\xff""#,
        r#"pe.imphash() contains "0a1b""#,
        r#"pe.imphash() != "0a1b""#,
        r#"not pe.imphash() == "0a1b""#,
        r#"defined pe.imphash()"#,
        r#"for none i in (1..2) : (pe.imphash() == "0a1b")"#,
        r#"for all i in (1..2) : (pe.imphash() == "0a1b")"#,
        // Other values, and another variable of the module's name.
        r#"hash.crc32(0, filesize) == 1"#,
        r#"pe.rich_signature.clear_data == "0a1b""#,
        r#"with pe = pe.sections[0] : (pe.name == "0a1b")"#,
    ] {
        let found = facts(&format!("rule r {{ condition: {condition} }}"));
        assert_eq!(found, Value::Null, "{condition}");
    }
}

#[test]
fn what_is_left_when_no_fact_is_true() {
    let md5 = |v: &str| format!(r#"hash.md5(0, filesize) == "{v}""#);
    let (x, y) = (md5("0a"), md5("0b"));
    let (a, b, c) = (lit('A'), lit('B'), lit('C'));
    for (condition, ir, values) in [
        // A false operand ends an `and`, and leaves an `or`.
        (format!("$a or {x}"), a.clone(), 1),
        (format!("$a and {x}"), json!(null), 1),
        (format!("$a and ($b or {x})"), json!({"and": [a, b]}), 1),
        (format!("$a or ($b and {x}) or {y}"), a.clone(), 2),
        (format!("{x} or {y}"), json!(null), 2),
        // As many of the others have to hold as before.
        (format!("1 of ({x}, $a, $b)"), json!({"or": [a, b]}), 1),
        (format!("2 of ({x}, $a, $b)"), json!({"and": [a, b]}), 1),
        (
            format!("2 of ({x}, {y}, $a, $b, $c)"),
            json!({"min": 2, "of": [a, b, c]}),
            2,
        ),
        (format!("3 of ({x}, $a, $b)"), json!(null), 1),
        (format!("all of ({x}, $a, $b)"), json!(null), 1),
        (format!("any of ({x}, {y})"), json!(null), 2),
        (format!("2 of ({x}, $a, filesize > 5)"), a.clone(), 1),
        // A bound on the size stays.
        (
            format!("filesize < 9 and ($a or {x})"),
            json!({"and": [a, {"filesize_lt": 9}]}),
            1,
        ),
        // In the one place it is a fact, in the other nothing is known.
        (format!("({x} and $a) or ($b and not {x})"), b.clone(), 1),
    ] {
        let found = of(&condition);
        assert_eq!(found["ir"], ir, "{condition}");
        assert_eq!(
            found["values"].as_array().unwrap().len(),
            values,
            "{condition}"
        );
    }
}

#[test]
fn no_facts_where_they_narrow_nothing() {
    let x = r#"pe.imphash() == "0a""#;
    // Every file is left, or as many as before.
    assert_eq!(of(&format!("{x} or filesize > 5 or true")), Value::Null);
    assert_eq!(of(&format!("$a or not {x}")), Value::Null);
    assert_eq!(of(&format!("$a or ($a and {x})")), Value::Null);
    let rule =
        |name: &str, c: &str| format!(r#"rule {name} {{ strings: $a="AAAA" condition: {c} }} "#);
    let fact = rule("f", &format!("{x} or #a > 9"));
    assert_eq!(facts(&fact)["ir"], lit('A'));
    // A public rule that any file may match, one that can't be read, an
    // include, and one that ran out of its budget.
    assert_eq!(facts(&(fact.clone() + &rule("g", "#a == 0"))), Value::Null);
    assert_eq!(
        facts(&(fact.clone() + "rule g { condition: }")),
        Value::Null
    );
    assert_eq!(facts(&(fact.clone() + "include \"x\"")), Value::Null);
    let mut options = yx2ursa_core::Options::default();
    options.limits.max_rule_size = 40;
    let big = rule("g", &vec!["#a > 1"; 40].join(" and "));
    let found = yx2ursa_core::translate(format!("{HEAD}{fact}private {big}").as_bytes(), &options);
    assert_eq!(found["rules"][1]["all"], true, "{found}");
    assert_eq!(found.get("facts"), None);
}

#[test]
fn facts_of_rules_that_use_each_other() {
    let ir = |source: &str| facts(source)["ir"].clone();
    let private = r#"private rule p { strings: $a="AAAA" condition: $a or pe.imphash() == "0a" } "#;
    let (a, b) = (lit('A'), lit('B'));
    assert_eq!(
        ir(&format!(
            r#"{private} rule r {{ strings: $b="BBBB" condition: $b and p }}"#
        )),
        json!({"and": [b, a]})
    );
    // A global rule stands for every rule.
    let global = r#"global rule g { condition: pe.imphash() == "0a" } "#;
    assert_eq!(
        facts(&format!(
            r#"{global} rule r {{ strings: $b="BBBB" condition: $b }}"#
        )),
        json!({"ir": null, "values": [["imphash", "0a"]]})
    );
    // One value asked for twice, in any order of the rules.
    let found = facts(
        r#"rule r { condition: hash.md5(0, filesize) == "0B" or pe.imphash() == "0a" }
           rule s { condition: hash.md5(0, filesize) == "0b" }"#,
    );
    assert_eq!(found["values"], json!([["imphash", "0a"], ["md5", "0b"]]));
}

#[test]
fn the_rest_of_the_answer_says_nothing_of_facts() {
    let with = run(&format!(
        r#"{HEAD} rule r {{ strings: $a="AAAA" condition: filesize < 9 and ($a or pe.imphash() == "0a") }}"#
    ));
    let without = run(&format!(
        r#"{HEAD} rule r {{ strings: $a="AAAA" condition: filesize < 9 and ($a or pe.imphash() == pe.pdb_path) }}"#
    ));
    for key in ["combined", "combined_ir", "rules", "includes"] {
        assert_eq!(with[key], without[key], "{key}");
    }
    assert_eq!(
        with["facts"]["ir"],
        json!({"and": [lit('A'), {"filesize_lt": 9}]})
    );
}
