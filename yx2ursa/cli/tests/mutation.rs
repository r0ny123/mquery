use std::{fs, process::Command};

// Each switch plants one known false negative. They exist so that the
// differential harness can be shown to catch such a bug, and must do nothing
// outside a debug build with the `mutate` feature.
const CASES: &[(&str, &str, &str, &str)] = &[
    (
        "not",
        r#"rule r { strings: $a="abc" condition: not $a }"#,
        "{}",
        "{616263}",
    ),
    (
        "eq0",
        r#"rule r { strings: $a="abc" condition: #a == 0 }"#,
        "{}",
        "{616263}",
    ),
    (
        "rewide",
        r#"rule r { strings: $a=/abc/ wide condition: $a }"#,
        "{610062006300}",
        "{616263}",
    ),
    (
        "b64",
        r#"rule r { strings: $a="abcd" base64 condition: $a }"#,
        "({68596d4e6b} | {46695932} | {59574a6a5a})",
        "({68596d4e6b} | {4669593251} | {59574a6a5a41})",
    ),
    (
        "inline",
        r#"rule r { strings: $a=/(?-i:ABC)/i condition: $a }"#,
        "{}",
        "{414243}",
    ),
    (
        "size",
        r#"rule r { strings: $a="abc" condition: $a and (filesize < 9 or true) }"#,
        "{616263}",
        "({616263} & filesize < 9)",
    ),
    (
        "rdn",
        r#"import "pe" rule r { condition: pe.signatures[0].subject contains "Foo LtdOU" }"#,
        "{466f6f20}",
        "{466f6f204c74644f55}",
    ),
    (
        "ordinal",
        r#"import "pe" rule r { condition: pe.imports("32.1", "ORD") }"#,
        "{33322e31}",
        "({33322e31} & ({4f5244} | {4f5264} | {4f7244} | {4f7264} | {6f5244} | {6f5264} | {6f7244} | {6f7264}))",
    ),
];

#[test]
fn mutation_switches_only_affect_a_debug_build_with_the_feature() {
    for (i, (switch, source, sound, mutated)) in CASES.iter().enumerate() {
        let rule =
            std::env::temp_dir().join(format!("yx2ursa-mutation-{}-{i}.yar", std::process::id()));
        fs::write(&rule, source).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_yx2ursa"))
            .env("YX2URSA_MUTATE", switch)
            .arg(&rule)
            .output()
            .unwrap();
        fs::remove_file(rule).unwrap();
        assert!(output.status.success());
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let expected = if cfg!(all(debug_assertions, feature = "mutate")) {
            mutated
        } else {
            sound
        };
        assert_eq!(result["combined"], *expected, "{switch}");
    }
}

#[test]
fn near_switches() {
    let rule = |pattern: &str| format!("rule r {{ strings: $a={pattern} condition: $a }}");
    let long = rule(&format!("\"{}\"", "A".repeat(300)));
    let lit = serde_json::json!({"lit": "41".repeat(300)});
    switched(
        "near",
        &long,
        "combined_ir",
        lit.clone(),
        serde_json::json!({"near": lit, "span": 256}),
    );
    let lit = serde_json::json!({"lit": "41424344"});
    switched(
        "nearshort",
        &rule("\"ABCD\""),
        "combined_ir",
        serde_json::json!({"near": lit, "span": 4}),
        serde_json::json!({"near": lit, "span": 3}),
    );
}

#[test]
fn fact_switch() {
    switched(
        "hashpart",
        r#"import "hash" rule r { condition: hash.md5(0, 100) == "0a" }"#,
        "facts",
        serde_json::json!(null),
        serde_json::json!({"ir": null, "values": [["md5", "0a"]]}),
    );
}

fn switched(
    switch: &str,
    source: &str,
    key: &str,
    sound: serde_json::Value,
    mutated: serde_json::Value,
) {
    let rule = std::env::temp_dir().join(format!("yx2ursa-{switch}-{}.yar", std::process::id()));
    fs::write(&rule, source).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_yx2ursa"))
        .env("YX2URSA_MUTATE", switch)
        .arg("--near")
        .arg(&rule)
        .output()
        .unwrap();
    fs::remove_file(rule).unwrap();
    assert!(output.status.success());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let expected = if cfg!(all(debug_assertions, feature = "mutate")) {
        mutated
    } else {
        sound
    };
    assert_eq!(result[key], expected, "{switch}");
}
