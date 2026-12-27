//! Conditions on named values: the bytes each needs, and what needs none.
//! The formats are those of YARA-X 1.25.0; tools/equiv checks them against it.
#[allow(dead_code)]
mod common;
use common::{run, selects};
use serde_json::Value;

fn query(condition: &str) -> Value {
    let result = run(&format!(
        "import \"pe\" rule r {{ condition: {condition} }}"
    ));
    assert!(result.get("error").is_none(), "{condition}: {result}");
    result["rules"][0]["ir"].clone()
}

/// `condition` needs all of `parts` in a file and nothing else. No parts:
/// it needs nothing, every file is a candidate.
fn needs(condition: &str, parts: &[&[u8]]) {
    let q = query(condition);
    if parts.is_empty() {
        return assert_eq!(q, "all", "{condition}");
    }
    assert!(selects(&q, &parts.join(&0xfe)), "{condition}: {q}");
    for i in 0..parts.len() {
        for cut in [&parts[i][1..], &parts[i][..parts[i].len() - 1]] {
            let mut parts = parts.to_vec();
            parts[i] = cut;
            assert!(!selects(&q, &parts.join(&0xfe)), "{condition}: {q}");
        }
    }
}

/// UTF-16LE.
fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A text literal for a rule.
fn quoted(text: &[u8]) -> String {
    let escaped: String = text.iter().map(|b| format!("\\x{b:02x}")).collect();
    format!("\"{escaped}\"")
}

#[test]
fn a_serial_is_the_bytes_its_text_stands_for() {
    let serial: &[u8] = b"\x00\x91\xa2\xb3";
    for condition in [
        r#"pe.signatures[0].serial == "00:91:a2:b3""#,
        r#""00:91:a2:b3" == pe.signatures[0].serial"#,
        r#"pe.signatures[0].serial iequals "00:91:A2:B3""#,
        r#"pe.signatures[0].serial contains "00:91:a2:b3""#,
        r#"pe.signatures[0].certificates[1].serial startswith "00:91:a2:b3""#,
        r#"pe.signatures[0].signer_info.chain[0].serial endswith "00:91:a2:b3""#,
        r#"pe.signatures[0].countersignatures[0].chain[1].serial == "00:91:a2:b3""#,
        r#"for any s in pe.signatures : (s.serial == "00:91:a2:b3")"#,
        r#"for 2 s in pe.signatures : (for any c in s.certificates : (c.serial == "00:91:a2:b3"))"#,
        r#"for any i in (0..9) : (pe.signatures[i].serial == "00:91:a2:b3")"#,
        r#"with p = pe, s = p.signatures[0] : (s.serial == "00:91:a2:b3")"#,
    ] {
        needs(condition, &[serial]);
    }
    for condition in [
        // Half a byte, two bytes, and what no serial looks like.
        r#"pe.signatures[0].serial contains "0:91:a2:b3""#,
        r#"pe.signatures[0].serial contains ":91:a2:b3""#,
        r#"pe.signatures[0].serial contains "91:a2""#,
        r#"pe.signatures[0].serial == "0091a2b3""#,
        r#"pe.signatures[0].serial == """#,
        // The literal holds the value here.
        r#""00:91:a2:b3" contains pe.signatures[0].serial"#,
        r#"pe.signatures[0].serial != "00:91:a2:b3""#,
        r#"not pe.signatures[0].serial == "00:91:a2:b3""#,
        r#"for all s in pe.signatures : (s.serial == "00:91:a2:b3")"#,
        r#"for none s in pe.signatures : (s.serial == "00:91:a2:b3")"#,
        // Digests are computed.
        r#"pe.signatures[0].thumbprint == "00:91:a2:b3""#,
    ] {
        needs(condition, &[]);
    }
}

#[test]
fn a_name_needs_what_lies_in_one_value_for_sure() {
    for (text, parts) in [
        ("/C=US/ST=Ohio/O=Foo Ltd/CN=x", vec!["Ohio", "Foo Ltd"]),
        ("/CN=Microsoft/", vec!["Microsoft"]),
        ("Acme #1", vec!["Acme "]),
        ("Görlitz GmbH ", vec!["Görlitz GmbH "]),
        // What ends a text may be the start of the next key.
        ("Foo Bar Ltd", vec!["Foo Bar "]),
        ("Foo Bar LtdOU=", vec!["Foo Bar "]),
        ("Foo, Inc.", vec!["Foo, "]),
        ("Microsoft", vec![]),
        ("1.3.6.1.4.1", vec![]),
        // Hex of a value that YARA-X does not print as text.
        ("=#0c03666f6f/", vec![]),
        ("=cafe/", vec![]),
    ] {
        let parts: Vec<_> = parts.iter().map(|p| p.as_bytes()).collect();
        let text = quoted(text.as_bytes());
        needs(&format!("pe.signatures[0].subject contains {text}"), &parts);
        needs(
            &format!("for any s in pe.signatures : (s.issuer startswith {text})"),
            &parts,
        );
    }
    // Nothing follows the end of a name.
    for op in ["==", "endswith", "iequals", "iendswith"] {
        needs(
            &format!("pe.signatures[0].issuer {op} \"/C=US/O=Foo Bar Ltd\""),
            &[b"Foo Bar Ltd"],
        );
        needs(&format!("pe.signatures[0].issuer {op} \"cafe\""), &[]);
    }
}

#[test]
fn no_cut_of_a_printed_name_loses_the_name() {
    // Two values in one RDN, a BMPString in hex, a key without a name, and
    // values that look like keys, hex and separators.
    let printed = "/C=US/O=Foo Bar LtdOU=R&D \u{212a}\u{130} k9i/O=#0068CN=a/b=c #d.e\
                   /1.2.3.4=cafe/L=\u{130}zmir Straße";
    let file = [
        "US",
        "Foo Bar Ltd",
        "R&D \u{212a}\u{130} k9i",
        "\0h",
        "a/b=c #d.e",
        "cafe",
        "\u{130}zmir Straße",
    ]
    .join("\0\0");
    let lower: String = printed.chars().flat_map(char::to_lowercase).collect();
    for (text, ops) in [
        (printed, ["contains", "startswith", "endswith", "=="]),
        (&lower, ["icontains", "istartswith", "iendswith", "iequals"]),
    ] {
        let (text, len) = (text.as_bytes(), text.len());
        for (start, end) in (0..len).flat_map(|i| (i + 3..=len).map(move |j| (i, j))) {
            let holds = [true, start == 0, end == len, start == 0 && end == len];
            for (op, _) in ops.iter().zip(holds).filter(|(_, holds)| *holds) {
                let cut = quoted(&text[start..end]);
                let q = query(&format!("pe.signatures[0].subject {op} {cut}"));
                let cut = String::from_utf8_lossy(&text[start..end]);
                assert!(selects(&q, file.as_bytes()), "{op} {cut}: {q}");
            }
        }
    }
}

#[test]
fn ignoring_case_leaves_out_what_other_letters_can_stand_for() {
    // The only characters that have an ASCII letter in lower case.
    let into_ascii: Vec<_> = ('\u{80}'..=char::MAX)
        .filter(|c| c.to_lowercase().any(|l| l.is_ascii()))
        .collect();
    assert_eq!(into_ascii, ['\u{130}', '\u{212a}']);
    for op in ["icontains", "istartswith", "iendswith", "iequals"] {
        needs(
            &format!(r#"pe.pdb_path {op} "Bookshop kioski""#),
            &[b"Boo", b"shop ", b"ios"],
        );
        needs(
            &format!(r#"pe.pdb_path {op} "Binî Win""#),
            &[b"Bin", b" Win"],
        );
        let q = query(&format!(r#"pe.pdb_path {op} "\\Release\\""#));
        assert!(selects(&q, b"\\RELEASE\\") && selects(&q, b"\\release\\"));
    }
    needs(r#"pe.pdb_path contains "Bookshop""#, &[b"Bookshop"]);
}

#[test]
fn version_information_is_utf_16() {
    for condition in [
        r#"pe.version_info["CompanyName"] == "Grüße AG""#,
        r#"pe.version_info["CompanyName"] contains "Grüße AG""#,
        r#""Grüße AG" == pe.version_info["CompanyName"]"#,
        r#"for any k, v in pe.version_info : (k == "CompanyName" and v == "Grüße AG")"#,
        r#"for any v in pe.version_info_list : (v.value == "Grüße AG")"#,
    ] {
        needs(condition, &[&wide("Grüße AG")]);
    }
    let q = query(r#"pe.version_info["CompanyName"] icontains "foo ltd""#);
    assert!(selects(&q, &wide("FOO Ltd")) && !selects(&q, b"foo ltd"));
    // U+FFFD and half a character are of no use, a pair of surrogates is.
    let field = r#"pe.version_info["x"]"#;
    needs(
        &format!(r#"{field} contains "abc\xef\xbf\xbddef\xc3""#),
        &[&wide("abc"), &wide("def")],
    );
    needs(
        &format!("{field} contains \"\u{1f600}\""),
        &[&wide("\u{1f600}")],
    );
    needs(
        r#"for any k, v in pe.version_info : (k == "CompanyName")"#,
        &[],
    );
    needs(
        r#"for any v in pe.version_info_list : (v.key == "Company")"#,
        &[],
    );
}

#[test]
fn imports_and_exports_ignore_case() {
    for (condition, parts) in [
        (r#"pe.exports("RunMe")"#, vec!["RunMe"]),
        (r#"pe.imports("foo.dll")"#, vec!["foo.dll"]),
        (r#"pe.imports("foo.dll") > 3"#, vec!["foo.dll"]),
        (r#"1 <= pe.imports("foo.dll")"#, vec!["foo.dll"]),
        (
            r#"pe.imports("foo.dll", "RunMe")"#,
            vec!["foo.dll", "RunMe"],
        ),
        (
            r#"pe.imports(pe.IMPORT_DELAYED, "foo.dll", "RunMe")"#,
            vec!["foo.dll", "RunMe"],
        ),
        (
            r#"with p = pe : (p.imports("foo.dll", "RunMe"))"#,
            vec!["foo.dll", "RunMe"],
        ),
        // Imported by number, the function has its name from YARA-X.
        (r#"pe.imports("foo.dll", 7)"#, vec!["foo.dll"]),
        (r#"pe.imports("foo.dll", "ORD7")"#, vec!["foo.dll"]),
        (r#"pe.imports("WS2_32.dll", "send")"#, vec!["ws2_32.dll"]),
        (r#"pe.imports("wsock32.dll", "send")"#, vec!["wsock32.dll"]),
        (
            r#"pe.imports("OleAut32.dll", "VarAdd")"#,
            vec!["oleaut32.dll"],
        ),
        // No name, a count that may be 0, no literal, another module.
        ("pe.exports(7)", vec![]),
        (r#"pe.imports("foo.dll") == 0"#, vec![]),
        (r#"pe.imports("foo.dll") >= 0"#, vec![]),
        (r#"pe.imports("foo.dll") < 3"#, vec![]),
        ("pe.imports(/foo.dll/, /RunMe/) > 0", vec![]),
        ("pe.exports(/RunMe/)", vec![]),
        ("pe.imports(pe.dll_name)", vec![]),
        (r#"not pe.exports("RunMe")"#, vec![]),
        (
            r#"for any imports in pe.import_details : (imports.library_name == "a.dll")"#,
            vec![],
        ),
        (r#"with f = pe.exports : (f("RunMe"))"#, vec![]),
    ] {
        let parts: Vec<_> = parts.iter().map(|p| p.as_bytes()).collect();
        needs(condition, &parts);
        let upper = parts.join(&0xfe).to_ascii_uppercase();
        assert!(selects(&query(condition), &upper), "{condition}");
    }
}

#[test]
fn other_values_are_in_the_file_as_they_are() {
    for condition in [
        r#"pe.dll_name == ".b\xffd""#,
        r#"pe.pdb_path endswith ".b\xffd""#,
        r#"pe.sections[2].name == ".b\xffd""#,
        r#"for any s in pe.sections : (s.full_name startswith ".b\xffd")"#,
        r#"for any r in pe.resources : (r.type_string == ".b\xffd" or r.name_string == ".b\xffd")"#,
        // Undefined, and so false, for a file without the section.
        r#"pe.section_index(".b\xffd") == 3"#,
        r#"pe.section_index(".b\xffd") != 0"#,
        r#"uint8(pe.section_index(".b\xffd") + 1) > 0"#,
        r#"uint64(pe.section_index(".b\xffd")) > 0"#,
    ] {
        needs(condition, &[b".b\xffd"]);
    }
    for condition in [
        r#"defined pe.section_index(".boxed")"#,
        r#"pe.sections[pe.section_index(".boxed")].raw_data_size > 0"#,
        r#"pe.rich_signature.raw_data contains "Rich""#,
        r#"pe.pdb_path == pe.dll_name"#,
        r#"pe.pdb_path matches /Release/"#,
        // A variable by the name of the module, or of a field.
        r#"for any pe in pe.import_details : (pe.library_name == "a.dll")"#,
        r#"with pdb_path = pe.dll_name : (pe.number_of_sections == 1)"#,
    ] {
        needs(condition, &[]);
    }
    needs(
        r#"with name = "x" : (pe.sections[0].name == ".boxed")"#,
        &[b".boxed"],
    );
}

#[test]
fn integers_read_from_the_file_are_its_bytes() {
    for (condition, bytes) in [
        ("uint32(0) == 0x464c457f", b"\x7fELF".as_slice()),
        ("0x7f454c46 == uint32be(0)", b"\x7fELF"),
        ("int32(4 * uint8(9)) == -0x1235", b"\xcb\xed\xff\xff"),
        ("int32be(@a) == -0x1235", b"\xff\xff\xed\xcb"),
        ("uint64(8) == 0x100000002", b"\x02\0\0\0\x01\0\0\0"),
        ("int64be(8) == 0x100000002", b"\0\0\0\x01\0\0\0\x02"),
        (
            "for any i in (0..9) : (uint32(i) == 1 + 0x1000)",
            b"\x01\x10\0\0",
        ),
    ] {
        needs(&condition.replace("@a", "3"), &[bytes]);
    }
    for condition in [
        "uint16(0) == 0x5a4d",
        // In every PE file, and in most files.
        "uint32(uint32(0x3c)) == 0x4550",
        "uint32be(uint32(0x3c)) == 0x50450000",
        "uint32(8) == 0",
        "uint64(8) == 0x40",
        "int32(8) == -2",
        "uint32(8) == 0xffffffff",
        "uint32(8) == 0x20202020",
        "uint32(8) != 0x464c457f",
        "uint32(8) > 0x464c457f",
        "uint32(8) == filesize",
        "float32(8) == 1234567",
        "with uint32 = math.abs : (uint32(-0x464c457f) == 0x464c457f)",
    ] {
        needs(condition, &[]);
    }
}
