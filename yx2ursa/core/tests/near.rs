//! `near` nodes, checked against an index that splits each file into chunks
//! at given cuts and adds a seam (the last W-1 bytes of one chunk and the
//! first W-1 of the next) at every cut.
use serde_json::{json, Value};
use yx2ursa_core::{translate, Options, NEAR_SPAN};

const W: usize = NEAR_SPAN;

fn ir(src: &str) -> Value {
    let opts = Options {
        near: Some(W),
        ..Options::default()
    };
    translate(src.as_bytes(), &opts)["rules"][0]["ir"].clone()
}

fn rule(declaration: &str) -> Value {
    ir(&format!(
        "rule r {{ strings: $a = {declaration} condition: $a }}"
    ))
}

fn units(file: &[u8], cuts: &[usize], w: usize) -> Vec<Vec<u8>> {
    let mut bounds = vec![0];
    bounds.extend(cuts);
    bounds.push(file.len());
    let chunks: Vec<&[u8]> = bounds.windows(2).map(|b| &file[b[0]..b[1]]).collect();
    let mut out: Vec<Vec<u8>> = chunks.iter().map(|c| c.to_vec()).collect();
    for pair in chunks.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        let mut seam = a[a.len().saturating_sub(w - 1)..].to_vec();
        seam.extend_from_slice(&b[..b.len().min(w - 1)]);
        out.push(seam);
    }
    out
}

fn contains(bytes: &[u8], q: &Value) -> bool {
    let hex = q["lit"].as_str().unwrap();
    let lit: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    assert!(lit.len() >= 3);
    bytes.windows(lit.len()).any(|w| w == lit)
}

/// Inside `near`: only literals, AND and OR, evaluated on one unit.
fn local(q: &Value, unit: &[u8]) -> bool {
    if let Some(v) = q["or"].as_array() {
        return v.iter().any(|q| local(q, unit));
    }
    if let Some(v) = q["and"].as_array() {
        return v.iter().all(|q| local(q, unit));
    }
    contains(unit, q)
}

/// What an index with seams of `W - 1` bytes selects.
fn selects(q: &Value, file: &[u8], cuts: &[usize]) -> bool {
    selects_in(q, file, cuts, W)
}

/// What an index with seams of `w - 1` bytes selects: a span over `w` is
/// answered per file. Panics on anything it does not know.
fn selects_in(q: &Value, file: &[u8], cuts: &[usize], w: usize) -> bool {
    if q == "all" {
        return true;
    }
    if q.get("lit").is_some() {
        return contains(file, q);
    }
    if let Some(inner) = q.get("near") {
        let span = q["span"].as_u64().unwrap() as usize;
        if span > w {
            return local(inner, file);
        }
        return units(file, cuts, w).iter().any(|u| local(inner, u));
    }
    if let Some(v) = q["or"].as_array() {
        return v.iter().any(|q| selects_in(q, file, cuts, w));
    }
    if let Some(v) = q["and"].as_array() {
        return v.iter().all(|q| selects_in(q, file, cuts, w));
    }
    if let Some(n) = q["filesize_le"].as_u64() {
        return file.len() as u64 <= n;
    }
    if let Some(n) = q["filesize_lt"].as_u64() {
        return (file.len() as u64) < n;
    }
    if let Some(r) = q["size"].as_array() {
        let n = file.len() as u64;
        return r
            .iter()
            .any(|r| (r[0].as_u64().unwrap()..=r[1].as_u64().unwrap()).contains(&n));
    }
    let k = q["min"].as_u64().expect("unknown query IR") as usize;
    let of = q["of"].as_array().unwrap();
    of.iter().filter(|q| selects_in(q, file, cuts, w)).count() >= k
}

fn has_near(q: &Value) -> bool {
    match q {
        Value::Object(m) => m.contains_key("near") || m.values().any(has_near),
        Value::Array(v) => v.iter().any(has_near),
        _ => false,
    }
}

/// `m` padded with 2 KB on both sides, so that every chunk is longer than
/// the seams. Returns the file and where `m` starts.
fn plant(m: &[u8]) -> (Vec<u8>, usize) {
    let mut file = vec![b'Q'; 2048];
    file.extend_from_slice(m);
    file.extend(std::iter::repeat_n(b'Q', 2048));
    (file, 2048)
}

/// `q` selects a file holding `m` wherever one cut falls inside `m`.
fn every_split(q: &Value, m: &[u8]) {
    let (file, at) = plant(m);
    for k in 0..=m.len() {
        assert!(selects(q, &file, &[at + k]), "{q} misses a cut at {k}");
    }
}

#[test]
fn literal_longer_than_the_span_stays_file_level() {
    let mut m = b"ABCD".to_vec();
    m.extend([b'Q'; 249]);
    m.extend(b"WXYZ");
    assert_eq!(m.len(), W + 1);
    let decl = format!("\"{}\"", String::from_utf8(m.clone()).unwrap());
    let q = rule(&decl);
    assert!(!has_near(&q), "{q}");
    every_split(&q, &m);
    // The same query forced into one span is wrong: at a cut after byte 256
    // or after byte 1, no chunk or seam holds all of it.
    let forced = json!({"near": q, "span": W});
    let (file, at) = plant(&m);
    for k in [1, W] {
        assert!(!selects(&forced, &file, &[at + k]), "split {k}");
    }
}

#[test]
fn literal_as_long_as_the_span_is_near() {
    let mut m = b"ABCD".to_vec();
    m.extend([b'Q'; 248]);
    m.extend(b"WXYZ");
    let q = rule(&format!("\"{}\"", String::from_utf8(m.clone()).unwrap()));
    assert_eq!(q["span"], W);
    every_split(&q, &m);
}

#[test]
fn encodings_are_near_and_survive_every_cut() {
    let wide = |s: &[u8]| s.iter().flat_map(|&c| [c, 0]).collect::<Vec<u8>>();
    let cases: &[(&str, usize, Vec<u8>)] = &[
        // odd offset: the x shifts the wide match by one byte
        (
            r#""ABCD" ascii wide"#,
            8,
            [b"x".to_vec(), wide(b"ABCD")].concat(),
        ),
        (r#""ABCD" ascii wide"#, 8, b"ABCD".to_vec()),
        (r#""ABCD" nocase"#, 4, b"aBcD".to_vec()),
        (r#""ABCD" xor(1-2)"#, 4, b"@CBE".to_vec()),
        (
            r#""ABCD" wide xor(1-2)"#,
            8,
            b"@\x01C\x01B\x01E\x01".to_vec(),
        ),
        // "WEFCQ0RZ" is base64 of "XABCDY", inside a longer encoded run
        (r#""ABCD" base64"#, 5, b"aGVsbG8WEFCQ0RZaGVsbG8".to_vec()),
        (r#""ABCD" base64wide"#, 10, wide(b"aGVsbG8WEFCQ0RZaGVsbG8")),
        (
            "{ (41 42 43 44 | 57 58 59 5A) A? ?? }",
            6,
            b"WXYZ\xa7\xff".to_vec(),
        ),
        ("{ 41 42 43 [0-250] 44 45 46 }", 256, b"ABC--DEF".to_vec()),
        (r"/(ABCD|WXYZ)(TAIL)?/", 8, b"WXYZ".to_vec()),
        (r"/ab[0-9]{1,200}cd/ wide", 408, wide(b"ab1234cd")),
    ];
    for (decl, span, m) in cases {
        let q = rule(decl);
        if *span <= W {
            assert_eq!(q["span"], *span, "{decl}: {q}");
        } else {
            assert!(!has_near(&q), "{decl}: {q}");
        }
        every_split(&q, m);
    }
}

#[test]
fn unbounded_or_long_patterns_stay_file_level() {
    for decl in [
        "{ 41 42 43 44 [-] 57 58 59 5A }",
        "{ 41 42 43 44 [1-40000] 57 58 59 5A }",
        "{ 41 42 43 44 [250] 57 58 59 5A }",
        r"/ABCD.*WXYZ/",
        r"/ABCD.{0,300}WXYZ/",
        r"/ABCD\w+/",
    ] {
        let q = rule(decl);
        assert!(!has_near(&q), "{decl}: {q}");
        assert_ne!(q, "all", "{decl}");
    }
}

#[test]
fn separate_strings_combine_per_file() {
    let q = ir(r#"rule r { strings: $a = "ABCD" $b = "WXYZ" condition: 2 of ($a, $b) }"#);
    assert_eq!(
        q,
        json!({"and": [{"near": {"lit": "41424344"}, "span": 4},
                       {"near": {"lit": "5758595a"}, "span": 4}]})
    );
    let mut file = b"ABCD".to_vec();
    file.extend([b'Q'; 40000]);
    file.extend(b"WXYZ");
    let cuts: Vec<usize> = (1..10).map(|i| i * 4096).collect();
    assert!(selects(&q, &file, &cuts));
}

#[test]
fn branches_without_a_string_requirement_stay_every_file() {
    for (src, file) in [
        (
            r#"rule r { strings: $a = "WXYZ" condition: filesize == 1 or $a }"#,
            b"X".to_vec(),
        ),
        (
            r#"rule r { strings: $a = "ABCDE" condition: not $a }"#,
            b"ABCDxBCDE".to_vec(),
        ),
        (
            r#"rule r { strings: $a = "ABCDE" condition: #a == 0 }"#,
            b"ABCDxBCDE".to_vec(),
        ),
        (
            r#"import "math"
            rule r { strings: $a = "WXYZ"
                condition: math.entropy(0, filesize) == 0.0 or $a }"#,
            vec![0; 32],
        ),
        (
            r#"rule r { strings: $a = "WXYZ" $b = "OK" condition: 1 of them }"#,
            b"OK".to_vec(),
        ),
    ] {
        let q = ir(src);
        assert_eq!(q, "all", "{src}");
        assert!(selects(&q, &file, &[]));
    }
}

#[test]
fn off_by_default() {
    let src = r#"rule r { strings: $a = "ABCD" condition: $a }"#;
    let q = translate(src.as_bytes(), &Options::default());
    assert_eq!(q["rules"][0]["ir"], json!({"lit": "41424344"}));
    let near = ir(src);
    assert_eq!(near, json!({"near": {"lit": "41424344"}, "span": 4}));
    // The text query has no locality and stays the same.
    let opts = Options {
        near: Some(W),
        ..Options::default()
    };
    assert_eq!(translate(src.as_bytes(), &opts)["combined"], "{41424344}");
}

#[test]
fn span_is_the_whole_match_for_any_window() {
    // ABCDxxxWXYZ is 11 bytes. Cut after the A, a window of 11 keeps both
    // grams in one seam and a window of 10 does not, so a span of 10
    // would lose the file on a segment with that window.
    let q = rule("{ 41 42 43 44 [0-3] 57 58 59 5A }");
    assert_eq!(q["span"], 11, "{q}");
    let (file, at) = plant(b"ABCDxxxWXYZ");
    let short = json!({"near": q["near"], "span": 10});
    assert!(selects_in(&short, &file, &[at + 1], 11));
    assert!(!selects_in(&short, &file, &[at + 1], 10));
    for w in [8, 10, 11, 256] {
        for k in 0..=11 {
            assert!(selects_in(&q, &file, &[at + k], w), "w {w}, cut {k}");
        }
    }
}
