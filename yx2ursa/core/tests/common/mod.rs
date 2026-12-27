use serde_json::Value;
use yx2ursa_core::{translate, Options};

pub fn run(src: &str) -> Value {
    translate(src.as_bytes(), &Options::default())
}

pub fn pattern(declaration: &str) -> Value {
    run(&format!(
        "rule r {{ strings: $p = {declaration} condition: $p }}"
    ))["rules"][0]["ir"]
        .clone()
}

/// Exact interpretation of the wire IR on a byte buffer.
pub fn selects(q: &Value, bytes: &[u8]) -> bool {
    if q == "all" {
        return true;
    }
    if let Some(lit) = q["lit"].as_str() {
        let b: Vec<_> = (0..lit.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&lit[i..i + 2], 16).unwrap())
            .collect();
        assert!(b.len() >= 3);
        return bytes.windows(b.len()).any(|w| w == b);
    }
    if let Some(v) = q["or"].as_array() {
        return v.iter().any(|q| selects(q, bytes));
    }
    if let Some(v) = q["and"].as_array() {
        return v.iter().all(|q| selects(q, bytes));
    }
    if let Some(n) = q["filesize_lt"].as_u64() {
        return (bytes.len() as u64) < n;
    }
    if let Some(n) = q["filesize_le"].as_u64() {
        return bytes.len() as u64 <= n;
    }
    if let Some(ranges) = q["size"].as_array() {
        return ranges.iter().any(|r| {
            let range = r[0].as_u64().unwrap()..=r[1].as_u64().unwrap();
            range.contains(&(bytes.len() as u64))
        });
    }
    let k = q["min"].as_u64().expect("unknown query IR");
    q["of"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|q| selects(q, bytes))
        .count() as u64
        >= k
}
