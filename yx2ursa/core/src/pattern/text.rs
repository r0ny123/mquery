use crate::{
    ir::{BSet, Elem, Pat},
    lower::Budget,
    Result,
};
use yara_x_parser::ast;
fn wide_bytes(b: &[u8]) -> Vec<u8> {
    b.iter().flat_map(|x| [*x, 0u8]).collect()
}

fn b64(data: &[u8], alphabet: &[u8]) -> Vec<u8> {
    // unpadded base64
    let mut out = Vec::new();
    for chunk in data.chunks(3) {
        let n = chunk.len();
        let v = (chunk[0] as u32) << 16
            | (*chunk.get(1).unwrap_or(&0) as u32) << 8
            | *chunk.get(2).unwrap_or(&0) as u32;
        out.push(alphabet[(v >> 18 & 63) as usize]);
        out.push(alphabet[(v >> 12 & 63) as usize]);
        if n > 1 {
            out.push(alphabet[(v >> 6 & 63) as usize]);
        }
        if n > 2 {
            out.push(alphabet[(v & 63) as usize]);
        }
    }
    out
}

/// Port of yara-x lib/src/compiler/base64.rs::base64_patterns.
fn base64_patterns(s: &[u8], alphabet: &[u8]) -> Vec<Vec<u8>> {
    let mut padded = b"XX".to_vec();
    padded.extend_from_slice(s);
    let mut out = Vec::new();
    for i in 0..=2usize {
        let p = &padded[i..];
        let enc = b64(p, alphabet);
        let rt = if !p.len().is_multiple_of(3) && !crate::mutate("b64") {
            1
        } else {
            0
        };
        let start = match i {
            0 => 3,
            1 => 2,
            _ => 0,
        };
        let end = enc.len() - rt;
        out.push(if start < end {
            enc[start..end].to_vec()
        } else {
            Vec::new()
        });
    }
    out
}

const STD_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) fn nocase_seq(b: &[u8]) -> Pat {
    Pat::Seq(
        b.iter()
            .map(|x| {
                let mut s = BSet::one(*x);
                if x.is_ascii_alphabetic() {
                    s.add(x.to_ascii_lowercase());
                    s.add(x.to_ascii_uppercase());
                }
                Elem::Set(s)
            })
            .collect(),
    )
}

pub(super) fn variants(m: &ast::PatternModifiers) -> (bool, bool) {
    let wide = m.wide().is_some();
    let ascii = m.ascii().is_some() || !wide;
    (ascii, wide)
}

pub fn text(p: &ast::TextPattern, budget: &mut Budget) -> Result<Pat> {
    let m = &p.modifiers;
    let raw: &[u8] = p.text.value.as_ref();
    let (ascii, wide) = variants(m);
    // YARA-X rejects these combinations. Do not guess what they would mean.
    let b64 = m.base64().is_some() || m.base64wide().is_some();
    if (m.xor().is_some() && (m.nocase().is_some() || b64))
        || (b64 && (m.nocase().is_some() || m.fullword().is_some()))
    {
        return Err("unsupported pattern modifier");
    }
    let keys = match m.xor() {
        Some(ast::PatternModifier::Xor { start, end, .. }) => {
            usize::from(*end).saturating_sub(usize::from(*start)) + 1
        }
        _ => 1,
    };
    let alignments = if m.base64().is_some() || m.base64wide().is_some() {
        // Three alignments, up to two encoded bytes per input byte.
        6 * (usize::from(m.base64().is_some()) + 2 * usize::from(m.base64wide().is_some()))
    } else {
        1
    };
    budget.charge(
        raw.len()
            .saturating_add(1)
            .saturating_mul(keys * alignments * (usize::from(ascii) + 2 * usize::from(wide))),
    )?;
    let mut mains: Vec<Vec<u8>> = Vec::new();
    if wide {
        mains.push(wide_bytes(raw));
    }
    if ascii {
        mains.push(raw.to_vec());
    }
    let mut alts: Vec<Pat> = Vec::new();
    for main in &mains {
        if let Some(ast::PatternModifier::Xor { start, end, .. }) = m.xor() {
            for k in *start..=*end {
                alts.push(Pat::bytes(&main.iter().map(|x| x ^ k).collect::<Vec<_>>()));
            }
        } else if m.nocase().is_some() {
            alts.push(nocase_seq(main));
        } else if m.base64().is_some() || m.base64wide().is_some() {
            if main.len() < 2 {
                return Ok(Pat::gap());
            }
            for (modif, is_wide) in [(m.base64(), false), (m.base64wide(), true)] {
                let alphabet: Vec<u8> = match modif {
                    None => continue,
                    Some(ast::PatternModifier::Base64 { alphabet, .. })
                    | Some(ast::PatternModifier::Base64Wide { alphabet, .. }) => match alphabet {
                        Some(a) => a.value.as_ref().to_vec(),
                        None => STD_ALPHABET.to_vec(),
                    },
                    _ => return Ok(Pat::gap()),
                };
                if alphabet.len() != 64 {
                    return Ok(Pat::gap());
                }
                for b in base64_patterns(main, &alphabet) {
                    alts.push(Pat::bytes(&if is_wide { wide_bytes(&b) } else { b }));
                }
            }
        } else {
            alts.push(Pat::bytes(main));
        }
    }
    Ok(Pat::Alt(alts))
}
