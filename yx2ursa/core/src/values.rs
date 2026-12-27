//! Conditions on named values (`pe.signatures[0].serial == "0a:1b"`,
//! `pe.exports("Run")`, `uint32(0) == 0x464c457f`) -> the bytes a file needs.
//!
//! Only values that are bytes of the scanned file are here, read from the
//! YARA-X 1.25.0 sources (the parser pin ties this to that release). What
//! YARA-X computes or puts together itself is not. `pe` is taken to be the
//! module: a caller that defines a global of that name must not use this.
use crate::{
    ir::Pat,
    meta::{constant, reader_width},
    mutate,
    pattern::text::nocase_seq,
};
use yara_x_parser::ast::{Expr, FuncCall};

/// The loop and `with` variables in scope, innermost last, and the path of
/// the module value each stands for.
pub type Scope = [(String, Option<String>)];

/// The fields from a module down to `e` without their indexes:
/// `pe.signatures.serial` for `pe.signatures[0].serial`, and for `s.serial`
/// in a loop over the signatures.
pub fn path(e: &Expr, scope: &Scope) -> Option<String> {
    match e {
        Expr::Ident(id) => match scope.iter().rfind(|(name, _)| name == id.name) {
            Some((_, path)) => path.clone(),
            None => Some(id.name.to_string()),
        },
        Expr::Lookup(l) => path(&l.primary, scope),
        Expr::FieldAccess(n) => {
            let mut fields = n.operands();
            let first = path(fields.next()?, scope)?;
            // A field is no variable, even when one has the same name.
            fields.try_fold(first, |p, f| Some(p + "." + &path(f, &[])?))
        }
        _ => None,
    }
}

/// How the text of a value lies in the file.
enum Layout {
    Raw,
    Utf16,
    /// `0a:1b` is the bytes 0a 1b.
    Serial,
    /// `/C=US/O=Foo Ltd`: only what follows a key is in the file.
    Name,
}

fn layout(path: &str) -> Option<Layout> {
    let field = path.strip_prefix("pe.")?;
    Some(match field {
        "dll_name" | "pdb_path" | "sections.name" | "sections.full_name" => Layout::Raw,
        "resources.type_string" | "resources.name_string" => Layout::Raw,
        "version_info" | "version_info_list.value" => Layout::Utf16,
        // Also of certificates[], signer_info.chain[] and countersignatures[].chain[].
        _ => match field.strip_prefix("signatures.")?.rsplit('.').next()? {
            "serial" => Layout::Serial,
            "subject" | "issuer" => Layout::Name,
            _ => return None,
        },
    })
}

fn literal<'a>(e: &'a Expr) -> Option<&'a [u8]> {
    match e {
        Expr::LiteralString(l) => Some(l.value.as_ref()),
        _ => None,
    }
}

/// The whole-file value `e` compares with a text, by name, and the text:
/// `hash.md5(0, filesize) == "0a1b"`, `pe.imphash() == "0a1b"`. No index
/// has these, but who scanned the file before may know them. In lower case,
/// as YARA-X gives them: a text in upper case equals none.
pub fn fact(e: &Expr, scope: &Scope) -> Option<(&'static str, String)> {
    let (Expr::Eq(b) | Expr::IEquals(b)) = e else {
        return None;
    };
    let found = |value: &Expr, text: &Expr| {
        let Expr::FuncCall(f) = value else {
            return None;
        };
        let module = path(f.object.as_ref()?, scope)?;
        let name = match (module.as_str(), f.identifier.name, f.args.as_slice()) {
            ("pe", "imphash", []) => "imphash",
            ("hash", name, [from, to]) => {
                let whole = matches!(to, Expr::Filesize { .. }) || mutate("hashpart");
                (constant(from) == Some(0) && whole).then_some(())?;
                ["md5", "sha1", "sha256"].into_iter().find(|n| *n == name)?
            }
            _ => return None,
        };
        let text = std::str::from_utf8(literal(text)?).ok()?;
        Some((name, text.to_ascii_lowercase()))
    };
    found(&b.lhs, &b.rhs).or_else(|| found(&b.rhs, &b.lhs))
}

/// What a file needs for `e` to be true (for `section_index`: defined).
/// None when that is not known.
pub fn find(e: &Expr, scope: &Scope) -> Option<Vec<Pat>> {
    // `end`: the operator holds only if the text ends where the value does.
    let (b, nocase, end) = match e {
        Expr::FuncCall(f) => return call(f, scope),
        Expr::Contains(b) | Expr::StartsWith(b) => (b, false, false),
        Expr::EndsWith(b) | Expr::Eq(b) => (b, false, true),
        Expr::IContains(b) | Expr::IStartsWith(b) => (b, true, false),
        Expr::IEndsWith(b) | Expr::IEquals(b) => (b, true, true),
        _ => return None,
    };
    let text = |value, text| text_in(&path(value, scope)?, literal(text)?, nocase, end);
    let (lhs, rhs) = (&b.lhs, &b.rhs);
    text(lhs, rhs).or_else(|| match e {
        Expr::IEquals(_) => text(rhs, lhs),
        Expr::Eq(_) => text(rhs, lhs)
            .or_else(|| number(lhs, rhs, scope))
            .or_else(|| number(rhs, lhs, scope)),
        _ => None,
    })
}

fn text_in(path: &str, text: &[u8], nocase: bool, end: bool) -> Option<Vec<Pat>> {
    let layout = layout(path)?;
    let mut parts = match layout {
        Layout::Serial => return Some(vec![Pat::bytes(&serial(text)?)]),
        Layout::Name => name_parts(text, nocase, end),
        _ => vec![text],
    };
    let mut spell: fn(&[u8]) -> Pat = Pat::bytes;
    if nocase {
        parts = parts.into_iter().flat_map(ascii_case).collect();
        spell = nocase_seq;
    }
    Some(match layout {
        Layout::Utf16 => parts
            .into_iter()
            .flat_map(utf16)
            .map(|p| spell(&p))
            .collect(),
        _ => parts.into_iter().map(spell).collect(),
    })
}

/// The parts of `text` that match nothing but their own letters, in either
/// case, when case is ignored. YARA-X compares in Unicode lower case, where
/// U+212A is a "k" and U+0130 an "i" with a dot after it.
fn ascii_case(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(|b| !b.is_ascii() || matches!(b, b'k' | b'K'))
        .map(|p| p.strip_suffix(b"i").or(p.strip_suffix(b"I")).unwrap_or(p))
}

/// A value has U+FFFD for whatever was not valid in the file.
fn utf16(text: &[u8]) -> Vec<Vec<u8>> {
    String::from_utf8_lossy(text)
        .split(char::REPLACEMENT_CHARACTER)
        .map(|s| s.encode_utf16().flat_map(u16::to_le_bytes).collect())
        .collect()
}

fn serial(text: &[u8]) -> Option<Vec<u8>> {
    let digit = |b: u8| char::from(b).to_digit(16);
    text.split(|b| *b == b':')
        .map(|group| match *group {
            [h, l] => Some((digit(h)? << 4 | digit(l)?) as u8),
            _ => None,
        })
        .collect()
}

/// The parts of `text` that lie inside one value of an X.509 name.
///
/// YARA-X prints a name as `/KEY=value` for each RDN, with nothing between
/// two attributes of one RDN (`/CN=FooOU=Bar`), and a value of a string type
/// it does not read as `#` and hex. A key is a name out of a table or a
/// dotted number. So what stands between two of `/`, `=` and `#` is the end
/// of a value, or of its hex, and then perhaps the start of a key.
fn name_parts(text: &[u8], nocase: bool, end: bool) -> Vec<&[u8]> {
    let in_key =
        |b: &u8| b.is_ascii_alphanumeric() || b"-._".contains(b) || nocase && !b.is_ascii();
    let mut at = 0;
    text.split(|b| b"/=#".contains(b))
        .map(|run| {
            at += run.len() + 1;
            // Only "=" follows a key, and no name ends in one.
            let no_key = text.get(at - 1).map_or(end, |next| *next != b'=') || mutate("rdn");
            if no_key && !run.iter().all(u8::is_ascii_hexdigit) {
                return run;
            }
            let last = run.iter().rposition(|b| !in_key(b));
            &run[..last.map_or(0, |i| i + 1)]
        })
        .collect()
}

fn call(f: &FuncCall, scope: &Scope) -> Option<Vec<Pat>> {
    if path(f.object.as_ref()?, scope)? != "pe" {
        return None;
    }
    let text = |i: usize| literal(f.args.get(i)?);
    match f.identifier.name {
        "section_index" => Some(vec![Pat::bytes(text(0)?)]),
        "exports" => Some(vec![nocase_seq(text(0)?)]),
        "imports" => {
            // The first of three arguments is the flags.
            let i = usize::from(f.args.len() == 3);
            let dll = text(i)?;
            // YARA-X names a function that is imported by number itself: out
            // of a table for these DLLs, else "ord" and the number.
            let table = ["ws2_32.dll", "wsock32.dll", "oleaut32.dll"];
            let in_file = |f: &&[u8]| {
                !table.iter().any(|d| dll.eq_ignore_ascii_case(d.as_bytes()))
                    && !f.get(..3).is_some_and(|o| o.eq_ignore_ascii_case(b"ord"))
            };
            let func = text(i + 1).filter(|f| in_file(f) || mutate("ordinal"));
            Some(
                [Some(dll), func]
                    .into_iter()
                    .flatten()
                    .map(nocase_seq)
                    .collect(),
            )
        }
        _ => None,
    }
}

/// The bytes `uint32(at) == n` reads, and those of the other integer readers.
fn number(read: &Expr, n: &Expr, scope: &Scope) -> Option<Vec<Pat>> {
    let Expr::FuncCall(f) = read else {
        return None;
    };
    let name = f.identifier.name;
    if f.object.is_some() || name.starts_with("float") || scope.iter().any(|(v, _)| v == name) {
        return None;
    }
    let (width, n) = (reader_width(name)? as usize, constant(n)?);
    let bytes = match name.ends_with("be") {
        true => n.to_be_bytes()[8 - width..].to_vec(),
        false => n.to_le_bytes()[..width].to_vec(),
    };
    // "PE\0\0", numbers near 0 and runs of one byte are in most files: to look
    // one up would only put a step before the scan of nearly all of them.
    let mut other = bytes.iter().filter(|b| !matches!(b, 0 | 0xff));
    let first = other.next();
    let rare = other.any(|b| Some(b) != first) && bytes != b"PE\0\0";
    rare.then(|| vec![Pat::bytes(&bytes)])
}
