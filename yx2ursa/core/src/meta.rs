//! Which rules can be answered from a file's stored metadata alone.
//!
//! The metadata of a file is YARA-X's own pe, elf, dotnet and macho module
//! output, the first `header` bytes and the true length. A rule qualifies
//! only if nothing it evaluates can read anything else: no patterns, no
//! data reads past the header, no module function that looks at the data,
//! no rule it references that fails any of this. Anything not known to be
//! safe disqualifies the rule.
use serde_json::{json, Value};
use std::collections::HashMap;
use yara_x_parser::ast::{self, Expr, Item, AST};

/// Modules whose output is stored, so their fields and functions read the
/// stored output and not the scanned data.
const STORED: &[&str] = &["pe", "elf", "dotnet", "macho"];

/// Modules a source may import: any other one runs on the stand-in data.
const IMPORTS: &[&str] = &["pe", "elf", "dotnet", "macho", "math"];

/// Functions known to read only the stored module output (checked against
/// the YARA-X 1.25.0 sources; the parser pin ties this to that release),
/// and the math functions without an overload over the scanned data.
/// `pe.calculate_checksum` reads the data and is not here.
const FUNCTIONS: &[(&str, &[&str])] = &[
    (
        "pe",
        &[
            "delayed_import_rva",
            "exports",
            "exports_index",
            "imphash",
            "import_rva",
            "imports",
            "is_32bit",
            "is_64bit",
            "is_dll",
            "language",
            "locale",
            "offset_to_rva",
            "rva_to_offset",
            "section_index",
            "toolid",   // pe.rich_signature.toolid
            "valid_on", // pe.signatures[i].valid_on
            "version",  // pe.rich_signature.version
        ],
    ),
    ("elf", &["import_md5", "telfhash"]),
    (
        "macho",
        &[
            "dylib_hash",
            "entitlement_hash",
            "entry_point_for_arch",
            "export_hash",
            "file_index_for_arch",
            "has_dylib",
            "has_entitlement",
            "has_export",
            "has_import",
            "has_rpath",
            "import_hash",
            "symhash",
        ],
    ),
    (
        "math",
        &["abs", "in_range", "max", "min", "to_number", "to_string"],
    ),
];

fn known(module: &str, function: &str) -> bool {
    FUNCTIONS
        .iter()
        .any(|(m, names)| *m == module && names.contains(&function))
}

struct Ctx<'a, 'r> {
    header: i64,
    rules: &'r HashMap<&'a str, bool>,
    bound: Vec<&'a str>,
}

type Check = Result<(), &'static str>;

/// Width in bytes of a built-in data reader: (u)int8..64, float32/64, with
/// an optional `be` suffix.
pub(crate) fn reader_width(name: &str) -> Option<i64> {
    let base = name.strip_suffix("be").unwrap_or(name);
    let (bits, floats) = if let Some(bits) = base.strip_prefix("uint") {
        (bits, false)
    } else if let Some(bits) = base.strip_prefix("int") {
        (bits, false)
    } else {
        (base.strip_prefix("float")?, true)
    };
    match (bits, floats) {
        ("8" | "16", false) | ("32" | "64", _) => Some(bits.parse::<i64>().ok()? / 8),
        _ => None,
    }
}

/// Value of an integer expression made of literals only.
pub(crate) fn constant(e: &Expr) -> Option<i64> {
    let fold = |n: &ast::NAryExpr, f: fn(i64, i64) -> Option<i64>| {
        let mut ops = n.operands().map(constant);
        let first = ops.next()??;
        ops.try_fold(first, |acc, x| f(acc, x?))
    };
    match e {
        Expr::LiteralInteger(l) if !l.is_unsigned => Some(l.value),
        Expr::Minus(u) => constant(&u.operand)?.checked_neg(),
        Expr::Add(n) => fold(n, i64::checked_add),
        Expr::Sub(n) => fold(n, i64::checked_sub),
        Expr::Mul(n) => fold(n, i64::checked_mul),
        _ => None,
    }
}

/// The identifier an access chain (`pe.sections[0].name`) starts from.
fn root<'a>(e: &'a Expr<'a>) -> Option<&'a str> {
    match e {
        Expr::Ident(id) => Some(id.name),
        Expr::FieldAccess(n) => root(n.operands().next()?),
        Expr::Lookup(l) => root(&l.primary),
        Expr::FuncCall(f) => root(f.object.as_ref()?),
        _ => None,
    }
}

impl<'a> Ctx<'a, '_> {
    fn all<'b>(&mut self, items: impl IntoIterator<Item = &'b Expr<'a>>) -> Check
    where
        'a: 'b,
    {
        items.into_iter().try_for_each(|e| self.check(e))
    }

    fn quantifier(&mut self, q: &ast::Quantifier<'a>) -> Check {
        match q {
            ast::Quantifier::Percentage(e) | ast::Quantifier::Expr(e) => self.check(e),
            ast::Quantifier::None { .. }
            | ast::Quantifier::All { .. }
            | ast::Quantifier::Any { .. } => Ok(()),
        }
    }

    /// The start of an access chain: a stored module or a loop variable.
    fn chain_root(&mut self, e: &Expr<'a>) -> Check {
        match e {
            Expr::Ident(id) if STORED.contains(&id.name) || self.bound.contains(&id.name) => Ok(()),
            Expr::FieldAccess(_) | Expr::Lookup(_) | Expr::FuncCall(_) => self.check(e),
            _ => Err("not a stored module"),
        }
    }

    fn call(&mut self, f: &ast::FuncCall<'a>) -> Check {
        let name = f.identifier.name;
        let Some(object) = &f.object else {
            // A built-in data reader at a constant offset inside the header.
            let width = reader_width(name).ok_or("unknown function")?;
            let [arg] = f.args.as_slice() else {
                return Err("data read");
            };
            return match constant(arg) {
                Some(at) if at >= 0 && at <= self.header - width => Ok(()),
                _ => Err("data read outside the header"),
            };
        };
        match root(object) {
            // A method on a value a loop took from a stored module, like
            // `s.valid_on(t)` for a pe signature.
            Some(v) if self.bound.contains(&v) && name == "valid_on" => {}
            Some(m) if !self.bound.contains(&m) && known(m, name) => {}
            _ => return Err("function not known to read only the record"),
        }
        if !matches!(object, Expr::Ident(_)) {
            self.chain_root(object)?;
        }
        self.all(&f.args)
    }

    fn check(&mut self, e: &Expr<'a>) -> Check {
        // No wildcard arm on purpose: a parser upgrade that adds a condition
        // form must fail the build here until someone decides about it.
        match e {
            Expr::True { .. }
            | Expr::False { .. }
            | Expr::Filesize { .. }
            | Expr::LiteralString(_)
            | Expr::LiteralInteger(_)
            | Expr::LiteralFloat(_)
            | Expr::Regexp(_) => Ok(()),
            Expr::Entrypoint { .. } => Err("entrypoint"),
            Expr::PatternMatch(_)
            | Expr::PatternCount(_)
            | Expr::PatternOffset(_)
            | Expr::PatternLength(_)
            | Expr::ForOf(_) => Err("pattern reference"),
            Expr::Ident(id) => {
                if self.bound.contains(&id.name) {
                    return Ok(());
                }
                match self.rules.get(id.name) {
                    Some(true) => Ok(()),
                    Some(false) => Err("references a rule that reads data"),
                    None => Err("unknown identifier"),
                }
            }
            Expr::FieldAccess(n) => {
                let mut ops = n.operands();
                self.chain_root(ops.next().ok_or("empty field access")?)?;
                ops.try_for_each(|op| match op {
                    Expr::Ident(_) => Ok(()),
                    Expr::Lookup(l) if matches!(l.primary, Expr::Ident(_)) => self.check(&l.index),
                    _ => Err("field access"),
                })
            }
            Expr::Lookup(l) => {
                self.chain_root(&l.primary)?;
                self.check(&l.index)
            }
            Expr::FuncCall(f) => self.call(f),
            Expr::Defined(u) | Expr::Not(u) | Expr::Minus(u) | Expr::BitwiseNot(u) => {
                self.check(&u.operand)
            }
            Expr::And(n)
            | Expr::Or(n)
            | Expr::Add(n)
            | Expr::Sub(n)
            | Expr::Mul(n)
            | Expr::Div(n)
            | Expr::Mod(n) => self.all(n.operands()),
            Expr::Shl(b)
            | Expr::Shr(b)
            | Expr::BitwiseAnd(b)
            | Expr::BitwiseOr(b)
            | Expr::BitwiseXor(b)
            | Expr::Eq(b)
            | Expr::Ne(b)
            | Expr::Lt(b)
            | Expr::Gt(b)
            | Expr::Le(b)
            | Expr::Ge(b)
            | Expr::Contains(b)
            | Expr::IContains(b)
            | Expr::StartsWith(b)
            | Expr::IStartsWith(b)
            | Expr::EndsWith(b)
            | Expr::IEndsWith(b)
            | Expr::IEquals(b)
            | Expr::Matches(b) => {
                self.check(&b.lhs)?;
                self.check(&b.rhs)
            }
            Expr::Of(of) => {
                let ast::OfItems::BoolExprTuple(items) = &of.items else {
                    return Err("pattern reference");
                };
                if of.anchor.is_some() {
                    return Err("pattern reference");
                }
                self.quantifier(&of.quantifier)?;
                self.all(items)
            }
            Expr::ForIn(f) => {
                self.quantifier(&f.quantifier)?;
                match &f.iterable {
                    ast::Iterable::Range(r) => {
                        self.check(&r.lower_bound)?;
                        self.check(&r.upper_bound)?;
                    }
                    ast::Iterable::ExprTuple(items) => self.all(items)?,
                    ast::Iterable::Expr(e) => self.check(e)?,
                }
                let n = self.bound.len();
                self.bound.extend(f.variables.iter().map(|v| v.name));
                let body = self.check(&f.body);
                self.bound.truncate(n);
                body
            }
            Expr::With(w) => {
                let n = self.bound.len();
                let result = w
                    .declarations
                    .iter()
                    .try_for_each(|d| {
                        self.check(&d.expression)?;
                        self.bound.push(d.identifier.name);
                        Ok(())
                    })
                    .and_then(|()| self.check(&w.body));
                self.bound.truncate(n);
                result
            }
        }
    }
}

/// Per rule of `source`, in order: null when the rule can be answered
/// from metadata with `header` stored bytes, else why not. A source that
/// doesn't parse cleanly gives an error and no rules.
pub fn metadata_only(source: &[u8], header: u64) -> Value {
    let ast = AST::from(source);
    if !ast.errors().is_empty() {
        return json!({"rules": [], "error": "parse error"});
    }
    let header = i64::try_from(header).unwrap_or(i64::MAX);
    let mut known: HashMap<&str, bool> = HashMap::new();
    let mut rows = Vec::new();
    for item in ast.items() {
        let rule = match item {
            Item::Rule(rule) => rule,
            Item::Include(_) => return json!({"rules": [], "error": "include"}),
            Item::Import(i) if IMPORTS.contains(&i.module_name) => continue,
            Item::Import(_) => return json!({"rules": [], "error": "import"}),
        };
        let reason = if rule.patterns.as_ref().is_some_and(|p| !p.is_empty()) {
            Err("patterns")
        } else {
            let mut ctx = Ctx {
                header,
                rules: &known,
                bound: vec![],
            };
            ctx.check(&rule.condition)
        };
        known.insert(rule.identifier.name, reason.is_ok());
        rows.push(json!({"rule": rule.identifier.name, "reason": reason.err()}));
    }
    json!({"rules": rows, "error": null})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reasons(src: &str) -> Vec<Option<String>> {
        metadata_only(src.as_bytes(), 4096)["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["reason"].as_str().map(String::from))
            .collect()
    }

    fn ok(cond: &str) -> bool {
        let src = format!(
            "import \"pe\" import \"elf\" import \"math\"
             private rule data_rule {{ condition: uint8(5000) == 0 }}
             private rule meta_rule {{ condition: pe.is_dll() }}
             rule r {{ condition: {cond} }}"
        );
        let r = reasons(&src);
        assert_eq!(r.len(), 3, "{cond} does not parse");
        r[2].is_none()
    }

    #[test]
    fn module_output_and_header_reads_qualify() {
        for cond in [
            "pe.is_pe and pe.number_of_sections > 3 and filesize < 1MB",
            "uint16(0) == 0x5a4d and uint32(0x3c) < 0x400",
            "uint64be(4088) == 0 and float64(4088) > 1.0 and int8(4095) == 0",
            "uint32(0x1000 - 4) == 0",
            "pe.imphash() == \"abc\" and pe.exports(\"Run\")",
            "for any s in pe.sections : (s.name == \".text\" and s.raw_data_size > 0)",
            "for any i in (0..pe.number_of_sections - 1) : (pe.sections[i].name == \"x\")",
            "for any s in pe.signatures : (s.valid_on(pe.timestamp))",
            "with n = pe.number_of_sections : (n > 2 and n < 9)",
            "math.max(pe.number_of_sections, 2) == 4 and math.to_number(pe.is_dll())",
            "any of (pe.is_dll(), elf.type == elf.ET_EXEC)",
            "meta_rule and not meta_rule",
            "defined pe.rich_signature.version(1)",
        ] {
            assert!(ok(cond), "{cond}");
        }
    }

    #[test]
    fn anything_that_can_read_the_data_does_not() {
        for cond in [
            "uint32(uint32(0x3c)) == 0x4550",
            "uint32(4093) == 0",
            "uint64(4089) == 0",
            "float32be(4093) == 0.0",
            "uint8(-1) == 0",
            "uint8(filesize - 1) == 0",
            "for any i in (0..10) : (uint8(i) == 0)",
            "uint8(0xffffffffffffffff) == 0",
            "math.entropy(0, filesize) > 7",
            "math.entropy(pe.sections[0].name) > 1",
            "math.count(0) > 1",
            "hash.md5(0, 100) == \"x\"",
            "pe.calculate_checksum() == pe.checksum",
            "pe.checksum == pe.calculate_checksum()",
            "data_rule",
            "meta_rule or data_rule",
            "entrypoint == 0",
            "foo.bar == 1",
            "unknown_external",
            "uint8(0) == 0 and console.log(\"x\")",
        ] {
            assert!(!ok(cond), "{cond}");
        }
    }

    #[test]
    fn patterns_disqualify_even_when_unused() {
        let src = "rule a { strings: $_a = \"x\" condition: true }
                   rule b { strings: $a = \"x\" condition: #a == 0 }";
        assert_eq!(
            reasons(src),
            vec![Some("patterns".into()), Some("patterns".into())]
        );
    }

    #[test]
    fn dependencies_are_followed_transitively() {
        let src = "import \"pe\"
            private rule a { condition: math.entropy(0, filesize) > 7 }
            private rule b { condition: a or pe.is_dll() }
            rule c { condition: b }
            rule d { condition: pe.is_pe }";
        let r = reasons(src);
        assert!(r[0].is_some() && r[1].is_some() && r[2].is_some());
        assert!(r[3].is_none());
    }

    #[test]
    fn a_loop_variable_does_not_hide_a_module_function() {
        assert!(!ok("for any pe in (1..2) : (pe.calculate_checksum() == 1)"));
        assert!(!ok(
            "for any s in pe.sections : (s.calculate_checksum() == 1)"
        ));
    }

    #[test]
    fn functions_outside_the_allowlist_do_not() {
        for cond in [
            "pe.rich_signature.version(1) == 1 and pe.calculate_checksum() == 1",
            "pe.no_such_function()",
            "elf.no_such_function()",
            "dotnet.anything()",
            "math.entropy(\"abc\") > 1",
        ] {
            assert!(!ok(cond), "{cond}");
        }
        assert!(ok(
            "pe.rich_signature.toolid(1) == 2 and macho.symhash() == \"x\""
        ));
    }

    #[test]
    fn an_unused_import_of_another_module_disqualifies_the_source() {
        for module in ["hash", "dex", "magic", "console"] {
            let src = format!("import \"{module}\" rule a {{ condition: filesize > 1 }}");
            assert_eq!(metadata_only(src.as_bytes(), 4096)["error"], "import");
        }
    }

    #[test]
    fn broken_or_including_sources_give_nothing() {
        let broken = metadata_only(b"rule a { condition: ", 4096);
        assert_eq!(broken["error"], "parse error");
        let inc = metadata_only(b"include \"x.yar\" rule a { condition: true }", 4096);
        assert_eq!(inc["error"], "include");
    }
}
