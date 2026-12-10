use super::text::variants;
use crate::{
    ir::{BSet, Elem, Pat},
    lower::Budget,
    Result,
};
use re::{
    ast::ErrorKind,
    hir::{Class, Hir, HirKind},
};
use regex_syntax as re;
use yara_x_parser::ast;
pub(crate) const UNSUPPORTED: &str = "unsupported regular expression";

/// Port of the parse loop in yara-x lib/src/re/parser.rs (strict, or with the
/// same source edits as `relaxed_re_syntax`).
fn parse_re_ast(src: &str, relaxed: bool) -> Option<(String, re::ast::Ast)> {
    let mut s = src.to_string();
    for _ in 0..(src.len() + 8) {
        let mut parser = re::ast::parse::ParserBuilder::new()
            .empty_min_range(true)
            .build();
        match parser.parse(&s) {
            Ok(ast) => return Some((s, ast)),
            Err(err) => {
                if !relaxed {
                    return None;
                }
                let off = err.span().start.offset;
                match err.kind() {
                    ErrorKind::EscapeUnrecognized | ErrorKind::ClassEscapeInvalid => {
                        s.remove(off);
                    }
                    ErrorKind::RepetitionMissing => {
                        if s[off..].starts_with('{') {
                            s.insert(off, '\\');
                        } else {
                            return None;
                        }
                    }
                    ErrorKind::RepetitionCountInvalid | ErrorKind::RepetitionCountUnclosed => {
                        s.insert(off, '\\');
                    }
                    ErrorKind::RepetitionCountDecimalEmpty => {
                        let c = s[..off].rfind('{')?;
                        s.insert(c, '\\');
                    }
                    _ => return None,
                }
            }
        }
    }
    None
}

/// Port of `Transformer::replace_word_boundary_assertions` in yara-x
/// lib/src/re/parser.rs: YARA-X treats `\<` and `\>` as the literal
/// characters, not as regex-syntax's word-boundary assertions.
fn fix_angles(ast: &mut re::ast::Ast) {
    use re::ast::{AssertionKind as K, Ast, Literal, LiteralKind};
    let repl = match ast {
        Ast::Assertion(a) => match a.kind {
            K::WordBoundaryStartAngle => Some(Literal {
                span: a.span,
                kind: LiteralKind::Verbatim,
                c: '<',
            }),
            K::WordBoundaryEndAngle => Some(Literal {
                span: a.span,
                kind: LiteralKind::Verbatim,
                c: '>',
            }),
            _ => None,
        },
        _ => None,
    };
    if let Some(l) = repl {
        *ast = Ast::literal(l);
        return;
    }
    match ast {
        Ast::Repetition(r) => fix_angles(&mut r.ast),
        Ast::Group(g) => fix_angles(&mut g.ast),
        Ast::Alternation(a) => a.asts.iter_mut().for_each(fix_angles),
        Ast::Concat(c) => c.asts.iter_mut().for_each(fix_angles),
        _ => {}
    }
}

/// True when the regex sets or clears any flag inline: `(?i)`, `(?-i:...)`,
/// `(?s)`, `(?x)` and so on.
fn has_inline_flags(ast: &re::ast::Ast) -> bool {
    use re::ast::Ast;
    match ast {
        Ast::Flags(_) => true,
        Ast::Group(g) => {
            // `(?:...)` carries an empty flag list.
            g.flags().is_some_and(|f| !f.items.is_empty()) || has_inline_flags(&g.ast)
        }
        Ast::Repetition(r) => has_inline_flags(&r.ast),
        Ast::Alternation(a) => a.asts.iter().any(has_inline_flags),
        Ast::Concat(c) => c.asts.iter().any(has_inline_flags),
        _ => false,
    }
}

const MAX_REP_COPIES: u32 = 8;

fn hir_pat(h: &Hir, budget: &mut Budget, copies: usize) -> Result<Pat> {
    budget.charge(copies)?;
    Ok(match h.kind() {
        HirKind::Empty => Pat::Seq(vec![]),
        HirKind::Literal(l) => {
            budget.charge(copies.saturating_mul(l.0.len()))?;
            Pat::bytes(&l.0)
        }
        HirKind::Class(Class::Bytes(c)) => {
            let mut s = BSet::empty();
            for r in c.ranges() {
                for b in r.start()..=r.end() {
                    s.add(b);
                }
            }
            Pat::Seq(vec![Elem::Set(s)])
        }
        HirKind::Class(Class::Unicode(c)) => {
            // Only pure-ASCII classes have a fixed one-byte encoding.
            let mut s = BSet::empty();
            for r in c.ranges() {
                if r.end() as u32 > 0x7f {
                    return Ok(Pat::gap());
                }
                for b in (r.start() as u8)..=(r.end() as u8) {
                    s.add(b);
                }
            }
            Pat::Seq(vec![Elem::Set(s)])
        }
        // Zero-width in regex-syntax, but treated as unknown to stay safe.
        HirKind::Look(_) => Pat::gap(),
        HirKind::Repetition(r) => {
            if r.min == 0 {
                return Ok(Pat::gap());
            }
            let n = r.min.min(MAX_REP_COPIES);
            let sub = hir_pat(&r.sub, budget, copies.saturating_mul(n as usize))?;
            let mut v: Vec<Pat> = (0..n).map(|_| sub.clone()).collect();
            if r.max != Some(r.min) || n != r.min {
                v.push(Pat::gap());
            }
            Pat::Cat(v)
        }
        HirKind::Capture(c) => hir_pat(&c.sub, budget, copies)?,
        HirKind::Concat(v) => Pat::Cat(
            v.iter()
                .map(|h| hir_pat(h, budget, copies))
                .collect::<Result<_>>()?,
        ),
        HirKind::Alternation(v) => Pat::Alt(
            v.iter()
                .map(|h| hir_pat(h, budget, copies))
                .collect::<Result<_>>()?,
        ),
    })
}

fn widen(p: &Pat) -> Pat {
    match p {
        Pat::Seq(s) => Pat::Seq(
            s.iter()
                .flat_map(|e| match e {
                    Elem::Set(x) => vec![Elem::Set(*x), Elem::Set(BSet::one(0))],
                    Elem::Gap => vec![Elem::Gap],
                })
                .collect(),
        ),
        Pat::Alt(v) => Pat::Alt(v.iter().map(widen).collect()),
        Pat::Cat(v) => Pat::Cat(v.iter().map(widen).collect()),
    }
}

pub fn regexp(
    p: &ast::RegexpPattern,
    relaxed: bool,
    near: bool,
    budget: &mut Budget,
) -> Result<(Pat, Option<usize>)> {
    let m = &p.modifiers;
    let r = &p.regexp;
    let Some((src, mut ast)) = parse_re_ast(r.src, relaxed) else {
        return Err(UNSUPPORTED);
    };
    // YARA-X 1.25.0 does not honour inline flags on every code path: its
    // literal fast path matches `/(?-i:ABCDEF)/i` against `abcdef` (fixed
    // upstream after 1.25.0). The HIR built here does honour them, so it can be
    // narrower than the scanner. Until the pinned scanner has the fix, a regex
    // with any inline flag gives no constraint at all.
    if has_inline_flags(&ast) && !crate::mutate("inline") {
        return Ok((Pat::gap(), None));
    }
    fix_angles(&mut ast);
    let ci = r.case_insensitive || m.nocase().is_some();
    let mut tr = re::hir::translate::TranslatorBuilder::new()
        .case_insensitive(ci)
        .dot_matches_new_line(r.dot_matches_new_line)
        .unicode(false)
        .utf8(false)
        .build();
    let Ok(hir) = tr.translate(&src, &ast) else {
        return Err(UNSUPPORTED);
    };
    let base = hir_pat(&hir, budget, if m.wide().is_some() { 3 } else { 1 })?;
    let (ascii, wide) = variants(m);
    // Bytes, as the translator above is in byte mode. Wide doubles them.
    let len = near
        .then(|| hir.properties().maximum_len())
        .flatten()
        .and_then(|n| n.checked_mul(if wide { 2 } else { 1 }));
    let mut alts = Vec::new();
    if wide {
        // The mutation is the deliberate bug "wide ignored for regexes".
        alts.push(if crate::mutate("rewide") {
            base.clone()
        } else {
            widen(&base)
        });
    }
    if ascii {
        alts.push(base);
    }
    Ok((Pat::Alt(alts), len))
}
