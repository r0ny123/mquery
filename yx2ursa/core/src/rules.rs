use crate::{
    atoms,
    cond::{size_bounds, RuleCtx},
    explain,
    ir::Q,
    lower::{lower, Budget},
    mutate, pattern, Options, Result,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    panic::{catch_unwind, AssertUnwindSafe},
    rc::Rc,
};
use yara_x_parser::{
    ast::{Item, Pattern, Rule, RuleFlags, AST},
    cst::{Event, SyntaxKind},
    Parser,
};

#[derive(Default)]
struct Namespace {
    previous: HashMap<String, Rc<Q>>,
    rows: Vec<Row>,
    includes: usize,
    unknown_public: bool,
}

struct Row {
    name: String,
    query: Rc<Q>,
    global: bool,
    private: bool,
    patterns: Vec<Value>,
    fallbacks: Vec<String>,
    failed: bool,
}

impl Namespace {
    fn add(&mut self, name: &str, flags: &RuleFlags, result: Result<(Q, Vec<Value>, Vec<String>)>) {
        let failed = result.is_err();
        let (q, patterns, fallbacks) =
            result.unwrap_or_else(|reason| (Q::All, vec![], vec![reason.into()]));
        let query = Rc::new(q);
        self.previous.insert(name.into(), Rc::clone(&query));
        self.rows.push(Row {
            name: name.into(),
            query,
            global: flags.contains(RuleFlags::Global),
            private: flags.contains(RuleFlags::Private),
            patterns,
            fallbacks,
            failed,
        });
    }

    fn rule(
        &self,
        rule: &Rule,
        src: &[u8],
        opts: &Options,
    ) -> Result<(Q, Vec<Value>, Vec<String>)> {
        let mut ctx = RuleCtx {
            idents: vec![],
            queries: vec![],
            rules: &self.previous,
            bound: vec![],
            cur: None,
            fallbacks: vec![],
            budget: Budget(opts.limits.max_rule_size),
        };
        #[cfg(test)]
        if rule.identifier.name == "test_panic" {
            panic!("test panic");
        }
        let mut patterns = Vec::new();
        for p in rule.patterns.iter().flatten() {
            let mut lowered = pattern::translate(p, opts, &mut ctx.budget)
                .and_then(|(pat, len)| Ok((lower(&pat, &opts.limits, &mut ctx.budget)?, len)));
            // A regex that gives no constraint, or no lowering at all, falls
            // back to the atoms YARA-X extracts for it.
            let mut by_atoms = false;
            if matches!(p, Pattern::Regexp(_))
                && lowered
                    .as_ref()
                    .map_or_else(|e| *e == pattern::UNSUPPORTED_RE, |(q, _)| q.is_all())
            {
                if let Some(q) = atoms::query(p, src, opts, &mut ctx.budget)? {
                    lowered = Ok((q, None));
                    by_atoms = true;
                }
            }
            let (mut q, len) = lowered?;
            // Every literal in `q` is part of one match, and an OR keeps
            // alternatives apart, so `q` holds on the matched bytes alone.
            // A match no longer than the span therefore satisfies `q` inside
            // one span. One pattern at a time: two matches can be far apart.
            if let Some(span) = opts.near {
                if mutate("near") {
                    q = Q::near(span, q);
                } else if let Some(len) = len.filter(|n| *n <= span) {
                    // The mutation under-reports the span by one byte.
                    q = Q::near(len - usize::from(mutate("nearshort")), q);
                }
            }
            patterns.push(explain::pattern(p, &q, src, opts.explain, by_atoms));
            ctx.idents.push(p.identifier().name);
            ctx.queries.push(q);
        }
        let mut parts = vec![ctx.must(&rule.condition)?];
        if opts.filesize {
            size_bounds(&rule.condition, &mut parts);
            ctx.budget.charge(parts[1..].iter().map(Q::cost).sum())?;
        }
        let q = Q::and(parts);
        if q.depth() > 100 {
            return Err("query nesting limit exceeded");
        }
        Ok((q, patterns, ctx.fallbacks))
    }

    fn items(&mut self, ast: &AST, src: &[u8], opts: &Options) {
        for item in ast.items() {
            match item {
                Item::Rule(r) => {
                    // A bug that panics on one rule costs that rule its
                    // query, not the whole source.
                    let result = catch_unwind(AssertUnwindSafe(|| self.rule(r, src, opts)))
                        .unwrap_or(Err("translator panicked"));
                    self.add(r.identifier.name, &r.flags, result)
                }
                Item::Include(_) => self.includes += 1,
                Item::Import(_) => {}
            }
        }
    }

    fn finish(self, opts: &Options) -> Value {
        let globals = Q::and(
            self.rows
                .iter()
                .filter(|r| r.global)
                .map(|r| (*r.query).clone())
                .collect(),
        );
        let public: Vec<_> = self
            .rows
            .iter()
            .filter(|r| !r.private)
            .map(|r| r.query.as_ref())
            .collect();
        let combined = if public.is_empty() || self.unknown_public || self.includes > 0 {
            Q::All
        } else {
            Q::and(vec![
                Q::or(public.into_iter().cloned().collect()),
                globals.clone(),
            ])
        };
        let global_cost = globals.cost();
        let mut rules = Vec::new();
        for mut row in self.rows {
            let q = row.query.as_ref();
            let full = if row.failed || globals.is_all() {
                q.clone()
            } else if global_cost.saturating_add(q.cost()) > opts.limits.max_rule_size {
                row.fallbacks.push("rule size budget exceeded".into());
                Q::All
            } else {
                Q::and(vec![q.clone(), globals.clone()])
            };
            rules.push(json!({"rule": row.name, "global": row.global,
                "private": row.private, "all": full.is_all(),
                "query": full.render(), "ir": full.to_json(), "lits": full.n_lits(),
                "patterns": row.patterns, "fallbacks": row.fallbacks}));
        }
        json!({"rules": rules, "combined": combined.render(), "combined_ir": combined.to_json(), "includes": self.includes})
    }
}

// The AST omits declarations it could not build. On error, recover their
// boundaries from parser tokens, which keep quoted text and comments intact.
fn recover(src: &[u8], opts: &Options, ns: &mut Namespace) {
    use SyntaxKind::*;
    let mut starts = Vec::new();
    let mut flags = RuleFlags::empty();
    let mut start = None;
    let mut tokens = Parser::new(src)
        .filter_map(|e| match e {
            Event::Token { kind, span } if !matches!(kind, WHITESPACE | NEWLINE | COMMENT) => {
                Some((kind, span))
            }
            _ => None,
        })
        .peekable();
    while let Some((kind, span)) = tokens.next() {
        match kind {
            GLOBAL_KW | PRIVATE_KW => {
                start.get_or_insert(span.start());
                flags |= if kind == GLOBAL_KW {
                    RuleFlags::Global
                } else {
                    RuleFlags::Private
                };
                continue;
            }
            RULE_KW | INCLUDE_KW | IMPORT_KW => {
                let name = tokens.peek().and_then(|(k, s)| {
                    (*k == IDENT)
                        .then(|| std::str::from_utf8(&src[s.range()]).ok())
                        .flatten()
                });
                starts.push((start.unwrap_or(span.start()), kind, flags, name));
            }
            _ => {}
        }
        start = None;
        flags = RuleFlags::empty();
    }
    ns.unknown_public = starts.is_empty()
        || starts.first().is_some_and(|s| {
            let prefix = AST::from(&src[..s.0]);
            !prefix.errors().is_empty()
        });
    for (i, &(start, kind, ref flags, name)) in starts.iter().enumerate() {
        let end = starts.get(i + 1).map_or(src.len(), |s| s.0);
        let slice = &src[start..end];
        let ast = AST::from(slice);
        if ast.errors().is_empty() {
            ns.items(&ast, slice, opts);
        } else if let (RULE_KW, Some(name)) = (kind, name) {
            ns.add(name, flags, Err("rule parse error"));
        } else {
            ns.unknown_public = true;
        }
    }
}

/// Translate one source without sharing rule names with another namespace.
pub fn translate(source: &[u8], options: &Options) -> Value {
    let ast = AST::from(source);
    let mut ns = Namespace::default();
    if ast.errors().is_empty() {
        ns.items(&ast, source, options);
    } else {
        recover(source, options, &mut ns);
    }
    ns.finish(options)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_in_one_rule_is_local_to_that_rule() {
        let src = br#"rule a { strings: $s="abc" condition: $s }
            private rule test_panic { condition: true }
            rule c { strings: $s="xyz" condition: $s and test_panic }"#;
        let result = translate(src, &Options::default());
        assert_eq!(result["rules"][0]["query"], "{616263}");
        assert_eq!(result["rules"][1]["query"], "{}");
        assert_eq!(
            result["rules"][1]["fallbacks"],
            json!(["translator panicked"])
        );
        assert_eq!(result["rules"][2]["query"], "{78797a}");
        assert_eq!(result["combined"], "({616263} | {78797a})");
    }
}
