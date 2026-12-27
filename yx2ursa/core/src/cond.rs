//! Condition -> Q. `must(e)` returns a query that every file for which `e`
//! is true satisfies. Anything not listed returns Q::All.
use crate::{
    ir::{SizeOp, Q},
    lower::{lower, Budget, Limits},
    meta::reader_width,
    mutate, values, Result,
};
use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap},
    rc::Rc,
};
use yara_x_parser::ast::{self, Expr};

/// The values asked for by values::fact, each with its name.
pub type Facts = RefCell<BTreeSet<(&'static str, String)>>;

pub struct RuleCtx<'a> {
    pub idents: Vec<&'a str>, // pattern identifiers, `$` for anonymous
    pub queries: Vec<Q>,      // per pattern
    pub rules: &'a HashMap<String, Rc<Q>>, // earlier rules in the same source
    pub bound: Vec<(String, Option<String>)>, // loop / with variables, see values::Scope
    pub cur: Option<usize>,   // pattern bound to `$` inside for..of
    pub limits: Limits,
    pub budget: Budget,
    pub fallbacks: Vec<String>, // explain: what went to "everything"
    pub facts: &'a Facts,       // each one the condition asks for is added
    pub known: bool,            // they are taken to be false, not unknown
}

impl RuleCtx<'_> {
    /// Resolve `$a`, `#a`, `@a`, `!a` (or the bare sigil inside for..of).
    fn pat(&mut self, name: &str) -> Result<Q> {
        let id = &name[1..];
        if id.is_empty() {
            return match self.cur {
                Some(i) => self.budget.copy(&self.queries[i]),
                None => Ok(Q::All),
            };
        }
        match self.idents.iter().position(|x| &x[1..] == id) {
            Some(i) => self.budget.copy(&self.queries[i]),
            None => Ok(Q::All),
        }
    }

    fn set_members(&self, set: &ast::PatternSet) -> Vec<usize> {
        match set {
            ast::PatternSet::Them { .. } => (0..self.idents.len()).collect(),
            ast::PatternSet::Set(items) => (0..self.idents.len())
                .filter(|i| {
                    items.iter().any(|it| {
                        if it.wildcard {
                            self.idents[*i].starts_with(it.identifier)
                        } else {
                            self.idents[*i] == it.identifier
                        }
                    })
                })
                .collect(),
        }
    }

    /// Number of members that must hold, or None for "no lower bound".
    fn quant(&self, q: &ast::Quantifier, n: usize) -> Option<i64> {
        match q {
            ast::Quantifier::Any { .. } => Some(1),
            ast::Quantifier::All { .. } => Some(n as i64),
            ast::Quantifier::None { .. } => None,
            ast::Quantifier::Expr(Expr::LiteralInteger(l)) if l.value >= 1 => Some(l.value),
            // YARA-X: count >= ceil(n * p / 100)
            ast::Quantifier::Percentage(Expr::LiteralInteger(l))
                if l.value >= 1 && l.value <= 100 =>
            {
                Some((n as i64 * l.value + 99) / 100)
            }
            _ => None,
        }
    }

    /// Patterns whose absence makes `e` undefined (and so every comparison
    /// around it false): `@a`, `!a` reached through arithmetic or the
    /// built-in integer readers.
    fn strict(&mut self, e: &Expr, out: &mut Vec<Q>) -> Result<()> {
        match e {
            Expr::PatternOffset(p) | Expr::PatternLength(p) => {
                let q = self.pat(p.identifier.name)?;
                out.push(q);
                if let Some(i) = &p.index {
                    self.strict(i, out)?;
                }
            }
            Expr::Minus(u) | Expr::BitwiseNot(u) => self.strict(&u.operand, out)?,
            Expr::Add(n) | Expr::Sub(n) | Expr::Mul(n) | Expr::Div(n) | Expr::Mod(n) => {
                for o in n.operands() {
                    self.strict(o, out)?;
                }
            }
            Expr::Shl(b)
            | Expr::Shr(b)
            | Expr::BitwiseAnd(b)
            | Expr::BitwiseOr(b)
            | Expr::BitwiseXor(b) => {
                self.strict(&b.lhs, out)?;
                self.strict(&b.rhs, out)?;
            }
            Expr::FuncCall(f) if f.object.is_none() && is_int_reader(f.identifier.name) => {
                for a in &f.args {
                    self.strict(a, out)?;
                }
            }
            // Undefined when the file has no such section.
            Expr::FuncCall(f) if f.identifier.name == "section_index" => {
                out.extend(self.value(e)?);
            }
            _ => {}
        }
        Ok(())
    }

    fn anchor(&mut self, a: &Option<ast::MatchAnchor>, out: &mut Vec<Q>) -> Result<()> {
        match a {
            Some(ast::MatchAnchor::At(at)) => self.strict(&at.expr, out)?,
            Some(ast::MatchAnchor::In(r)) => {
                self.strict(&r.range.lower_bound, out)?;
                self.strict(&r.range.upper_bound, out)?;
            }
            None => {}
        }
        Ok(())
    }

    /// `count OP other` implies the pattern, or the import, is present when
    /// `other` is known to be >= `need` (0 for strict comparisons, 1 otherwise).
    fn count_cmp(&mut self, count: &Expr, other: &Expr, need: i64) -> Result<Option<Q>> {
        match count {
            Expr::PatternCount(c) if lower_bound(other) >= need => {
                Ok(Some(self.pat(c.identifier.name)?))
            }
            Expr::FuncCall(f) if f.identifier.name == "imports" && lower_bound(other) >= need => {
                self.value(count)
            }
            _ => Ok(None),
        }
    }

    /// What `e` needs of the file for the module value or number it is about.
    fn value(&mut self, e: &Expr) -> Result<Option<Q>> {
        let mut v = vec![];
        for part in values::find(e, &self.bound).into_iter().flatten() {
            v.push(lower(&part, &self.limits, &mut self.budget)?);
        }
        let q = Q::and(v);
        Ok((!q.is_all()).then_some(q))
    }

    fn fallback(&mut self, what: &str) -> Result<Q> {
        if !self.fallbacks.iter().any(|reason| reason == what) {
            self.fallbacks.push(what.to_string());
        }
        Ok(Q::All)
    }

    pub fn must(&mut self, e: &Expr) -> Result<Q> {
        self.budget.charge(1)?;
        if let Some(fact) = values::fact(e, &self.bound) {
            self.facts.borrow_mut().insert(fact);
            if self.known {
                return Ok(Q::Never);
            }
        }
        // No wildcard arm on purpose: a parser upgrade that adds a condition
        // form must fail the build here until someone gives it a rule.
        Ok(match e {
            Expr::And(n) => Q::and(n.operands().map(|o| self.must(o)).collect::<Result<_>>()?),
            Expr::Or(n) => Q::or(n.operands().map(|o| self.must(o)).collect::<Result<_>>()?),
            Expr::PatternMatch(p) => {
                let mut v = vec![self.pat(p.identifier.name)?];
                self.anchor(&p.anchor, &mut v)?;
                Q::and(v)
            }
            // integers in boolean context: true implies non-zero / defined
            Expr::PatternCount(c) => self.pat(c.identifier.name)?,
            // Also arithmetic in boolean position (`pe.characteristics & pe.DLL`,
            // `@a + 1`): true needs a defined value, so every offset or
            // length it is computed from needs its pattern.
            Expr::PatternOffset(_)
            | Expr::PatternLength(_)
            | Expr::Minus(_)
            | Expr::BitwiseNot(_)
            | Expr::Add(_)
            | Expr::Sub(_)
            | Expr::Mul(_)
            | Expr::Div(_)
            | Expr::Mod(_)
            | Expr::Shl(_)
            | Expr::Shr(_)
            | Expr::BitwiseAnd(_)
            | Expr::BitwiseOr(_)
            | Expr::BitwiseXor(_) => {
                let mut v = vec![];
                self.strict(e, &mut v)?;
                if v.is_empty() {
                    return self.fallback("no string requirement");
                }
                Q::and(v)
            }
            Expr::Eq(b) | Expr::Ne(b) | Expr::Lt(b) | Expr::Gt(b) | Expr::Le(b) | Expr::Ge(b) => {
                let mut v = vec![];
                self.strict(&b.lhs, &mut v)?;
                self.strict(&b.rhs, &mut v)?;
                let c = match e {
                    Expr::Gt(_) => self.count_cmp(&b.lhs, &b.rhs, 0)?,
                    Expr::Ge(_) => self.count_cmp(&b.lhs, &b.rhs, 1)?,
                    Expr::Lt(_) => self.count_cmp(&b.rhs, &b.lhs, 0)?,
                    Expr::Le(_) => self.count_cmp(&b.rhs, &b.lhs, 1)?,
                    Expr::Eq(_) => {
                        match self.count_cmp(&b.lhs, &b.rhs, if mutate("eq0") { 0 } else { 1 })? {
                            Some(q) => Some(q),
                            None => self.count_cmp(&b.rhs, &b.lhs, 1)?,
                        }
                    }
                    _ => None,
                };
                v.extend(c);
                v.extend(self.value(e)?);
                if v.is_empty() {
                    return self.fallback("comparison");
                }
                Q::and(v)
            }
            Expr::Of(of) => {
                let members: Vec<Q> = match &of.items {
                    ast::OfItems::PatternSet(set) => {
                        let idx = self.set_members(set);
                        idx.iter()
                            .map(|i| self.budget.copy(&self.queries[*i]))
                            .collect::<Result<_>>()?
                    }
                    ast::OfItems::BoolExprTuple(v) => {
                        v.iter().map(|x| self.must(x)).collect::<Result<_>>()?
                    }
                };
                let mut v = vec![];
                match self.quant(&of.quantifier, members.len()) {
                    Some(k) => v.push(Q::min(k, members)),
                    None => return self.fallback("of: quantifier without lower bound"),
                }
                self.anchor(&of.anchor, &mut v)?;
                Q::and(v)
            }
            Expr::ForOf(f) => {
                let idx = self.set_members(&f.pattern_set);
                let Some(k) = self.quant(&f.quantifier, idx.len()) else {
                    return self.fallback("for..of: quantifier without lower bound");
                };
                let saved = self.cur;
                let mut members = Vec::new();
                for i in idx {
                    self.cur = Some(i);
                    members.push(self.must(&f.body)?);
                }
                self.cur = saved;
                Q::min(k, members)
            }
            Expr::ForIn(f) => {
                // Only "at least one iteration is true" is used.
                match &f.quantifier {
                    ast::Quantifier::Any { .. } => {}
                    ast::Quantifier::Expr(Expr::LiteralInteger(l)) if l.value >= 1 => {}
                    _ => return self.fallback("for..in: quantifier without lower bound"),
                }
                let n = self.bound.len();
                let over = match &f.iterable {
                    ast::Iterable::Expr(e) => values::path(e, &self.bound),
                    _ => None,
                };
                for (i, v) in f.variables.iter().enumerate() {
                    // Of a map's key and value, the value.
                    let path = over.clone().filter(|_| i + 1 == f.variables.len());
                    self.bound.push((v.name.to_string(), path));
                }
                let q = self.must(&f.body)?;
                self.bound.truncate(n);
                q
            }
            Expr::With(w) => {
                let n = self.bound.len();
                for d in &w.declarations {
                    let path = values::path(&d.expression, &self.bound);
                    self.bound.push((d.identifier.name.to_string(), path));
                }
                let q = self.must(&w.body)?;
                self.bound.truncate(n);
                q
            }
            Expr::Ident(id) => {
                if self.bound.iter().any(|(b, _)| b == id.name) {
                    return Ok(Q::All);
                }
                match self.rules.get(id.name) {
                    Some(q) => self.budget.copy(q)?,
                    None => self.fallback("identifier")?,
                }
            }
            Expr::Not(u) => {
                // Deliberate bug for mutation testing of the harness only.
                if mutate("not") {
                    return self.must(&u.operand);
                }
                self.fallback("not")?
            }
            Expr::FuncCall(_)
            | Expr::Contains(_)
            | Expr::IContains(_)
            | Expr::StartsWith(_)
            | Expr::IStartsWith(_)
            | Expr::EndsWith(_)
            | Expr::IEndsWith(_)
            | Expr::IEquals(_) => match self.value(e)? {
                Some(q) => q,
                None => self.fallback("no string requirement")?,
            },
            Expr::True { .. } => Q::All,
            Expr::False { .. }
            | Expr::Filesize { .. }
            | Expr::Entrypoint { .. }
            | Expr::Defined(_)
            | Expr::Lookup(_)
            | Expr::FieldAccess(_)
            | Expr::LiteralString(_)
            | Expr::LiteralInteger(_)
            | Expr::LiteralFloat(_)
            | Expr::Regexp(_)
            | Expr::Matches(_) => self.fallback("no string requirement")?,
        })
    }
}

/// Collect required filesize comparisons by following only `and` operands.
pub fn size_bounds(e: &Expr, out: &mut Vec<Q>) {
    let (cmp, ops): (_, &[SizeOp]) = match e {
        Expr::And(n) => return n.operands().for_each(|o| size_bounds(o, out)),
        // Deliberate bug for mutation testing of the harness only.
        Expr::Or(n) if mutate("size") => return n.operands().for_each(|o| size_bounds(o, out)),
        Expr::Lt(b) => (b, &[SizeOp::Lt]),
        Expr::Le(b) => (b, &[SizeOp::Le]),
        Expr::Gt(b) => (b, &[SizeOp::Gt]),
        Expr::Ge(b) => (b, &[SizeOp::Ge]),
        Expr::Eq(b) => (b, &[SizeOp::Ge, SizeOp::Le]),
        _ => return,
    };
    if let (Expr::Filesize { .. }, Expr::LiteralInteger(l)) = (&cmp.lhs, &cmp.rhs) {
        if let Ok(n) = u64::try_from(l.value) {
            out.extend(ops.iter().map(|&op| Q::Size { op, n }));
        }
    }
}

fn is_int_reader(name: &str) -> bool {
    !name.starts_with("float") && reader_width(name).is_some()
}

/// A provable lower bound of an integer expression (i64::MIN = unknown).
/// Pattern counts are never negative and never undefined.
fn lower_bound(e: &Expr) -> i64 {
    match e {
        Expr::LiteralInteger(l) => l.value,
        Expr::PatternCount(_) => 0,
        Expr::Add(n) => {
            let mut s: i64 = 0;
            for o in n.operands() {
                let b = lower_bound(o);
                if !(-(1 << 40)..=(1 << 40)).contains(&b) {
                    return i64::MIN;
                }
                let Some(sum) = s.checked_add(b) else {
                    return i64::MIN;
                };
                s = sum;
            }
            s
        }
        _ => i64::MIN,
    }
}
