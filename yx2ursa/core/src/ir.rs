//! Query IR and pattern IR for the YARA-X -> ursadb translator.
use std::collections::BTreeSet;

/// 256-bit byte set.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BSet([u64; 4]);

impl BSet {
    pub fn empty() -> Self {
        BSet([0; 4])
    }
    pub fn one(b: u8) -> Self {
        let mut s = Self::empty();
        s.add(b);
        s
    }
    pub fn add(&mut self, b: u8) {
        self.0[(b >> 6) as usize] |= 1u64 << (b & 63);
    }
    pub fn len(&self) -> usize {
        self.0.iter().map(|w| w.count_ones() as usize).sum()
    }
    pub fn values(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len());
        for (high, word) in (0u8..).zip(self.0) {
            let mut rest = word;
            while rest != 0 {
                out.push(high << 6 | rest.trailing_zeros() as u8);
                rest &= rest - 1;
            }
        }
        out
    }
}

/// One position of a pattern: a byte out of a set, or a gap of unknown
/// length and content (jumps, repetitions, large classes, anything unknown).
#[derive(Clone, Debug, PartialEq)]
pub enum Elem {
    Set(BSet),
    Gap,
}

/// Pattern IR. The language of a pattern is over-approximated by:
/// Seq = concatenation of elements, Cat = concatenation, Alt = union.
#[derive(Clone, Debug)]
pub enum Pat {
    Seq(Vec<Elem>),
    Alt(Vec<Pat>),
    Cat(Vec<Pat>),
}

impl Pat {
    pub fn gap() -> Pat {
        Pat::Seq(vec![Elem::Gap])
    }
    pub fn bytes(b: &[u8]) -> Pat {
        Pat::Seq(b.iter().map(|x| Elem::Set(BSet::one(*x))).collect())
    }

    /// Longest string of the language, None when it has a gap.
    pub fn max_len(&self) -> Option<usize> {
        match self {
            Pat::Seq(s) => (!s.contains(&Elem::Gap)).then_some(s.len()),
            Pat::Alt(v) => v.iter().try_fold(0, |m, p| Some(m.max(p.max_len()?))),
            Pat::Cat(v) => v
                .iter()
                .try_fold(0usize, |m, p| m.checked_add(p.max_len()?)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SizeOp {
    Lt,
    Le,
    Gt,
    Ge,
}

/// Query IR. `All` is "every file" (the conservative fallback). `Never`, "no
/// file", is only there while facts are taken to be false (RuleCtx::known).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Q {
    All,
    Never,
    Lit(Vec<u8>),
    Size { op: SizeOp, n: u64 },
    And(Vec<Q>),
    Or(Vec<Q>),
    Min(usize, Vec<Q>),
    Near(usize, Box<Q>), // (span, q), see Q::near
}

pub const MIN_LIT: usize = 3; // shortest literal ursadb can use (gram3)

// Not format!: a file of 400 rules has 700,000 of these bytes.
fn push_hex(to: &mut String, bytes: &[u8]) {
    for nibble in bytes.iter().flat_map(|b| [b >> 4, b & 15]) {
        to.push(char::from(b"0123456789abcdef"[usize::from(nibble)]));
    }
}

impl Q {
    pub fn lit(b: Vec<u8>) -> Q {
        if b.len() < MIN_LIT {
            Q::All
        } else {
            Q::Lit(b)
        }
    }

    pub fn and(v: Vec<Q>) -> Q {
        let mut out: Vec<Q> = Vec::new();
        for q in v {
            match q {
                Q::All => {}
                Q::Never => return Q::Never,
                Q::And(inner) => out.extend(inner),
                q => out.push(q),
            }
        }
        let mut seen = BTreeSet::new();
        out.retain(|q| seen.insert(q.clone()));
        match out.len() {
            0 => Q::All,
            1 => out.pop().unwrap(),
            _ => Q::And(out),
        }
    }

    pub fn or(v: Vec<Q>) -> Q {
        let mut out: Vec<Q> = Vec::new();
        let mut empty = Q::All;
        for q in v {
            match q {
                Q::All => return Q::All,
                Q::Never => empty = Q::Never,
                Q::Or(inner) => out.extend(inner),
                q => out.push(q),
            }
        }
        let mut seen = BTreeSet::new();
        out.retain(|q| seen.insert(q.clone()));
        match out.len() {
            // Without a Never, an empty OR can only come from an empty
            // alternative list; treat it as unknown.
            0 => empty,
            1 => out.pop().unwrap(),
            _ => Q::Or(out),
        }
    }

    /// At least `k` of `v`. Members equal to All always count as satisfied.
    pub fn min(k: i64, v: Vec<Q>) -> Q {
        let all = v.iter().filter(|q| **q == Q::All).count() as i64;
        let mut rest: Vec<Q> = v.into_iter().filter(|q| *q != Q::All).collect();
        let k = k - all;
        if k <= 0 {
            return Q::All;
        }
        let k = k as usize;
        // As many have to hold as before, of fewer.
        let could = rest.len();
        rest.retain(|q| *q != Q::Never);
        if rest.len() < could && k > rest.len() {
            return Q::Never;
        }
        if k >= rest.len() {
            return Q::and(rest);
        } // k > len is unsatisfiable; AND is a superset
        if k == 1 {
            return Q::or(rest);
        }
        Q::Min(k, rest)
    }

    /// Every string `q` is built from must lie in one stretch of at most
    /// `span` bytes of any file that satisfies it. An index that can't
    /// check that answers `q` alone.
    pub fn near(span: usize, q: Q) -> Q {
        if q.is_all() {
            Q::All
        } else {
            Q::Near(span, Box::new(q))
        }
    }

    pub fn is_all(&self) -> bool {
        *self == Q::All
    }

    /// ursadb query text. Always fully parenthesised: the ursadb grammar is
    /// right-recursive with no operator precedence.
    pub fn render(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        let mut list = |start: &str, v: &[Q], sep: &str, end: &str| {
            for (i, q) in v.iter().enumerate() {
                out.push_str(if i == 0 { start } else { sep });
                q.write(out);
            }
            out.push_str(end);
        };
        match self {
            // ursadb operators have equal precedence and group to the right.
            // Every And/Or/Min is bracketed, so a bound is always an operand
            // of a bracketed chain of one operator.
            Q::And(v) => list("(", v, " & ", ")"),
            Q::Or(v) => list("(", v, " | ", ")"),
            Q::Min(k, v) => list(&format!("(min {k} of ("), v, ", ", "))"),
            // A Never is never part of an answer.
            Q::All | Q::Never => out.push_str("{}"),
            Q::Lit(b) => {
                out.push('{');
                push_hex(out, b);
                out.push('}');
            }
            Q::Size { op, n } => {
                let op = match op {
                    SizeOp::Lt => "<",
                    SizeOp::Le => "<=",
                    SizeOp::Gt => ">",
                    SizeOp::Ge => ">=",
                };
                out.push_str(&format!("filesize {op} {n}"));
            }
            // The text query has no locality: the whole file stands in for
            // the stretch, which selects a superset.
            Q::Near(_, q) => q.write(out),
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        use serde_json::{json, Value};
        // json! copies the values it is given, once more at each level.
        let list = |v: &[Q]| Value::Array(v.iter().map(Q::to_json).collect());
        let node =
            |key: &str, value| Value::Object([(key.to_string(), value)].into_iter().collect());
        match self {
            Q::All | Q::Never => json!("all"),
            Q::Lit(b) => {
                let mut s = String::with_capacity(b.len() * 2);
                push_hex(&mut s, b);
                node("lit", Value::String(s))
            }
            Q::Size { op, n } => match op {
                SizeOp::Lt => json!({"filesize_lt": n}),
                SizeOp::Le => json!({"filesize_le": n}),
                // The range endpoints are inclusive. YARA literals are i64.
                SizeOp::Gt => json!({"size": [[n + 1, u64::MAX]]}),
                SizeOp::Ge => json!({"size": [[n, u64::MAX]]}),
            },
            Q::And(v) => node("and", list(v)),
            Q::Or(v) => node("or", list(v)),
            Q::Min(k, v) => {
                let mut min = node("of", list(v));
                min["min"] = json!(k);
                min
            }
            Q::Near(span, q) => {
                let mut near = node("near", q.to_json());
                near["span"] = json!(span);
                near
            }
        }
    }

    // Rule references can build trees much deeper than any one parsed condition.
    pub fn depth(&self) -> usize {
        match self {
            Q::All | Q::Never | Q::Lit(_) | Q::Size { .. } => 1,
            Q::And(v) | Q::Or(v) | Q::Min(_, v) => 1 + v.iter().map(Q::depth).max().unwrap_or(0),
            Q::Near(_, q) => 1 + q.depth(),
        }
    }

    pub fn cost(&self) -> usize {
        match self {
            Q::All | Q::Never => 1,
            Q::Size { .. } => 9,
            Q::Lit(b) => 1 + b.len(),
            Q::And(v) | Q::Or(v) | Q::Min(_, v) => 1 + v.iter().map(Q::cost).sum::<usize>(),
            Q::Near(_, q) => 1 + q.cost(),
        }
    }

    pub fn n_lits(&self) -> usize {
        match self {
            Q::All | Q::Never | Q::Size { .. } => 0,
            Q::Lit(_) => 1,
            Q::And(v) | Q::Or(v) | Q::Min(_, v) => v.iter().map(|q| q.n_lits()).sum(),
            Q::Near(_, q) => q.n_lits(),
        }
    }
}
