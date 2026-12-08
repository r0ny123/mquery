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
    pub fn has(&self, b: u8) -> bool {
        self.0[(b >> 6) as usize] >> (b & 63) & 1 == 1
    }
    pub fn len(&self) -> usize {
        self.0.iter().map(|w| w.count_ones() as usize).sum()
    }
    pub fn values(&self) -> Vec<u8> {
        (0..=255u8).filter(|b| self.has(*b)).collect()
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

/// Query IR. `All` is "every file" (the conservative fallback).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Q {
    All,
    Lit(Vec<u8>),
    Size { op: SizeOp, n: u64 },
    And(Vec<Q>),
    Or(Vec<Q>),
    Min(usize, Vec<Q>),
    Near(usize, Box<Q>), // (span, q), see Q::near
}

pub const MIN_LIT: usize = 3; // shortest literal ursadb can use (gram3)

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
        for q in v {
            match q {
                Q::All => return Q::All,
                Q::Or(inner) => out.extend(inner),
                q => out.push(q),
            }
        }
        let mut seen = BTreeSet::new();
        out.retain(|q| seen.insert(q.clone()));
        match out.len() {
            // An empty OR can only come from an empty alternative list; treat
            // it as unknown.
            0 => Q::All,
            1 => out.pop().unwrap(),
            _ => Q::Or(out),
        }
    }

    /// At least `k` of `v`. Members equal to All always count as satisfied.
    pub fn min(k: i64, v: Vec<Q>) -> Q {
        let all = v.iter().filter(|q| **q == Q::All).count() as i64;
        let rest: Vec<Q> = v.into_iter().filter(|q| *q != Q::All).collect();
        let k = k - all;
        if k <= 0 {
            return Q::All;
        }
        let k = k as usize;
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
        match self {
            Q::All => "{}".to_string(),
            Q::Lit(b) => {
                let mut s = String::with_capacity(b.len() * 2 + 2);
                s.push('{');
                for x in b {
                    s.push_str(&format!("{:02x}", x));
                }
                s.push('}');
                s
            }
            // ursadb operators have equal precedence and group to the right.
            // Every And/Or/Min below is bracketed, so the bound is always an
            // operand of a bracketed chain of one operator.
            Q::Size { op, n } => {
                let op = match op {
                    SizeOp::Lt => "<",
                    SizeOp::Le => "<=",
                    SizeOp::Gt => ">",
                    SizeOp::Ge => ">=",
                };
                format!("filesize {op} {n}")
            }
            Q::And(v) => format!(
                "({})",
                v.iter().map(|q| q.render()).collect::<Vec<_>>().join(" & ")
            ),
            Q::Or(v) => format!(
                "({})",
                v.iter().map(|q| q.render()).collect::<Vec<_>>().join(" | ")
            ),
            Q::Min(k, v) => format!(
                "(min {} of ({}))",
                k,
                v.iter().map(|q| q.render()).collect::<Vec<_>>().join(", ")
            ),
            // The text query has no locality: the whole file stands in for
            // the stretch, which selects a superset.
            Q::Near(_, q) => q.render(),
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        use serde_json::json;
        match self {
            Q::All => json!("all"),
            Q::Lit(b) => json!({"lit": b.iter().map(|x| format!("{:02x}", x)).collect::<String>()}),
            Q::Size { op, n } => match op {
                SizeOp::Lt => json!({"filesize_lt": n}),
                SizeOp::Le => json!({"filesize_le": n}),
                // The range endpoints are inclusive. YARA literals are i64.
                SizeOp::Gt => json!({"size": [[n + 1, u64::MAX]]}),
                SizeOp::Ge => json!({"size": [[n, u64::MAX]]}),
            },
            Q::And(v) => json!({"and": v.iter().map(|q| q.to_json()).collect::<Vec<_>>()}),
            Q::Or(v) => json!({"or": v.iter().map(|q| q.to_json()).collect::<Vec<_>>()}),
            Q::Min(k, v) => {
                json!({"min": k, "of": v.iter().map(|q| q.to_json()).collect::<Vec<_>>()})
            }
            Q::Near(span, q) => json!({"near": q.to_json(), "span": span}),
        }
    }

    // Rule references can build trees much deeper than any one parsed condition.
    pub fn depth(&self) -> usize {
        match self {
            Q::All | Q::Lit(_) | Q::Size { .. } => 1,
            Q::And(v) | Q::Or(v) | Q::Min(_, v) => 1 + v.iter().map(Q::depth).max().unwrap_or(0),
            Q::Near(_, q) => 1 + q.depth(),
        }
    }

    pub fn cost(&self) -> usize {
        match self {
            Q::All => 1,
            Q::Size { .. } => 9,
            Q::Lit(b) => 1 + b.len(),
            Q::And(v) | Q::Or(v) | Q::Min(_, v) => 1 + v.iter().map(Q::cost).sum::<usize>(),
            Q::Near(_, q) => 1 + q.cost(),
        }
    }

    pub fn n_lits(&self) -> usize {
        match self {
            Q::All | Q::Size { .. } => 0,
            Q::Lit(_) => 1,
            Q::And(v) | Q::Or(v) | Q::Min(_, v) => v.iter().map(|q| q.n_lits()).sum(),
            Q::Near(_, q) => q.n_lits(),
        }
    }
}
