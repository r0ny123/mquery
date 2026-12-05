use crate::ir::{BSet, Elem, Pat, MIN_LIT, Q};
use crate::Result;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_alt: usize,
    pub max_set: usize,
    pub max_exp: usize,
    pub window: usize,
    pub stride: usize,
    /// Cumulative nodes and byte positions materialised while expanding one rule.
    pub max_rule_size: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_alt: 16,
            max_set: 16,
            max_exp: 16,
            window: 4,
            stride: 2,
            max_rule_size: 256 * 1024,
        }
    }
}

pub(crate) struct Budget(pub usize);

impl Budget {
    pub fn charge(&mut self, n: usize) -> Result<()> {
        self.0 = self.0.checked_sub(n).ok_or("rule size budget exceeded")?;
        Ok(())
    }

    pub fn copy(&mut self, q: &Q) -> Result<Q> {
        self.charge(q.cost())?;
        Ok(q.clone())
    }
}

fn width(p: &Pat, limit: usize) -> Option<usize> {
    let n = match p {
        Pat::Seq(_) => 1,
        Pat::Alt(v) => v.iter().try_fold(0usize, |n, p| {
            n.checked_add(width(p, limit)?).filter(|v| *v <= limit)
        })?,
        Pat::Cat(v) => v.iter().try_fold(1usize, |n, p| {
            n.checked_mul(width(p, limit)?).filter(|v| *v <= limit)
        })?,
    };
    (n <= limit).then_some(n)
}

type Sequences = Vec<Vec<Elem>>;

fn cross(a: Sequences, b: Sequences, budget: &mut Budget) -> Result<Sequences> {
    let mut out = Vec::new();
    for x in &a {
        for y in &b {
            budget.charge(1 + x.len() + y.len())?;
            let mut seq = Vec::with_capacity(x.len() + y.len());
            seq.extend_from_slice(x);
            seq.extend_from_slice(y);
            out.push(seq);
        }
    }
    Ok(out)
}

fn expand(p: &Pat, budget: &mut Budget) -> Result<Sequences> {
    match p {
        Pat::Seq(s) => {
            budget.charge(1 + s.len())?;
            Ok(vec![s.clone()])
        }
        Pat::Alt(v) => {
            let mut out = Vec::new();
            for p in v {
                out.extend(expand(p, budget)?);
            }
            Ok(out)
        }
        Pat::Cat(v) => {
            let mut group = vec![vec![]];
            for p in v {
                group = cross(group, expand(p, budget)?, budget)?;
            }
            Ok(group)
        }
    }
}

fn lower_group(group: Sequences, lim: &Limits, budget: &mut Budget) -> Result<Q> {
    Ok(Q::or(
        group
            .iter()
            .map(|seq| lower_seq(seq, lim, budget))
            .collect::<Result<_>>()?,
    ))
}

pub fn lower(p: &Pat, lim: &Limits, budget: &mut Budget) -> Result<Q> {
    match p {
        Pat::Seq(s) => lower_seq(s, lim, budget),
        _ if width(p, lim.max_alt).is_some() => lower_group(expand(p, budget)?, lim, budget),
        Pat::Alt(v) => Ok(Q::or(
            v.iter()
                .map(|p| lower(p, lim, budget))
                .collect::<Result<_>>()?,
        )),
        Pat::Cat(v) => {
            let mut parts = Vec::new();
            let mut group = vec![vec![]];
            for p in v {
                let n = width(p, lim.max_alt);
                if n.is_none_or(|n| group.len().saturating_mul(n) > lim.max_alt) {
                    parts.push(lower_group(group, lim, budget)?);
                    group = vec![vec![]];
                }
                if n.is_some() {
                    group = cross(group, expand(p, budget)?, budget)?;
                } else {
                    parts.push(lower(p, lim, budget)?);
                }
            }
            parts.push(lower_group(group, lim, budget)?);
            Ok(Q::and(parts))
        }
    }
}

fn combinations(run: &[BSet], cap: usize) -> Option<usize> {
    run.iter()
        .try_fold(1usize, |n, s| n.checked_mul(s.len()).filter(|n| *n <= cap))
}

fn literals(run: &[BSet], count: usize, budget: &mut Budget) -> Result<Q> {
    budget.charge(count.saturating_mul(1 + run.len()))?;
    let values: Vec<_> = run.iter().map(BSet::values).collect();
    let mut out = Vec::with_capacity(count);
    for mut index in 0..count {
        let mut literal = vec![0; run.len()];
        for (b, set) in literal.iter_mut().zip(&values).rev() {
            *b = set[index % set.len()];
            index /= set.len();
        }
        out.push(Q::lit(literal));
    }
    Ok(Q::or(out))
}

fn lower_seq(seq: &[Elem], lim: &Limits, budget: &mut Budget) -> Result<Q> {
    let mut parts = Vec::new();
    let mut run = Vec::new();
    for e in seq.iter().chain(std::iter::once(&Elem::Gap)) {
        match e {
            Elem::Set(s) if (1..=lim.max_set).contains(&s.len()) => run.push(*s),
            _ => {
                if run.len() >= MIN_LIT {
                    parts.push(lower_run(&run, lim, budget)?);
                }
                run.clear();
            }
        }
    }
    Ok(Q::and(parts))
}

fn lower_run(run: &[BSet], lim: &Limits, budget: &mut Budget) -> Result<Q> {
    if let Some(n) = combinations(run, lim.max_exp) {
        return literals(run, n, budget);
    }
    let mut parts = Vec::new();
    for known in run.split(|s| s.len() != 1).filter(|s| s.len() >= MIN_LIT) {
        parts.push(literals(known, 1, budget)?);
    }
    let w = lim.window;
    if (MIN_LIT..=run.len()).contains(&w) {
        let last = run.len() - w;
        let starts = (0..last)
            .step_by(lim.stride.max(1))
            .chain(std::iter::once(last));
        for i in starts {
            let window = &run[i..i + w];
            if window.iter().all(|s| s.len() == 1) {
                continue; // covered by the known sub-runs above
            }
            if let Some(n) = combinations(window, lim.max_exp) {
                parts.push(literals(window, n, budget)?);
                continue;
            }
            // Too wide as a whole: the shortest literal ursadb can use may
            // still fit on either side of it.
            if w > MIN_LIT {
                for small in [&window[..MIN_LIT], &window[w - MIN_LIT..]] {
                    if small.iter().any(|s| s.len() > 1) {
                        if let Some(n) = combinations(small, lim.max_exp) {
                            parts.push(literals(small, n, budget)?);
                        }
                    }
                }
            }
        }
    }
    Ok(Q::and(parts))
}
