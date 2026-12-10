//! Query for a regex the translator cannot lower, from the atoms YARA-X
//! extracts for it.
//!
//! The scanner only verifies a pattern where one of its atoms occurs, so every
//! match contains at least one atom: an OR over all of them is a necessary
//! condition, and it follows what the scanner really does. One short atom
//! makes the OR as weak as that atom, so the pattern then stays unconstrained.
use crate::{
    ir::{MIN_LIT, Q},
    lower::Budget,
    mutate, Options, Result,
};
use yara_x_parser::ast::{Pattern, WithSpan};

/// The atoms of one pattern, given as the text of the rule it is in. The
/// pattern is compiled alone, in a rule of its own, so that imports, other
/// rules and the other patterns cannot get in the way.
pub(crate) fn of(pattern: &str, relaxed: bool) -> Option<Vec<Vec<u8>>> {
    let mut compiler = yara_x::Compiler::new();
    compiler.relaxed_re_syntax(relaxed);
    compiler
        .add_source(format!("rule r {{ strings: {pattern} condition: any of them }}").as_str())
        .ok()?;
    let rules = compiler.build();
    let rule = rules.iter().next()?;
    let atoms = rule.patterns().include_private(true).next()?.atoms();
    Some(atoms.map(|a| a.to_vec()).collect())
}

pub(crate) fn query(
    p: &Pattern,
    source: &[u8],
    opts: &Options,
    budget: &mut Budget,
) -> Result<Option<Q>> {
    let Ok(text) = std::str::from_utf8(&source[p.span().range()]) else {
        return Ok(None);
    };
    let Some(mut atoms) = of(text, opts.relaxed_re) else {
        return Ok(None);
    };
    // The mutation is the deliberate bug "atoms ignored for one variant".
    if mutate("atoms") && atoms.len() > 1 {
        atoms.pop();
    }
    if atoms.is_empty() || atoms.iter().any(|a| a.len() < MIN_LIT) {
        return Ok(None);
    }
    budget.charge(atoms.iter().map(|a| 1 + a.len()).sum())?;
    Ok(Some(Q::or(atoms.into_iter().map(Q::lit).collect())))
}

#[cfg(test)]
mod tests {
    use super::of;

    fn atoms(pattern: &str) -> Vec<String> {
        let mut v = of(pattern, false).expect("atoms() is gone or the pattern no longer compiles");
        v.sort();
        v.iter().map(|a| a.escape_ascii().to_string()).collect()
    }

    // The guard for the YARA-X pin: these are the atoms 1.25.0 extracts. A
    // new release that extracts others needs a look at what changed here.
    #[test]
    fn atoms_of_fixed_patterns() {
        let digits =
            |prefix: &str| -> Vec<String> { (0..10).map(|d| format!("{prefix}{d}")).collect() };
        assert_eq!(atoms("$a = /abc[0-9]+xyz/"), digits("abc"));
        assert_eq!(atoms("$a = /abc[0-9]+xyz/ ascii"), digits("abc"));
        assert_eq!(
            atoms("$a = /abc[0-9]+xyz/ wide"),
            digits("a\\x00b\\x00c\\x00")
                .iter()
                .map(|a| format!("{a}\\x00"))
                .collect::<Vec<_>>()
        );
        assert_eq!(atoms("$a = /x(foo|bar)z/"), ["xbar", "xfoo"]);
        // The scanner's literal path ignores the inline flag.
        assert_eq!(atoms("$a = /(?-i:ABCDEF)/i").len(), 16);
        assert!(atoms("$a = /(?-i:ABCDEF)/i").contains(&"abcd".to_string()));
        // A dot leaves atoms too short for ursadb.
        assert!(of("$a = /a.*b/", false)
            .unwrap()
            .iter()
            .all(|a| a.len() == 2));
    }
}
