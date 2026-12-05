//! Turns YARA rules into ursadb queries, using YARA-X's own parser.
//!
//! The one rule everything here follows: a query may select files the rule
//! does not match, but never drop a file it does match. Whatever has no
//! explicit, sound translation becomes "every file" (`{}`), per rule.
//!
//! The parser and regex-syntax versions are pinned to the YARA-X release
//! mquery scans with. Bump them together.
mod cond;
mod explain;
mod ir;
mod lower;
mod pattern;
mod rules;

pub use lower::Limits;
pub use rules::translate;

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub relaxed_re: bool,
    pub limits: Limits,
    pub explain: bool,
    /// Emit ursadb's `filesize` leaf. Turn off for an ursadb without it.
    pub filesize: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            relaxed_re: false,
            limits: Limits::default(),
            explain: false,
            filesize: true,
        }
    }
}

type Result<T> = std::result::Result<T, &'static str>;

// Only debug builds of the mutation harness read the switch.
fn mutate(_name: &str) -> bool {
    #[cfg(all(feature = "mutate", debug_assertions))]
    {
        std::env::var("YX2URSA_MUTATE").is_ok_and(|v| v.split(',').any(|x| x == _name))
    }
    #[cfg(not(all(feature = "mutate", debug_assertions)))]
    false
}
