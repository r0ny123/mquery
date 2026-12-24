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
mod meta;
mod pattern;
mod rules;
mod values;

pub use lower::Limits;
pub use meta::metadata_only;
pub use rules::translate;

/// The yara-x-parser release this crate is built on. The scanner has to be
/// the same YARA-X release, or the queries can't be trusted: callers compare
/// this with the engine they run.
pub const PARSER_VERSION: &str = "1.25.0";

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub relaxed_re: bool,
    pub limits: Limits,
    pub explain: bool,
    /// Emit ursadb's `filesize` leaf. Turn off for an ursadb without it.
    pub filesize: bool,
    /// Wrap the query of each pattern whose matches are at most this many
    /// bytes long in a `near` node, for an index that can tell which grams
    /// of a file lie close together. None emits no `near`.
    pub near: Option<usize>,
}

/// The span `near` is checked against unless told otherwise.
pub const NEAR_SPAN: usize = 256;

impl Default for Options {
    fn default() -> Self {
        Self {
            relaxed_re: false,
            limits: Limits::default(),
            explain: false,
            filesize: true,
            near: None,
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

#[cfg(test)]
mod tests {
    #[test]
    fn parser_version_is_the_pinned_one() {
        let manifest = include_str!("../../Cargo.toml");
        let pin = format!("yara-x-parser = \"={}\"", super::PARSER_VERSION);
        assert!(
            manifest.contains(&pin),
            "PARSER_VERSION and Cargo.toml disagree"
        );
    }
}
