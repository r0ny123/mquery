mod hex;
mod regex;
mod text;

use crate::{ir::Pat, lower::Budget, Options, Result};
use yara_x_parser::ast::{Pattern, PatternModifier as M, WithSpan};

pub(crate) use regex::UNSUPPORTED as UNSUPPORTED_RE;

/// The pattern IR, and with `near` on, the longest match of the pattern in
/// bytes as they appear in the file (None when unbounded or not known).
pub(crate) fn translate(
    p: &Pattern,
    opts: &Options,
    budget: &mut Budget,
) -> Result<(Pat, Option<usize>)> {
    // Whitelist modifiers for each pattern kind. An unfamiliar modifier can
    // change the matched bytes, even when the unmodified pattern is usable.
    for m in p.modifiers().iter() {
        let supported = match p {
            Pattern::Text(_) => matches!(
                m,
                M::Ascii { .. }
                    | M::Wide { .. }
                    | M::Nocase { .. }
                    | M::Private { .. }
                    | M::Fullword { .. }
                    | M::Xor { .. }
                    | M::Base64 { .. }
                    | M::Base64Wide { .. }
            ),
            Pattern::Regexp(_) => matches!(
                m,
                M::Ascii { .. }
                    | M::Wide { .. }
                    | M::Nocase { .. }
                    | M::Private { .. }
                    | M::Fullword { .. }
            ),
            Pattern::Hex(_) => matches!(m, M::Private { .. }),
        };
        if !supported {
            return Err("unsupported pattern modifier");
        }
    }
    let near = opts.near.is_some();
    match p {
        Pattern::Text(t) => {
            let pat = text::text(t, budget)?;
            let len = near.then(|| pat.max_len()).flatten();
            Ok((pat, len))
        }
        Pattern::Hex(h) => {
            budget.charge(h.span().len())?;
            let len = near.then(|| hex::max_len(&h.sub_patterns)).flatten();
            Ok((hex::hex(h), len))
        }
        Pattern::Regexp(r) => regex::regexp(r, opts.relaxed_re, near, budget),
    }
}
