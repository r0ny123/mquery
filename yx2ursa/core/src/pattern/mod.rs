mod hex;
mod regex;
mod text;

use crate::{ir::Pat, lower::Budget, Options, Result};
use yara_x_parser::ast::{Pattern, PatternModifier as M, WithSpan};

pub(crate) fn translate(p: &Pattern, opts: &Options, budget: &mut Budget) -> Result<Pat> {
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
    match p {
        Pattern::Text(t) => text::text(t, budget),
        Pattern::Hex(h) => {
            budget.charge(h.span().len())?;
            Ok(hex::hex(h))
        }
        Pattern::Regexp(r) => regex::regexp(r, opts.relaxed_re, budget),
    }
}
