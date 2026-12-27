use crate::ir::Pat;
use yara_x_parser::ast;
fn hex_sub(sub: &ast::HexSubPattern) -> Pat {
    let mut parts: Vec<Pat> = Vec::new();
    for t in sub.iter() {
        parts.push(match t {
            ast::HexToken::Byte(b) if b.mask == 0xff => Pat::bytes(&[b.value]),
            ast::HexToken::Byte(_) | ast::HexToken::NotByte(_) => Pat::gap(),
            ast::HexToken::Jump(_) => Pat::gap(),
            ast::HexToken::Alternative(a) => Pat::Alt(a.alternatives.iter().map(hex_sub).collect()),
        });
    }
    // merge neighbouring Seq parts so that Cat stays short
    let mut merged: Vec<Pat> = Vec::new();
    for p in parts {
        match (merged.last_mut(), p) {
            (Some(Pat::Seq(a)), Pat::Seq(b)) => a.extend(b),
            (_, p) => merged.push(p),
        }
    }
    Pat::Cat(merged)
}

pub fn hex(p: &ast::HexPattern) -> Pat {
    hex_sub(&p.sub_patterns)
}

pub fn max_len(sub: &ast::HexSubPattern) -> Option<usize> {
    sub.iter().try_fold(0usize, |n, t| {
        n.checked_add(match t {
            ast::HexToken::Byte(_) | ast::HexToken::NotByte(_) => 1,
            ast::HexToken::Jump(j) => usize::try_from(j.end?).ok()?,
            ast::HexToken::Alternative(a) => a
                .alternatives
                .iter()
                .map(max_len)
                .try_fold(0, |m, l| Some(m.max(l?)))?,
        })
    })
}
