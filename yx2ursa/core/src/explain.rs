use crate::ir::Q;
use serde_json::{json, Value};
use yara_x_parser::ast::{Pattern, WithSpan};

pub(crate) fn pattern(p: &Pattern, q: &Q, source: &[u8], explain: bool) -> Value {
    let mut row = json!({"id": p.identifier().name, "all": q.is_all()});
    if explain {
        row["src"] = json!(String::from_utf8_lossy(&source[p.span().range()]));
        row["query"] = json!(q.render());
        row["ir"] = q.to_json();
    }
    row
}
