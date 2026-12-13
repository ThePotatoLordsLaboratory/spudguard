//! Escaped case rendering. No untrusted markup or client scripts.
use maud::{Markup, html};
use serde_json::Value;
pub fn detail(case: &Value) -> Markup {
    html! { article { h2 { "Case evidence" } pre { (case) } } }
}

