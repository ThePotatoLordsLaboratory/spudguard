//! Desk responses must pass the fixed-target validator before display.
use crate::desk::DeskTarget;
use maud::{Markup, html};
use serde_json::Value;
/// Render a desk status. Without a configured target nothing validates: unavailable.
pub fn status(target: Option<&DeskTarget>, status: &Value) -> Markup {
    if !target.is_some_and(|t| crate::desk::valid_status(t, status)) {
        return html! { p { "Response status unavailable." } };
    }
    html! { article { h2 { "Response desk" } p { "Request acceptance does not confirm containment." } pre { (status) } } }
}
