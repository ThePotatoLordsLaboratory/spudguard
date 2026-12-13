//! Escaped status rendering.
use maud::{Markup, html};
use serde_json::Value;
use crate::logic::Tone;
use super::{card, fold, notice, notifications::render_offline_notification_status, readiness::render_readiness_limits};
/// The readiness-limits and notification panels, with their fail-closed fallbacks.
pub fn detail_panels(status: &Value) -> Markup {
    let readiness = match render_readiness_limits(Some(status)) {
        Ok(panel) => panel,
        Err(_) => card("Evidence and readiness limits", Some("Private snapshot review"),
            notice(Tone::Unknown, "Readiness snapshot could not be validated.",
                "This console snapshot cannot establish implementation, review, deployment or live readiness. Existing deployments are not assessed here.")),
    };
    let notifications = match render_offline_notification_status(status.get("queue_live")) {
        Ok(panel) => panel,
        Err(_) => card("Offline notification status", Some("Private, read-only review"),
            notice(Tone::Unknown, "Notification status could not be validated.",
                "Counts are hidden. Provider acceptance, handset delivery and freshness remain unverified.")),
    };
    html! { (readiness) div id="notifications" { (notifications) } (optional_panels(status)) }
}

/// The optional owner-private panels: each drawn only when the overview carries its member, so
/// an overview without them renders exactly as before. Their notices say what is unverified, so
/// they are never folded.
fn optional_panels(status: &Value) -> Markup {
    let ai = crate::ai_budget::render_member(status.get("ai_budget"));
    let compat = crate::compat::render_member(status.get("release_compat"));
    let integrations = crate::integration_inventory::render_member(status.get("integration_inventory"));
    html! { @if let Some(m) = ai { (m) } @if let Some(m) = compat { (m) } @if let Some(m) = integrations { (m) } }
}

/// The same panels as collapsed folds for the phone home page. A panel that
/// could not be validated stays open as a visible "unknown" notice: only a
/// panel that validated is folded away.
pub fn detail_folds(status: &Value) -> Markup {
    let readiness = match render_readiness_limits(Some(status)) {
        Ok(panel) => fold(None, "Evidence and readiness limits", panel),
        Err(_) => detail_panels_readiness_fallback(),
    };
    let notifications = match render_offline_notification_status(status.get("queue_live")) {
        Ok(panel) => fold(Some("notifications"), "Notification status", panel),
        Err(_) => html! { div id="notifications" { (notification_fallback()) } },
    };
    html! { (readiness) (notifications) (optional_panels(status)) }
}

fn detail_panels_readiness_fallback() -> Markup {
    card("Evidence and readiness limits", Some("Private snapshot review"),
        notice(Tone::Unknown, "Readiness snapshot could not be validated.",
            "This console snapshot cannot establish implementation, review, deployment or live readiness. Existing deployments are not assessed here."))
}

fn notification_fallback() -> Markup {
    card("Offline notification status", Some("Private, read-only review"),
        notice(Tone::Unknown, "Notification status could not be validated.",
            "Counts are hidden. Provider acceptance, handset delivery and freshness remain unverified."))
}

/// The original status page body (kept for callers that want the raw snapshot).
pub fn overview(status: &Value) -> Markup {
    html! { article {
        h2 { "SpudGuard status" }
        p { "Status snapshot. Source health and freshness are shown separately. Automatic response is disabled." }
        (detail_panels(status))
        details { summary { "Raw status snapshot" } pre { (status) } }
    } }
}
