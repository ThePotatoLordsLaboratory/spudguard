//! `ui_api.DEPLOYMENT_FACTS`: operator-supplied descriptive facts, displayed
//! as configuration, never as live probes. The site-specific lines come from the
//! private site file ([`crate::site`]).

use crate::site::DeploymentFacts;
use serde_json::{Value as Json, json};

/// The release facts: operator-supplied descriptions from the private site file
/// plus the generic known gaps. An unconfigured install shows empty descriptions.
pub fn deployment_facts(site: &DeploymentFacts) -> Json {
    let models: Vec<Json> = site
        .models
        .iter()
        .map(|m| json!({"alias": m.alias, "model": m.model, "used_for": m.used_for}))
        .collect();
    let operations: Vec<Json> = site.operations.iter().map(|o| json!({"label": o.label, "value": o.value})).collect();
    json!({
        "monitored_host": site.monitored_host,
        "connected_source": site.connected_source,
        "inference_host": site.inference_host,
        "models": models,
        "routing": site.routing,
        "browser_model_access": false,
        "automatic_enforcement": false,
        "response_execution": "authenticated_test_controls_only",
        "operations": operations,
        "known_gaps": [
            {"id": "fleet", "label": "Fleet enrollment", "detail": "Enrollment is staged. Coverage lists explicit enrollments; all unlisted endpoints remain unknown."},
            {"id": "identity", "label": "Endpoint identity mapping", "detail": "Source IPs and sensor IDs are claims; no authenticated event-time asset mapping exists."},
            {"id": "rotation", "label": "Rotated-log catch-up", "detail": "File replacement or truncation latches a gap; lossless rotation recovery is not qualified."},
            {"id": "phone", "label": "Phone receipt", "detail": "Publication to ntfy is recorded; delivery to a phone is not verified."},
            {"id": "telemetry", "label": "Network feeds", "detail": "UniFi selected metadata enters the AI queue only when independent export and admission are healthy; UDP claims remain unauthenticated. Configuration and lifecycle events are retained without automatic AI review. DNS metadata availability is shown separately; it does not authenticate endpoints."},
            {"id": "accuracy", "label": "Model accuracy", "detail": "A fixed synthetic evaluation is available; it is not calibrated real-world accuracy. Completion counts remain call outcomes."},
            {"id": "response", "label": "Response actions", "detail": "An expiring block and automatic recovery passed on a disposable isolated guest test listener. No production response adapter is enabled."},
            {"id": "cloud", "label": "Cloud providers", "detail": "Provider keys may be stored, but no cloud route is enabled or tested."},
        ],
    })
}
