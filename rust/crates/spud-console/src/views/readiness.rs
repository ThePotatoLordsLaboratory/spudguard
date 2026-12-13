//! Owner-private evidence limits over a caller-owned, already obtained snapshot.
//! Representation consistency is not source authentication or readiness proof.
//! No I/O, clocks, readers, counters, receipt admission or action capability.

use maud::html;
use serde_json::{Map, Value};

/// Complete successful markup ceiling, checked after allocation, never truncated.
/// This is not a peak allocation, CPU, RSS or latency guarantee.
pub const MAX_READINESS_LIMITS_HTML_BYTES: usize = 16 * 1024;

/// Fixed safe refusal; no input text or nested error is retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct ReadinessLimitsViewError {
    code: &'static str,
}

impl ReadinessLimitsViewError {
    /// Stable safe code only.
    pub fn code(&self) -> &'static str { self.code }
}

type ViewResult<T> = Result<T, ReadinessLimitsViewError>;
const FORMAT: ReadinessLimitsViewError = ReadinessLimitsViewError { code: "readiness_limits_input_format" };
const BOUND: ReadinessLimitsViewError = ReadinessLimitsViewError { code: "readiness_limits_input_bound" };
const UNSUPPORTED: ReadinessLimitsViewError = ReadinessLimitsViewError { code: "readiness_limits_unsupported" };
const CONTRADICTION: ReadinessLimitsViewError = ReadinessLimitsViewError { code: "readiness_limits_contradiction" };
const NOT_SUPPLIED: &str = "Not supplied";

fn object(value: &Value, max: usize) -> ViewResult<&Map<String, Value>> {
    let obj = value.as_object().ok_or(FORMAT)?;
    if obj.len() > max { return Err(BOUND); }
    Ok(obj)
}

fn text<'a>(obj: &'a Map<String, Value>, key: &str) -> ViewResult<&'a str> {
    obj.get(key).and_then(Value::as_str).ok_or(FORMAT)
}

fn require_text(obj: &Map<String, Value>, key: &str, expected: &str) -> ViewResult<()> {
    if text(obj, key)? != expected { return Err(UNSUPPORTED); }
    Ok(())
}

fn flag(obj: &Map<String, Value>, key: &str) -> ViewResult<bool> {
    obj.get(key).and_then(Value::as_bool).ok_or(FORMAT)
}

fn require_flag(obj: &Map<String, Value>, key: &str, expected: bool) -> ViewResult<()> {
    if flag(obj, key)? != expected { return Err(CONTRADICTION); }
    Ok(())
}

fn optional_flag(obj: &Map<String, Value>, key: &str, expected: bool) -> ViewResult<()> {
    if obj.contains_key(key) { require_flag(obj, key, expected)?; }
    Ok(())
}

fn provenance(value: &Value) -> ViewResult<()> {
    let obj = object(value, 32)?;
    require_text(obj, "schema", "spudguard.offline-console-provenance.v1")?;
    require_text(obj, "source", "explicit_offline_manager")?;
    require_text(obj, "health", "unknown")?;
    require_text(obj, "source_coverage", "unqualified")?;
    require_text(obj, "execution", "none")?;
    for key in ["offline_only", "test_only"] { require_flag(obj, key, true)?; }
    for key in ["device_authenticated", "live_collection_verified", "real_inference_verified",
        "real_publication_verified", "phone_delivery_verified"] {
        require_flag(obj, key, false)?;
    }
    // No result digest, stored result, unsupported list or prose is inspected.
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Queue { Offline, Unavailable }

fn notifications(value: &Value, queue: Queue) -> ViewResult<&'static str> {
    let obj = object(value, 8)?;
    match text(obj, "status")? {
        "offline_snapshot" => {
            if queue != Queue::Offline { return Err(CONTRADICTION); }
            require_flag(obj, "real_publication_verified", false)?;
            require_flag(obj, "phone_delivery_verified", false)?;
            Ok("Offline notification snapshot reported")
        }
        "unavailable" => {
            optional_flag(obj, "real_publication_verified", false)?;
            optional_flag(obj, "phone_delivery_verified", false)?;
            Ok("Notification snapshot reported unavailable")
        }
        _ => Err(UNSUPPORTED),
    }
    // Counts/total are the dedicated panel's domain, not validated or read here.
}

fn queue(value: &Value) -> ViewResult<(&'static str, &'static str)> {
    let obj = object(value, 32)?;
    let role = match text(obj, "status")? {
        "offline_snapshot" => Queue::Offline,
        "unavailable" => Queue::Unavailable,
        _ => return Err(UNSUPPORTED),
    };
    for key in ["offline_only", "test_only", "evidence_read_only"] {
        if role == Queue::Offline { require_flag(obj, key, true)?; }
        else { optional_flag(obj, key, true)?; }
    }
    if role == Queue::Offline || obj.contains_key("live_health") {
        require_text(obj, "live_health", "not_configured")?;
    }
    match obj.get("provenance_limitations") {
        Some(value) => provenance(value)?,
        None if role == Queue::Offline => return Err(FORMAT),
        None => {}
    }
    let notification = match obj.get("notifications") {
        Some(value) => notifications(value, role)?,
        None => NOT_SUPPLIED,
    };
    let observation = match role {
        Queue::Offline => "Retained offline test records supplied",
        Queue::Unavailable => "Retained record snapshot reported unavailable",
    };
    Ok((observation, notification))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Health { Current, Stale, Unavailable }

fn health(value: &Value) -> ViewResult<(Health, &'static str)> {
    let obj = object(value, 64)?;
    let state = match text(obj, "status")? {
        "current" => Health::Current,
        "stale" => Health::Stale,
        "unavailable" => Health::Unavailable,
        _ => return Err(UNSUPPORTED),
    };
    let reason = match obj.get("reason") {
        None | Some(Value::Null) => None,
        Some(Value::String(reason)) => Some(reason.as_str()),
        Some(_) => return Err(FORMAT),
    };
    // Unknown reasons stay generic for stale/unavailable, and are never echoed.
    // Current producers have a null reason for current, not a hidden fault.
    let label = match (state, reason) {
        (Health::Current, None) => "Snapshot reports current; unverified",
        (Health::Current, Some(_)) => return Err(CONTRADICTION),
        (Health::Stale, Some("snapshot_time_in_future")) => "Snapshot reported stale: future timestamp",
        (Health::Stale, Some("snapshot_too_old")) => "Snapshot reported stale: too old",
        (Health::Unavailable, Some("not_configured")) => "Health snapshot reported not configured",
        (Health::Unavailable, Some("snapshot_missing")) => "Health snapshot reported missing",
        (Health::Unavailable, Some("snapshot_unreadable")) => "Health snapshot reported unreadable",
        (Health::Stale, Some("not_configured" | "snapshot_missing" | "snapshot_unreadable"))
        | (Health::Unavailable, Some("snapshot_time_in_future" | "snapshot_too_old")) => return Err(CONTRADICTION),
        (Health::Stale, _) => "Snapshot reported stale",
        (Health::Unavailable, _) => "Health snapshot reported unavailable",
    };
    // No metrics, notification booleans, collectors, workers or times are read.
    Ok((state, label))
}

fn collector(value: &Value, backing: Option<Health>) -> ViewResult<&'static str> {
    let status = value.as_str().ok_or(FORMAT)?;
    let label = match status {
        "fresh" => "Collector success reported recent; unverified",
        "reported_unhealthy" => "Collector reported unhealthy",
        "not_fresh" => "Collector success reported not recent",
        "stale_snapshot" => "Collector backed by a reported stale snapshot",
        "unknown" => "Collector status reported unknown",
        "unavailable" => "Collector status reported unavailable",
        _ => return Err(UNSUPPORTED),
    };
    // Bind only the already projected claims: no clock or freshness calculation.
    // A recent-success claim needs current backing; a missing health section
    // admits only unknown/unavailable collector claims, never implied freshness.
    let consistent = match backing {
        Some(Health::Current) => matches!(status, "fresh" | "reported_unhealthy" | "not_fresh" | "unknown"),
        Some(Health::Stale) => status == "stale_snapshot",
        Some(Health::Unavailable) => status == "unavailable",
        None => matches!(status, "unknown" | "unavailable"),
    };
    if !consistent { return Err(CONTRADICTION); }
    Ok(label)
}

fn coverage(value: &Value) -> ViewResult<&'static str> {
    let obj = object(value, 8)?;
    require_text(obj, "status", "not_inferred_from_configuration")?;
    require_flag(obj, "connected_sources_verified", false)?;
    if let Some(value) = obj.get("connected_sources") {
        let sources = value.as_array().ok_or(FORMAT)?;
        if !sources.is_empty() { return Err(UNSUPPORTED); }
    }
    // Neither planned_devices nor any connected-source row is inspected.
    // collector_observation, fleet and inventories are outside this contract.
    Ok("Coverage not inferred from configuration; connected sources unverified")
}

fn service(value: &Value) -> ViewResult<&'static str> {
    let obj = object(value, 8)?;
    require_text(obj, "facts_kind", "legacy_reference_description")?;
    require_flag(obj, "facts_current_state_verified", false)?;
    // facts and grafana_url are neither read nor copied.
    Ok("Legacy reference description; current state unverified")
}

struct Row {
    label: &'static str,
    configuration: &'static str,
    observation: &'static str,
    collector: Option<&'static str>,
    gap: &'static str,
}

impl Row {
    fn missing(label: &'static str, gap: &'static str) -> Self {
        Self { label, configuration: NOT_SUPPLIED, observation: NOT_SUPPLIED, collector: None, gap }
    }
}

/// Render exactly six evidence-limit rows using an ALREADY obtained overview.
/// None is six not-supplied rows. Supplied null/malformed/unsupported or
/// contradictory known claims refuse the WHOLE report; no dropped-row fallback.
/// Unknown unrelated subtrees are not walked or authenticated. Only fixed
/// labels reach normal escaped Maud; no counts, input-derived attrs or links.
/// Parent alone owns export, integration and any later indispensable check.
pub fn render_readiness_limits(
    overview: Option<&serde_json::Value>,
) -> Result<maud::Markup, ReadinessLimitsViewError> {
    let mut rows = [
        Row::missing("Manager and retained evidence", "Continuous ingestion, completeness and independent preservation are not established."),
        Row::missing("Sensors and coverage", "Device mapping, native input, fleet coverage, clock custody and endpoint resource qualification are not established."),
        Row::missing("Notification evidence", "Provider acceptance, handset acknowledgement, attempt uncertainty and retry timing are not established."),
        Row::missing("Containment and remediation", "Containment, effect verification, rollback, recovery and credential closure are not supplied."),
        Row::missing("Recovery and storage", "A protected backup, compatible recovery set and successful restore are not established."),
        Row::missing("Console and release evidence", "Artifact identity, release acceptance and current process or source proof are not supplied."),
    ];
    if let Some(value) = overview {
        let root = object(value, 32)?;
        require_text(root, "mode", "snapshot")?;
        require_flag(root, "evidence_read_only", true)?;
        require_flag(root, "production_automatic_response", false)?;
        match (root.get("response_execution"), root.get("read_only")) {
            (None, None) => {}
            (Some(execution), Some(read_only)) => {
                let execution = execution.as_str().ok_or(FORMAT)?;
                let read_only = read_only.as_bool().ok_or(FORMAT)?;
                rows[3].configuration = match (execution, read_only) {
                    ("not_enabled", true) => "API configuration reports no execution selected",
                    ("authenticated_test_controls_only", false) => "API configuration describes authenticated test controls only",
                    ("not_enabled" | "authenticated_test_controls_only", _) => return Err(CONTRADICTION),
                    _ => return Err(UNSUPPORTED),
                };
            }
            _ => return Err(FORMAT),
        }
        let mut health_state = None;
        if let Some(value) = root.get("health") {
            let (state, label) = health(value)?;
            health_state = Some(state);
            rows[1].observation = label;
            rows[4].observation = label;
        }
        if let Some(value) = root.get("collector_status") {
            rows[1].collector = Some(collector(value, health_state)?);
        }
        if let Some(value) = root.get("coverage") { rows[1].configuration = coverage(value)?; }
        if let Some(value) = root.get("queue_live") {
            let (manager, notification) = queue(value)?;
            rows[0].observation = manager;
            rows[2].observation = notification;
        }
        if let Some(value) = root.get("archive_configured") {
            rows[4].configuration = match value.as_bool().ok_or(FORMAT)? {
                true => "Archive reader reported configured; configuration only",
                false => "Archive reader reported not configured; configuration only",
            };
        }
        rows[5].configuration = "Snapshot mode; evidence reported read-only";
        if let Some(value) = root.get("service") { rows[5].observation = service(value)?; }
    }
    let complete = html! {
        section.card aria-label="Evidence and readiness limits" {
            header.card-head { h2 { "Evidence and readiness limits" } p { "Private snapshot review" } }
            p { "Reported configuration and observations are separate claims. Configuration does not establish active controls or current effects." }
            p.notice.tone-unknown { (crate::views::mark(crate::logic::Tone::Unknown))
                "For all six rows: implementation not assessed from this snapshot; review proof not supplied; enablement not supplied or inferred from configuration; deployment proof not supplied; operational readiness not established; source authenticity unverified."
            }
            table.stack {
                thead { tr {
                    th scope="col" { "Component" }
                    th scope="col" { "Reported configuration" }
                    th scope="col" { "Reported observation" }
                    th scope="col" { "Evidence limits" }
                } }
                tbody {
                    @for row in rows {
                        tr {
                            th scope="row" { (row.label) }
                            td data-label="Reported configuration" { (row.configuration) }
                            td data-label="Reported observation" { (row.observation) @if let Some(label) = row.collector { p { (label) } } }
                            td data-label="Evidence limits" { (row.gap) }
                        }
                    }
                }
            }
            p { "This view describes only the selected Rust console snapshot. Missing proof here does not mean incumbent Wazuh, Python or actual Zeek deployments are absent or unready." }
            p { "Saved credentials, wire acknowledgements, human reviews and receipt hashes do not establish deployment, handset delivery or effect authority. No actions are available from this report." }
            p.fine { "Owner-private review; this is not a sanitized share or export. Matching representation claims do not authenticate the caller or source." }
        }
    };
    // Complete markup, including every gap and notice, must fit. No successful
    // prefix, fallback or omission can bypass this postallocation byte ceiling.
    if complete.0.len() > MAX_READINESS_LIMITS_HTML_BYTES {
        return Err(ReadinessLimitsViewError { code: "readiness_limits_html_bound" });
    }
    Ok(complete)
}
