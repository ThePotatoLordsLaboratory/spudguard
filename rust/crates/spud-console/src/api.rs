//! The read-only evidence API (Python `ui_api.Config`, `Api`, `parse_query`,
//! `only`, `choose`, `optional`). Browser requests can only choose
//! allowlisted filters, a bounded page and a syntactically safe event ID;
//! store paths are startup configuration.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Map, Value as Json, json};
use spud_proto::Rejected;

use crate::cases::{CaseQuery, CaseStore, FAILURE_CODES, MAX_OFFSET, MODELS, ORDERS, SEVERITIES, STATES, Source};
use crate::error::ConsoleError;
use crate::facts::deployment_facts;
use crate::health;
use crate::telemetry::Telemetry;
use crate::validate;

/// Wall clock in Unix seconds (injected for tests).
pub type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;

/// The system wall clock.
pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
    })
}

/// Maximum query string length (`parse_query`).
pub const MAX_QUERY: usize = 512;
/// Maximum query fields (`max_num_fields=8`).
pub const MAX_FIELDS: usize = 8;

/// Operator startup configuration (Python `Config`).
#[derive(Debug, Clone)]
pub struct Config {
    /// `health.json` written by the health worker.
    pub health: Option<PathBuf>,
    /// Sanitized UniFi collection snapshot.
    pub unifi_health: Option<PathBuf>,
    /// Owner of the UniFi snapshot and its directory (0 in production).
    pub unifi_owner_uid: u32,
    /// Sanitized provider status file (never a credential file).
    pub provider_status: Option<PathBuf>,
    /// Separate private operator metadata database; enables operator controls.
    pub operator_store: Option<PathBuf>,
    /// Active queue path (only the explicit retry consumer writes it).
    pub queue: Option<PathBuf>,
    /// Validated Grafana link.
    pub grafana_url: Option<String>,
    /// Planned (not connected) devices.
    pub planned: Vec<Json>,
    /// Seconds before `health.json` is stale (15..=600).
    pub stale_after: f64,
    /// Seconds a collector success stays fresh.
    pub collector_fresh_after: f64,
    /// Extra exact Host values forwarded by a reviewed authenticated proxy.
    pub allowed_hosts: Vec<String>,
    /// Global request budget per minute.
    pub rate_per_minute: u32,
    /// Sign-in budget per minute (separate bucket).
    pub login_per_minute: u32,
    /// Validated synthetic evaluation summary, if configured.
    pub evaluation: Option<Json>,
    /// Operator session idle limit in seconds (Q&R 10.2: 10 minutes).
    pub session_idle_seconds: f64,
    /// Operator-supplied deployment description (site file); empty when unconfigured.
    pub facts: crate::site::DeploymentFacts,
    /// Response-desk test target (site file); `None` leaves the desk unavailable.
    pub desk_target: Option<crate::site::DeskTarget>,
    /// Owner-private AI explanation and budget summary ([`crate::ai_budget`]). `None`: the
    /// overview has no `ai_budget` member and no page draws the pane.
    pub ai_budget_summary: Option<PathBuf>,
    /// Owner-private release and recovery compatibility manifest ([`crate::compat`]). `None`: the
    /// overview has no `release_compat` member and no page draws the report.
    pub release_compat_manifest: Option<PathBuf>,
    /// Owner-private release change-impact and onboarding document
    /// ([`crate::release_onboarding`]), shown on [`crate::opt_in::OptInPage::ReleaseImpact`] only.
    /// `None`: no page reads or draws it.
    pub release_onboarding_input: Option<PathBuf>,
    /// Owner-private guided integration inventory ([`crate::integration_inventory`]). `None`: the
    /// overview has no `integration_inventory` member and no page draws the panel.
    pub integration_inventory: Option<PathBuf>,
    /// Owner-private input of the sanitized printable report ([`crate::printable_export`]).
    /// `None`: [`crate::printable_export::ROUTE`] is an ordinary 404.
    pub printable_export_input: Option<PathBuf>,
    /// Owner-private notification delivery and backlog summary
    /// ([`crate::notification_backlog`]). `None`: no page reads or draws it.
    pub notification_backlog_input: Option<PathBuf>,
    /// Owner-private pre-action readiness verdict ([`crate::action_readiness`]). `None`: no page
    /// reads or draws it.
    pub action_readiness_input: Option<PathBuf>,
    /// Owner-private post-containment recovery checklist ([`crate::recovery_checklist`]). `None`:
    /// no page reads or draws it.
    pub recovery_checklist_input: Option<PathBuf>,
    /// Owner-private backup posture report ([`crate::backup_posture`]). `None`: no page reads or
    /// draws it.
    pub backup_posture_input: Option<PathBuf>,
    /// Owner-private host exposure and posture report ([`crate::posture_pack`]). `None`: no page
    /// reads or draws it.
    pub posture_pack_input: Option<PathBuf>,
    /// Owner-private case custody audit report ([`crate::custody_audit`]). `None`: no page reads or
    /// draws it.
    pub case_custody_audit_input: Option<PathBuf>,
    /// Owner-private signed update status snapshot ([`crate::update_status`]). `None`: no page
    /// reads or draws it.
    pub update_status_input: Option<PathBuf>,
    /// Add the incident timeline to case pages ([`crate::case_sections`]). `false`: every case
    /// page is as before.
    pub incident_timeline: bool,
    /// Owner-private retrospective links report (`spud_cases::retrospective`), shown on the pages
    /// of the cases it selects ([`crate::case_sections`]). `None`: no page reads or draws it.
    pub retrospective_report: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            health: None,
            unifi_health: None,
            unifi_owner_uid: 0,
            provider_status: None,
            operator_store: None,
            queue: None,
            grafana_url: None,
            planned: Vec::new(),
            stale_after: 45.0,
            collector_fresh_after: 60.0,
            allowed_hosts: Vec::new(),
            rate_per_minute: 120,
            login_per_minute: 10,
            evaluation: None,
            session_idle_seconds: 600.0,
            facts: crate::site::DeploymentFacts::default(),
            desk_target: None,
            ai_budget_summary: None,
            release_compat_manifest: None,
            release_onboarding_input: None,
            integration_inventory: None,
            printable_export_input: None,
            notification_backlog_input: None,
            action_readiness_input: None,
            recovery_checklist_input: None,
            backup_posture_input: None,
            posture_pack_input: None,
            case_custody_audit_input: None,
            update_status_input: None,
            incident_timeline: false,
            retrospective_report: None,
        }
    }
}

/// An owner-only file in an owner-only folder, at most `limit` bytes, for an optional overview
/// member. Only the kind of failure is kept. A relative path, or one with a `..` component, is
/// refused before the file system is asked: the configured place must name the file itself.
pub(crate) fn optional_private_read(path: &std::path::Path, limit: usize) -> Result<Vec<u8>, crate::ai_budget::Unavailable> {
    use crate::{ai_budget::Unavailable, files::ReadError};
    if !path.is_absolute() || path.components().any(|c| c == std::path::Component::ParentDir) {
        return Err(Unavailable::Unreadable);
    }
    match crate::files::private_read(path, limit as u64) {
        Ok((bytes, _)) => Ok(bytes),
        Err(ReadError::Missing) => Err(Unavailable::Missing),
        Err(ReadError::Unreadable) => Err(Unavailable::Unreadable),
    }
}

impl Config {
    /// Set and validate the Grafana link (Python `validate_grafana`).
    pub fn with_grafana(mut self, url: Option<&str>) -> Result<Self, Rejected> {
        self.grafana_url = match url {
            Some(u) if !u.is_empty() => Some(validate::validate_grafana(u)?),
            _ => None,
        };
        Ok(self)
    }
}

/// Parsed query parameters (unique keys, decoded values).
pub type Params = Vec<(String, String)>;

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Python `unquote_plus` (invalid escapes kept literally, UTF-8 with replacement).
pub fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => match (bytes.get(i + 1).copied().and_then(hex_val), bytes.get(i + 2).copied().and_then(hex_val)) {
                (Some(h), Some(l)) => {
                    out.push(h * 16 + l);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            _ => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Python `parse_query`: at most 512 bytes and 8 fields, strict `k=v` pairs,
/// blank values kept, duplicate keys refused.
pub fn parse_query(query: &str) -> Result<Params, ConsoleError> {
    if query.len() > MAX_QUERY {
        return Err(ConsoleError::invalid_query());
    }
    let mut params: Params = Vec::new();
    if query.is_empty() {
        return Ok(params);
    }
    if query.matches('&').count() + 1 > MAX_FIELDS {
        return Err(ConsoleError::invalid_query());
    }
    for field in query.split('&') {
        let Some((key, value)) = field.split_once('=') else { return Err(ConsoleError::invalid_query()) };
        let key = percent_decode(key);
        let value = percent_decode(value);
        if params.iter().any(|(k, _)| *k == key) {
            return Err(ConsoleError::invalid_query());
        }
        params.push((key, value));
    }
    Ok(params)
}

/// Lookup in parsed params.
pub fn param<'a>(params: &'a Params, key: &str) -> Option<&'a str> {
    params.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// Python `only(params, allowed)`.
pub fn only(params: &Params, allowed: &[&str]) -> Result<(), ConsoleError> {
    if params.iter().all(|(k, _)| allowed.contains(&k.as_str())) { Ok(()) } else { Err(ConsoleError::invalid_query()) }
}

/// Python `choose(value, allowed)`, returning the static allowlisted string.
pub fn choose(value: &str, allowed: &[&'static str]) -> Result<&'static str, ConsoleError> {
    allowed.iter().copied().find(|a| *a == value).ok_or(ConsoleError::invalid_query())
}

/// Python `optional(params, key, allowed)`: absent or empty is `None`.
pub fn optional(params: &Params, key: &str, allowed: &[&'static str]) -> Result<Option<&'static str>, ConsoleError> {
    match param(params, key) {
        None | Some("") => Ok(None),
        Some(v) => choose(v, allowed).map(Some),
    }
}

/// Models accepted as a filter (`MODELS` plus `none`).
pub const MODEL_FILTERS: [&str; 3] = ["defense-fast", "defense-security", "none"];

fn digits(value: &str, max_len: usize) -> Option<u64> {
    if (1..=max_len).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit()) {
        value.parse().ok()
    } else {
        None
    }
}

/// Validate the `/api/v1/cases` parameters in Python's order.
pub fn case_query(params: &Params) -> Result<CaseQuery, ConsoleError> {
    only(params, &["source", "state", "severity", "reason", "model", "order", "limit", "offset"])?;
    let source = choose(param(params, "source").unwrap_or("active"), &["active", "archive"])?;
    let state = optional(params, "state", &STATES)?;
    let severity = optional(params, "severity", &SEVERITIES)?;
    let reason = optional(params, "reason", &FAILURE_CODES)?;
    let model = optional(params, "model", &MODEL_FILTERS)?;
    let order = choose(param(params, "order").unwrap_or("newest"), &ORDERS)?;
    let limit = digits(param(params, "limit").unwrap_or("50"), 3)
        .filter(|l| (1..=100).contains(l))
        .ok_or(ConsoleError::new(400, "invalid_limit"))?;
    let offset = digits(param(params, "offset").unwrap_or("0"), 6)
        .filter(|o| *o <= MAX_OFFSET)
        .ok_or(ConsoleError::new(400, "invalid_offset"))?;
    Ok(CaseQuery {
        source: if source == "archive" { Source::Archive } else { Source::Active },
        state,
        severity,
        reason,
        model,
        order,
        limit: u32::try_from(limit).unwrap_or(50),
        offset,
    })
}

/// The evidence API.
#[derive(Clone)]
pub struct Api {
    /// Startup configuration.
    pub config: Arc<Config>,
    /// Read-only case store.
    pub cases: Arc<dyn CaseStore>,
    /// Feed snapshots.
    pub telemetry: Arc<dyn Telemetry>,
    /// Wall clock.
    pub clock: Clock,
}

fn insert_all(target: &mut Json, extra: Json) {
    if let (Some(t), Json::Object(e)) = (target.as_object_mut(), extra) {
        t.extend(e);
    }
}

impl Api {
    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs_f64(crate::cases::QUERY_SECONDS)
    }

    fn now(&self) -> f64 {
        (self.clock)()
    }

    /// Python `Api.overview()`, as the console's own pages read it: the AI-budget and compatibility
    /// members hold their files' checked text as written, which a page redacts as it draws it. What
    /// leaves the console as JSON is [`Api::public_overview`].
    pub fn overview(&self) -> Json {
        let now = self.now();
        let cfg = &self.config;
        let health = health::read_health(cfg.health.as_deref(), now, cfg.stale_after);
        let collector = health::collector_view(&health, cfg.collector_fresh_after);
        let operator = cfg.operator_store.is_some();
        let collector_id = health.get("collector").and_then(|c| c.get("collector_id")).cloned().unwrap_or(Json::Null);
        let facts = deployment_facts(&cfg.facts);
        let mut overview = json!({
            "mode": "snapshot", "generated_at": now, "read_only": !operator, "evidence_read_only": true,
            "response_execution": if operator { "authenticated_test_controls_only" } else { "not_enabled" },
            "production_automatic_response": false,
            "health": health, "collector_status": collector,
            "connections": health::provider_public_view(cfg.provider_status.as_deref(), now),
            "network_telemetry": health::read_unifi_health(cfg.unifi_health.as_deref(), now, cfg.unifi_owner_uid),
            "dns_telemetry": self.telemetry.dns(now),
            "nas_telemetry": self.telemetry.nas(now),
            "fleet_telemetry": self.telemetry.fleet(now),
            "queue_live": self.cases.queue_live(now, Self::deadline()),
            "archive_configured": self.cases.configured(Source::Archive),
            "coverage": {
                "status": "not_inferred_from_configuration",
                "connected_sources": [],
                "connected_sources_verified": false,
                "collector_observation": {"collector_id": collector_id, "status": collector},
                "fleet": "see_fleet_telemetry_unlisted_unknown", "planned_devices": cfg.planned},
            "service": {"facts": facts, "facts_kind": "legacy_reference_description",
                        "facts_current_state_verified": false, "grafana_url": cfg.grafana_url},
        });
        // Optional owner-private members: absent unless configured, so an unconfigured overview
        // is exactly as before.
        if let Some(object) = overview.as_object_mut() {
            if let Some(path) = &cfg.ai_budget_summary {
                let read = optional_private_read(path, crate::ai_budget::MAX_AI_BUDGET_JSON_BYTES);
                object.insert("ai_budget".into(), crate::ai_budget::member(read));
            }
            if let Some(path) = &cfg.release_compat_manifest {
                let read = optional_private_read(path, crate::compat::MAX_COMPAT_JSON_BYTES);
                object.insert("release_compat".into(), crate::compat::member(read));
            }
            if let Some(path) = &cfg.integration_inventory {
                let read = optional_private_read(path, crate::integration_inventory::MAX_INVENTORY_JSON_BYTES);
                object.insert("integration_inventory".into(), crate::integration_inventory::member(read, now));
            }
        }
        overview
    }

    /// The overview as `/api/v1/overview` answers it: [`Api::overview`], with the producer's text
    /// in the AI-budget and compatibility members redacted as the pages redact it
    /// ([`crate::redact`]). The inventory member is made redacted.
    pub fn public_overview(&self) -> Json {
        let mut overview = self.overview();
        for key in ["ai_budget", "release_compat"] {
            if let Some(member) = overview.get_mut(key) {
                crate::redact::redact_json(member);
            }
        }
        overview
    }

    /// Python `Api.cases(...)`.
    pub fn cases(&self, query: &CaseQuery) -> Result<Json, ConsoleError> {
        if !self.cases.configured(query.source) {
            return Err(ConsoleError::new(503, "store_not_configured"));
        }
        let mut page = self.cases.cases(query, Self::deadline()).map_err(|e| e.http())?;
        let count = page.get("cases").and_then(Json::as_array).map_or(0, Vec::len);
        let mut out = json!({
            "mode": "snapshot", "source": query.source.api_name(), "state": query.state, "severity": query.severity,
            "reason": query.reason, "model": query.model, "limit": query.limit, "count": count,
            "generated_at": self.now(), "search_scope": "server_filters_over_whole_store",
        });
        insert_all(&mut out, std::mem::take(&mut page));
        Ok(out)
    }

    /// Python `Api.facets(source)`.
    pub fn facets(&self, source: Source) -> Result<Json, ConsoleError> {
        if !self.cases.configured(source) {
            return Err(ConsoleError::new(503, "store_not_configured"));
        }
        let mut data = self.cases.facets(source, self.now(), Self::deadline()).map_err(|e| e.http())?;
        insert_all(&mut data, json!({"mode": "snapshot", "source": source.api_name(), "generated_at": self.now()}));
        Ok(data)
    }

    /// Python `Api.case(source, event_id)`.
    pub fn case(&self, source: Source, event_id: &str) -> Result<Json, ConsoleError> {
        if !validate::is_event_id(event_id) {
            return Err(ConsoleError::new(400, "invalid_event_id"));
        }
        if !self.cases.configured(source) {
            return Err(ConsoleError::new(503, "store_not_configured"));
        }
        let mut detail = self.cases.case(source, event_id, Self::deadline()).map_err(|e| e.http())?;
        insert_all(&mut detail, json!({"mode": "snapshot", "source": source.api_name(), "generated_at": self.now()}));
        Ok(detail)
    }

    /// Python `Api.route(path, query)`.
    pub fn route(&self, path: &str, query: &str) -> Result<Json, ConsoleError> {
        let params = parse_query(query)?;
        match path {
            "/api/v1/overview" => {
                only(&params, &[])?;
                Ok(self.public_overview())
            }
            "/api/v1/cases" => self.cases(&case_query(&params)?),
            "/api/v1/case-facets" => {
                only(&params, &["source"])?;
                let source = choose(param(&params, "source").unwrap_or("active"), &["active", "archive"])?;
                self.facets(Source::from_api(source).unwrap_or(Source::Active))
            }
            "/api/v1/case" => {
                only(&params, &["source", "id"])?;
                let source = choose(param(&params, "source").unwrap_or("active"), &["active", "archive"])?;
                let id = param(&params, "id").unwrap_or("");
                if !validate::is_event_id(id) {
                    return Err(ConsoleError::new(400, "invalid_event_id"));
                }
                self.case(Source::from_api(source).unwrap_or(Source::Active), id)
            }
            _ => Err(ConsoleError::new(404, "not_found")),
        }
    }
}

/// Validate a synthetic evaluation summary (port of `view.js`
/// `renderEvaluation`'s checks). Returns the summary when valid.
pub fn validate_evaluation(data: &Json) -> Option<Json> {
    const LABELS: [&str; 3] = ["benign", "suspicious", "insufficient_evidence"];
    let scenarios = data.get("scenarios")?;
    let ok_header = data.get("schema") == Some(&json!(1))
        && data.get("synthetic_only") == Some(&Json::Bool(true))
        && scenarios.get("benign") == Some(&json!(2))
        && scenarios.get("suspicious") == Some(&json!(5))
        && scenarios.get("insufficient_evidence") == Some(&json!(3));
    let models = data.get("models")?.as_array()?;
    if !ok_header || models.len() != 2 {
        return None;
    }
    let mut names = Vec::new();
    for m in models {
        let name = m.get("name")?.as_str()?;
        if !MODELS.contains(&name) || names.contains(&name) {
            return None;
        }
        names.push(name);
        let confusion = m.get("confusion")?;
        for expected in LABELS {
            let row = confusion.get(expected)?;
            let mut sum = 0u64;
            for predicted in LABELS {
                sum = sum.checked_add(row.get(predicted)?.as_u64()?)?;
            }
            if Some(sum) != scenarios.get(expected).and_then(Json::as_u64) {
                return None;
            }
        }
        let median = m.get("transport_median_seconds")?.as_f64()?;
        let p95 = m.get("transport_p95_seconds")?.as_f64()?;
        if !(median.is_finite() && median >= 0.0 && p95.is_finite() && p95 >= 0.0)
            || m.get("transport_call_count") != Some(&json!(10))
        {
            return None;
        }
    }
    Some(data.clone())
}

/// A JSON object map helper for views.
pub fn object(value: &Json) -> Map<String, Json> {
    value.as_object().cloned().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_parsing_rules() {
        assert_eq!(parse_query("").unwrap(), Vec::<(String, String)>::new());
        assert_eq!(parse_query("a=1&b=").unwrap(), vec![("a".into(), "1".into()), ("b".into(), String::new())]);
        assert_eq!(parse_query("id=x%27%20OR+1").unwrap(), vec![("id".into(), "x' OR 1".into())]);
        assert!(parse_query("a=1&a=2").is_err());
        assert!(parse_query("a").is_err());
        assert!(parse_query("a=1&&b=2").is_err());
        assert!(parse_query("a=1&b=2&c=3&d=4&e=5&f=6&g=7&h=8&i=9").is_err());
        assert!(parse_query(&"a".repeat(513)).is_err());
        assert_eq!(percent_decode("%zz%4"), "%zz%4");
    }

    /// Wave 18D: counts in an evaluation file that overflow their sum are refused, not a panic.
    #[test]
    fn an_evaluation_whose_counts_overflow_is_refused() {
        let row = json!({"benign": u64::MAX, "suspicious": 1, "insufficient_evidence": 0});
        let model = json!({"name": MODELS[0], "confusion": {"benign": row, "suspicious": row, "insufficient_evidence": row}});
        let data = json!({"schema": 1, "synthetic_only": true, "models": [model, model],
            "scenarios": {"count": 10, "total": 10, "benign": 2, "suspicious": 5, "insufficient_evidence": 3}});
        assert_eq!(validate_evaluation(&data), None);
    }

    /// Ported from test_ui_api.py::test_query_validation_rejects_unsafe_input (parameter part).
    #[test]
    fn test_query_validation_rejects_unsafe_input() {
        let check = |q: &str| case_query(&parse_query(q).unwrap()).map(|_| ()).map_err(|e| e.reason);
        assert_eq!(check("state=DROP"), Err("invalid_query"));
        assert_eq!(check("source=/etc/passwd"), Err("invalid_query"));
        assert_eq!(check("limit=101"), Err("invalid_limit"));
        assert_eq!(check("limit=-1"), Err("invalid_limit"));
        assert_eq!(check("limit=1e3"), Err("invalid_limit"));
        assert_eq!(check("path=/var/lib/defense/live/queue.sqlite"), Err("invalid_query"));
        assert_eq!(check("a=1&b=2&c=3&d=4&e=5"), Err("invalid_query"));
        assert!(parse_query("state=pending&state=incomplete").is_err());
        assert_eq!(check(""), Ok(()));
        assert_eq!(check("state=&severity="), Ok(()));
    }

    /// Ported from test_ui_api.py::test_new_filters_reject_unlisted_values_and_do_not_mutate (validation part).
    #[test]
    fn test_new_filters_reject_unlisted_values_and_do_not_mutate() {
        let check = |q: &str| case_query(&parse_query(q).unwrap()).map(|_| ()).map_err(|e| e.reason);
        assert_eq!(check("severity=severe"), Err("invalid_query"));
        assert_eq!(check("reason=anything_else"), Err("invalid_query"));
        assert_eq!(check("model=defense-fast'--"), Err("invalid_query"));
        assert_eq!(check("order=random()"), Err("invalid_query"));
        assert_eq!(check("offset=100001"), Err("invalid_offset"));
        assert_eq!(check("offset=-1"), Err("invalid_offset"));
        assert!(
            parse_query("source=active&state=pending&severity=low&reason=turn_budget&model=none&order=newest&limit=5&offset=0&x=1")
                .is_err()
        );
        let q = case_query(
            &parse_query(
                "state=incomplete&reason=inference_deadline&model=defense-fast&severity=high&order=updated&limit=5",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            (q.state, q.reason, q.model, q.order, q.limit),
            (Some("incomplete"), Some("inference_deadline"), Some("defense-fast"), "updated", 5)
        );
    }

    /// Ported from test_ui_api.py::test_group_failure_filters_are_supported
    #[test]
    fn test_group_failure_filters_are_supported() {
        for reason in ["invalid_group_report", "group_review_failed"] {
            assert!(case_query(&parse_query(&format!("reason={reason}")).unwrap()).is_ok());
        }
    }
}
