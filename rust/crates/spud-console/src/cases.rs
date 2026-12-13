//! The read-only case-store boundary (Python `cases.ReadOnlyQueue`,
//! `show_case`, `case_query.*`). The queries themselves belong to
//! `spud-cases`; the console codes against [`CaseStore`] and `spudd` wires the
//! real implementation (Day 2). Views are the exact Python JSON shapes.

use std::time::Instant;

use serde_json::{Value as Json, json};

use crate::error::ConsoleError;

/// `cases.STATES`.
pub const STATES: [&str; 4] = ["pending", "processing", "needs_review", "incomplete"];
/// `case_query.SEVERITIES`.
pub const SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];
/// `case_query.MODELS`.
pub const MODELS: [&str; 2] = ["defense-fast", "defense-security"];
/// `case_query.ORDERS` keys.
pub const ORDERS: [&str; 3] = ["newest", "oldest", "updated"];
/// `case_query.MAX_OFFSET`.
pub const MAX_OFFSET: u64 = 100_000;
/// `case_query.NOTIFICATION_STATES`.
pub const NOTIFICATION_STATES: [&str; 5] = ["pending", "held_stale", "publishing", "published", "failed"];
/// `ui_api.QUERY_SECONDS`: per-request store budget.
pub const QUERY_SECONDS: f64 = 3.0;

/// `ui_api.FAILURE_CODES`: `ssh_model.GATE_FAILURES` values plus the worker
/// and validator codes.
pub const FAILURE_CODES: [&str; 20] = [
    "inference_busy",
    "inference_rate_limited",
    "inference_deadline",
    "inference_backend_unavailable",
    "inference_generation_incomplete",
    "inference_response_budget",
    "inference_response_invalid",
    "inference_context_budget",
    "inference_clock_reversed",
    "inference_unavailable",
    "inference_transport_failed",
    "turn_budget",
    "invalid_citations",
    "invalid_reference_citations",
    "repeated_query",
    "invalid_group_report",
    "group_review_failed",
    "lease_expired",
    "processing_or_audit_failed",
    "investigator_not_configured",
];

/// Which store a request reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// The active queue (`queue.sqlite`), `active` in the API, `hot` in operator keys.
    Active,
    /// The cold archive (`archive.sqlite` plus sealed segments).
    Archive,
}

impl Source {
    /// API name (`active` / `archive`).
    pub const fn api_name(self) -> &'static str {
        match self {
            Source::Active => "active",
            Source::Archive => "archive",
        }
    }

    /// Operator key name (`hot` / `archive`).
    pub const fn operator_name(self) -> &'static str {
        match self {
            Source::Active => "hot",
            Source::Archive => "archive",
        }
    }

    /// Parse the API name.
    pub fn from_api(name: &str) -> Option<Self> {
        match name {
            "active" => Some(Source::Active),
            "archive" => Some(Source::Archive),
            _ => None,
        }
    }

    /// Parse the operator key name.
    pub fn from_operator(name: &str) -> Option<Self> {
        match name {
            "hot" => Some(Source::Active),
            "archive" => Some(Source::Archive),
            _ => None,
        }
    }
}

/// Validated `/api/v1/cases` query (every field already allowlisted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseQuery {
    /// Store.
    pub source: Source,
    /// One of [`STATES`].
    pub state: Option<&'static str>,
    /// One of [`SEVERITIES`].
    pub severity: Option<&'static str>,
    /// One of [`FAILURE_CODES`].
    pub reason: Option<&'static str>,
    /// One of [`MODELS`] or `none`.
    pub model: Option<&'static str>,
    /// One of [`ORDERS`].
    pub order: &'static str,
    /// 1..=100.
    pub limit: u32,
    /// 0..=[`MAX_OFFSET`].
    pub offset: u64,
}

impl Default for CaseQuery {
    fn default() -> Self {
        CaseQuery {
            source: Source::Active,
            state: None,
            severity: None,
            reason: None,
            model: None,
            order: "newest",
            limit: 50,
            offset: 0,
        }
    }
}

/// Case-store failures, mapped to the Python HTTP statuses and reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaseError {
    /// Store path not configured (503 `store_not_configured`).
    NotConfigured,
    /// Store file absent; never created (503 `store_missing`).
    Missing,
    /// Unsafe, unreadable, over budget or deadline (503 `store_unavailable`).
    Unavailable,
    /// `unknown_event` / `unknown_archived_event` (404 `case_not_found`).
    NotFound,
    /// `queue_evidence_integrity` / `archive_readback_integrity` (409 `integrity_check_failed`).
    Integrity,
    /// `case_size_limit` / `event_size_limit` / `result_size_limit` (409 `case_size_limit`).
    SizeLimit,
    /// Any other rejection of a stored record (409 `case_format_rejected`).
    Format,
}

impl CaseError {
    /// Python `Api.case`'s mapping from a `Rejected` reason.
    pub fn from_rejected(reason: &str) -> Self {
        match reason {
            "unknown_event" | "unknown_archived_event" => CaseError::NotFound,
            "queue_evidence_integrity" | "archive_readback_integrity" => CaseError::Integrity,
            "case_size_limit" | "event_size_limit" | "result_size_limit" => CaseError::SizeLimit,
            _ => CaseError::Format,
        }
    }

    /// HTTP error.
    pub const fn http(self) -> ConsoleError {
        match self {
            CaseError::NotConfigured => ConsoleError::new(503, "store_not_configured"),
            CaseError::Missing => ConsoleError::new(503, "store_missing"),
            CaseError::Unavailable => ConsoleError::new(503, "store_unavailable"),
            CaseError::NotFound => ConsoleError::new(404, "case_not_found"),
            CaseError::Integrity => ConsoleError::new(409, "integrity_check_failed"),
            CaseError::SizeLimit => ConsoleError::new(409, "case_size_limit"),
            CaseError::Format => ConsoleError::new(409, "case_format_rejected"),
        }
    }
}

/// The source-case facts the operator store needs
/// (`OperatorStore._source_case`).
#[derive(Debug, Clone, PartialEq)]
pub struct SourceCase {
    /// Queue state.
    pub state: String,
    /// Attempts so far.
    pub attempts: i64,
    /// Stored body digest.
    pub body_digest: String,
    /// Stored result text (canonical JSON) or none.
    pub result: Option<String>,
}

/// Read-only, lock-safe case store. Implementations open SQLite only through
/// `spud-store` (read-only), never create a missing store, check every
/// record's digest, and honour `deadline` (Python's progress handler).
pub trait CaseStore: Send + Sync {
    /// Whether a store path is configured for `source`.
    fn configured(&self, source: Source) -> bool;

    /// Python `queue_live(path, now)`: counts and oldest age per state,
    /// bounded recent outcomes and notification counts, or
    /// `{"status":"unavailable","reason":...}`.
    fn queue_live(&self, now: f64, deadline: Instant) -> Json;

    /// Python `case_query.query_cases`: `{total, offset, order, cases,
    /// degraded, has_more}`. A failing record is listed as
    /// `{"event_id", "record_error": "integrity_or_format_check_failed"}`.
    fn cases(&self, query: &CaseQuery, deadline: Instant) -> Result<Json, CaseError>;

    /// Python `case_query.facets`.
    fn facets(&self, source: Source, now: f64, deadline: Instant) -> Result<Json, CaseError>;

    /// Python `show_case` plus the `Api.case` supplements and
    /// `case_query.extras` under `context` (without `mode`/`source`/`generated_at`).
    fn case(&self, source: Source, event_id: &str, deadline: Instant) -> Result<Json, CaseError>;

    /// Python `OperatorStore._source_case`.
    fn source_case(&self, source: Source, event_id: &str) -> Result<SourceCase, CaseError>;
}

/// A store with nothing configured: every query reports `not_configured`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Unconfigured;

impl CaseStore for Unconfigured {
    fn configured(&self, _: Source) -> bool {
        false
    }
    fn queue_live(&self, _: f64, _: Instant) -> Json {
        json!({"status": "unavailable", "reason": "not_configured"})
    }
    fn cases(&self, _: &CaseQuery, _: Instant) -> Result<Json, CaseError> {
        Err(CaseError::NotConfigured)
    }
    fn facets(&self, _: Source, _: f64, _: Instant) -> Result<Json, CaseError> {
        Err(CaseError::NotConfigured)
    }
    fn case(&self, _: Source, _: &str, _: Instant) -> Result<Json, CaseError> {
        Err(CaseError::NotConfigured)
    }
    fn source_case(&self, _: Source, _: &str) -> Result<SourceCase, CaseError> {
        Err(CaseError::NotConfigured)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_mapping_matches_python() {
        assert_eq!(CaseError::from_rejected("unknown_event").http(), ConsoleError::new(404, "case_not_found"));
        assert_eq!(CaseError::from_rejected("archive_readback_integrity").http().reason, "integrity_check_failed");
        assert_eq!(CaseError::from_rejected("result_size_limit").http().reason, "case_size_limit");
        assert_eq!(CaseError::from_rejected("anything").http(), ConsoleError::new(409, "case_format_rejected"));
        assert_eq!(FAILURE_CODES.len(), 20);
        assert!(FAILURE_CODES.contains(&"invalid_group_report") && FAILURE_CODES.contains(&"group_review_failed"));
    }
}
