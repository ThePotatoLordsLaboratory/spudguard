//! `CaseStore` over a loaded shadow snapshot. Read-only; the archive does not exist.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use serde_json::{Map, Value as Json, json};

use super::{CaseRecord, Snapshot};
use crate::api::MODEL_FILTERS;
use crate::cases::{
    CaseError, CaseQuery, CaseStore, FAILURE_CODES, MAX_OFFSET, NOTIFICATION_STATES, SEVERITIES, STATES, Source,
    SourceCase,
};
use crate::validate::clean_text;

#[derive(Clone, Debug)]
pub(super) struct ShadowCases {
    snap: Arc<Snapshot>,
}

impl ShadowCases {
    pub(super) fn new(snap: Arc<Snapshot>) -> Self {
        ShadowCases { snap }
    }

    fn find(&self, event_id: &str) -> Result<&CaseRecord, CaseError> {
        self.snap.cases.iter().find(|c| c.id == event_id).ok_or(CaseError::NotFound)
    }
}

/// Provenance claims. Every verification flag is false: a replay proves none.
fn provenance() -> Json {
    json!({
        "schema": "spudguard.offline-console-provenance.v1", "offline_only": true, "test_only": true,
        "source": "explicit_offline_manager", "device_authenticated": false,
        "live_collection_verified": false, "real_inference_verified": false,
        "real_publication_verified": false, "phone_delivery_verified": false,
        "source_coverage": "unqualified", "health": "unknown", "execution": "none",
        "replay_kind": "shadow_replay",
        "result_digest_authentication": "not_available_no_stored_result_digest",
        "unsupported": ["archive_roles_and_segments", "network_context_enrichment", "live_health_and_fleet_coverage"],
        "console_envelope_limitation": "A shadow replay is recorded input processed offline. It does not attest live collection, device identity, real model inference or phone delivery."
    })
}

fn annotate(mut value: Json) -> Json {
    if let Some(out) = value.as_object_mut() {
        out.insert("offline_only".into(), true.into());
        out.insert("test_only".into(), true.into());
        out.insert("evidence_read_only".into(), true.into());
        out.insert("provenance_limitations".into(), provenance());
    }
    value
}

fn text_of(value: Option<&Json>, limit: usize) -> Json {
    match value {
        Some(Json::String(s)) => Json::String(clean_text(s, limit)),
        Some(v @ (Json::Null | Json::Bool(_) | Json::Number(_))) => v.clone(),
        _ => Json::Null,
    }
}

/// The result field `investigator_model`, when it is a known filter value.
fn model_of(record: &CaseRecord) -> Option<&str> {
    record
        .result
        .as_ref()
        .and_then(|r| r.get("investigator_model"))
        .and_then(Json::as_str)
        .filter(|m| MODEL_FILTERS.contains(m))
}

fn reason_of(record: &CaseRecord) -> Option<&str> {
    record.result.as_ref().and_then(|r| r.get("reason")).and_then(Json::as_str).filter(|r| crate::validate::is_code(r))
}

fn list_item(record: &CaseRecord) -> Json {
    let event = &record.event;
    let status = record.result.as_ref().and_then(|r| r.get("status"));
    json!({
        "event_id": record.id, "observed_at": text_of(event.get("observed_at"), 240),
        "detector_severity": record.severity, "source_format": text_of(event.get("source_format"), 240),
        "signature_id": text_of(event.get("signature_id"), 240),
        // Rule name as the source wrote it (untrusted): the one-line case title.
        "description": text_of(event.get("signature"), 160),
        "test_event": true, "state": record.state, "attempts": record.attempts,
        "model_status": text_of(status, 240), "model_reason": text_of(record.result.as_ref().and_then(|r| r.get("reason")), 240),
        "created_at": record.created, "updated_at": record.updated,
        "record_digests": digests(record), "offline_only": true,
    })
}

fn digests(record: &CaseRecord) -> Json {
    json!({"body_digest": record.body_digest, "body_bytes_sha256": record.body_bytes_sha256,
        "body_digest_verified": true, "result_bytes_sha256": record.result_bytes_sha256,
        "result_canonical_digest": record.result_canonical_digest, "result_digest_authenticated": false})
}

fn bump(map: &mut BTreeMap<String, usize>, key: &str) {
    *map.entry(key.to_owned()).or_default() += 1;
}

fn detail(record: &CaseRecord) -> Json {
    let event = &record.event;
    let mut projected = Map::new();
    for key in [
        "event_id", "observed_at", "collector_id", "source_format", "provenance", "identity_assurance", "src_ip",
        "src_port", "dst_ip", "dst_port", "transport", "signature_id", "signature", "category", "detector_severity",
        "action", "source_digest", "detector_severity_raw", "signature_revision",
    ] {
        projected.insert(key.to_owned(), text_of(event.get(key), 240));
    }
    // "test_event" is the console's offline-record claim: this record comes from a
    // replay, not from live collection. The flag grants nothing.
    projected.insert("test_event".into(), true.into());
    let limitations: Vec<Json> = event
        .get("limitations")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .filter_map(Json::as_str)
        .take(8)
        .map(|s| Json::String(clean_text(s, 240)))
        .collect();
    projected.insert("limitations".into(), limitations.into());
    let meta = event.get("source_metadata").and_then(Json::as_object);
    projected.insert("source_agent_id_claim".into(), text_of(meta.and_then(|m| m.get("agent_id_claim")), 8));
    projected.insert("source_manager_name_claim".into(), text_of(meta.and_then(|m| m.get("manager_name_claim")), 120));

    let model = record.result.as_ref().map(|r| {
        let evidence_ids: Vec<Json> = r
            .get("evidence_ids")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .filter_map(Json::as_str)
            .take(20)
            .map(|s| Json::String(clean_text(s, 128)))
            .collect();
        json!({"status": text_of(r.get("status"), 240), "reason": text_of(r.get("reason"), 240),
            "summary_untrusted": text_of(r.get("summary_untrusted"), 4000),
            "investigator_model": text_of(r.get("investigator_model"), 240),
            "evidence_ids": evidence_ids, "proposal_decisions": []})
    });
    annotate(json!({
        "event": projected, "state": record.state, "attempts": record.attempts, "archived_at": null,
        "model_generated_untrusted": model, "execution": "none", "operator_review_required": true,
        "record_digests": digests(record),
        "context": {"created": record.created, "updated": record.updated, "archive": false, "execution": "none"},
        "offline_review": {"status": text_of(record.result.as_ref().and_then(|r| r.get("status")), 240),
            "verdict_projection": "not_implemented", "execution": "none", "real_inference_verified": false},
    }))
}

impl CaseStore for ShadowCases {
    fn configured(&self, source: Source) -> bool {
        source == Source::Active
    }

    fn queue_live(&self, now: f64, _: Instant) -> Json {
        if !now.is_finite() || now < 0.0 {
            return json!({"status": "unavailable", "reason": "invalid_clock", "offline_only": true});
        }
        let mut states = Map::new();
        for state in STATES {
            let mine: Vec<&CaseRecord> = self.snap.cases.iter().filter(|c| c.state == state).collect();
            let reversed = mine.iter().any(|c| c.created > now);
            let oldest = mine.iter().map(|c| c.created).fold(None, |o: Option<f64>, c| Some(o.map_or(c, |x| x.min(c))));
            states.insert(
                state.into(),
                json!({"count": mine.len(), "oldest_age_seconds": if reversed { None } else { oldest.map(|o| now - o) },
                    "clock_order_uncertain": reversed}),
            );
        }
        let mut recent: Vec<&CaseRecord> = self.snap.cases.iter().collect();
        recent.sort_by(|a, b| b.updated.total_cmp(&a.updated).then(a.id.cmp(&b.id)));
        let mut outcomes: BTreeMap<String, usize> = BTreeMap::new();
        for record in recent.into_iter().take(100) {
            let status = record.result.as_ref().and_then(|r| r.get("status")).and_then(Json::as_str);
            bump(&mut outcomes, status.filter(|s| crate::validate::is_code(s)).unwrap_or("no_result"));
        }
        let counts: BTreeMap<&str, u64> =
            NOTIFICATION_STATES.iter().copied().zip(self.snap.notification_counts).collect();
        let total: u64 = self.snap.notification_counts.iter().sum();
        annotate(json!({
            "status": "offline_snapshot", "live_health": "not_configured", "states": states,
            "recent_outcomes": {"scope": "last100_retained_by_updated_not_time_window", "counts": outcomes},
            "notifications": {"status": "offline_snapshot", "counts": counts, "total": total,
                "phone_delivery_verified": false, "real_publication_verified": false},
            "total": self.snap.cases.len(), "clock_basis": "caller_wall_time_unqualified",
        }))
    }

    fn cases(&self, query: &CaseQuery, _: Instant) -> Result<Json, CaseError> {
        if query.source != Source::Active {
            return Err(CaseError::NotConfigured);
        }
        if !(1..=100).contains(&query.limit)
            || query.offset > MAX_OFFSET
            || query.state.is_some_and(|s| !STATES.contains(&s))
            || query.severity.is_some_and(|s| !SEVERITIES.contains(&s))
            || query.reason.is_some_and(|s| !FAILURE_CODES.contains(&s))
            || query.model.is_some_and(|s| !MODEL_FILTERS.contains(&s))
        {
            return Err(CaseError::Format);
        }
        let mut hits: Vec<&CaseRecord> = self
            .snap
            .cases
            .iter()
            .filter(|c| query.state.is_none_or(|s| c.state == s))
            .filter(|c| query.severity.is_none_or(|s| c.severity == s))
            .filter(|c| query.reason.is_none_or(|s| reason_of(c) == Some(s)))
            .filter(|c| match query.model {
                None => true,
                Some("none") => model_of(c).is_none(),
                Some(m) => model_of(c) == Some(m),
            })
            .collect();
        match query.order {
            "newest" => hits.sort_by(|a, b| b.created.total_cmp(&a.created).then(a.id.cmp(&b.id))),
            "oldest" => hits.sort_by(|a, b| a.created.total_cmp(&b.created).then(a.id.cmp(&b.id))),
            "updated" => hits.sort_by(|a, b| b.updated.total_cmp(&a.updated).then(a.id.cmp(&b.id))),
            _ => return Err(CaseError::Format),
        }
        let total = hits.len();
        let offset = usize::try_from(query.offset).map_err(|_| CaseError::Format)?;
        let page: Vec<Json> = hits.into_iter().skip(offset).take(query.limit as usize).map(list_item).collect();
        let has_more = offset + page.len() < total;
        Ok(annotate(json!({"total": total, "offset": offset, "order": query.order, "cases": page,
            "degraded": false, "has_more": has_more})))
    }

    fn facets(&self, source: Source, now: f64, _: Instant) -> Result<Json, CaseError> {
        if source != Source::Active {
            return Err(CaseError::NotConfigured);
        }
        if !now.is_finite() || now < 0.0 {
            return Err(CaseError::Format);
        }
        let mut states: BTreeMap<String, usize> = STATES.into_iter().map(|s| (s.into(), 0)).collect();
        let mut severities: BTreeMap<String, usize> = SEVERITIES.into_iter().map(|s| (s.into(), 0)).collect();
        let mut reasons = BTreeMap::new();
        let mut models = BTreeMap::new();
        let mut matrix: BTreeMap<String, BTreeMap<String, usize>> =
            STATES.into_iter().map(|s| (s.into(), SEVERITIES.into_iter().map(|v| (v.into(), 0)).collect())).collect();
        for record in &self.snap.cases {
            bump(&mut states, record.state);
            bump(&mut severities, record.severity);
            bump(&mut reasons, reason_of(record).unwrap_or("none"));
            bump(&mut models, model_of(record).unwrap_or("none"));
            if let Some(row) = matrix.get_mut(record.state) {
                bump(row, record.severity);
            }
        }
        Ok(annotate(json!({"status": "offline_snapshot", "scope": "all_retained_active_cases_max1000",
            "total": self.snap.cases.len(), "states": states, "severities": severities, "reasons": reasons,
            "models": models, "state_severity": matrix, "degraded": false})))
    }

    fn case(&self, source: Source, event_id: &str, _: Instant) -> Result<Json, CaseError> {
        if source != Source::Active {
            return Err(CaseError::NotConfigured);
        }
        Ok(detail(self.find(event_id)?))
    }

    fn source_case(&self, source: Source, event_id: &str) -> Result<SourceCase, CaseError> {
        if source != Source::Active {
            return Err(CaseError::NotConfigured);
        }
        let record = self.find(event_id)?;
        Ok(SourceCase {
            state: record.state.to_owned(),
            attempts: i64::try_from(record.attempts).map_err(|_| CaseError::Format)?,
            body_digest: record.body_digest.clone(),
            result: None,
        })
    }
}
