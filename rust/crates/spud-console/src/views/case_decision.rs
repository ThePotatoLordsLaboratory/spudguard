//! Owner-private explicit offline case summary plus the complete typed card.
//! The caller obtains detail through Api::case(Source::Active, event.as_str())
//! backed by OfflineCaseStore and explicitly chooses its immutable DecisionCard.
//! JSON flags are consistency claims, never caller/source authentication.
//! No discovery, I/O, clocks, controls, route or current-observation admission.

use maud::{Markup, html};
use serde_json::{Map, Value};
use spud_proto::{digest::Sha256Hex, types::{CaseId, EventId}};
use spud_remediate::decision_card::DecisionCard;

use crate::{cases::{SEVERITIES, STATES}, logic::Tone};
use super::{card as summary_card, decision_card::render_for_case, fold, notice};

/// Ceiling on the COMPLETE returned markup, including every card obligation.
/// This engineering bound is not measured resource or maximum-render proof.
pub const MAX_CASE_SUMMARY_HTML_BYTES: usize = 128 * 1024;

// Current Api.case composition: root 17 keys, projected event <=23, digests 6,
// provenance 15. Use headroom, not the spec's optional 32/32/16/32 proposal.
// Event is the finite cases::EVENT_FIELDS projection plus five detail fields,
// not a copy of Alert::extra or the complete normalized event. These ceilings
// cover current producers; they do not promise arbitrary future schema parity.
const MAX_DETAIL_KEYS: usize = 64;
const MAX_EVENT_KEYS: usize = 128;
const MAX_DIGEST_KEYS: usize = 32;
const MAX_PROVENANCE_KEYS: usize = 64;

/// Fixed log-safe refusal; never retains input, parser details or nested errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct CaseDecisionViewError {
    code: &'static str,
}

impl CaseDecisionViewError {
    /// Stable safe code only.
    pub fn code(&self) -> &'static str { self.code }
}

fn object(value: Option<&Value>, max: usize) -> Result<&Map<String, Value>, CaseDecisionViewError> {
    let obj = value.and_then(Value::as_object)
        .ok_or(CaseDecisionViewError { code: "case_decision_detail_format" })?;
    if obj.len() > max {
        return Err(CaseDecisionViewError { code: "case_decision_detail_bound" });
    }
    Ok(obj)
}

fn text_is(obj: &Map<String, Value>, key: &str, expected: &str) -> bool {
    obj.get(key).and_then(Value::as_str) == Some(expected)
}

fn flag_is(obj: &Map<String, Value>, key: &str, expected: bool) -> bool {
    obj.get(key).and_then(Value::as_bool) == Some(expected)
}

/// Summary facts checked for selection/envelope consistency only.
/// Borrowed identity and typed/allowlisted scalars convey no source authority.
pub(crate) struct CheckedCaseSummary<'a> {
    pub(crate) selected_event: &'a EventId,
    pub(crate) state: &'static str,
    pub(crate) severity: &'static str,
    pub(crate) attempts: u64,
    pub(crate) body_digest: Sha256Hex,
}

/// The original summary validation prefix, with the same check/error order.
/// Does not render, walk unknown subtrees or authenticate the caller/source.
/// Additional views must validate their own additional fields AFTER this check.
pub(crate) fn check_case_summary_consistency<'a>(
    selected_case: &'a CaseId,
    detail: &Value,
) -> Result<CheckedCaseSummary<'a>, CaseDecisionViewError> {
    let selected_event = selected_case.as_event()
        .ok_or(CaseDecisionViewError { code: "unsupported_selected_case" })?;
    let root = object(Some(detail), MAX_DETAIL_KEYS)?;
    let event = object(root.get("event"), MAX_EVENT_KEYS)?;
    let digests = object(root.get("record_digests"), MAX_DIGEST_KEYS)?;
    let provenance = object(root.get("provenance_limitations"), MAX_PROVENANCE_KEYS)?;

    let detail_event = event.get("event_id").and_then(Value::as_str)
        .and_then(|s| EventId::parse(s).ok())
        .ok_or(CaseDecisionViewError { code: "case_decision_detail_format" })?;
    if &detail_event != selected_event {
        return Err(CaseDecisionViewError { code: "case_decision_event_mismatch" });
    }

    // Fixed-depth, known-key checks only. Missing/wrong-type values refuse.
    // Deliberately do not visit generated_at, offline_review, model/context/result
    // or any other unknown scalar/subtree, even to serialize or clone them.
    let supported = text_is(root, "mode", "snapshot")
        && text_is(root, "source", "active")
        && text_is(root, "execution", "none")
        && ["offline_only", "test_only", "evidence_read_only", "operator_review_required"]
            .into_iter().all(|key| flag_is(root, key, true))
        && flag_is(event, "test_event", true)
        && text_is(provenance, "schema", "spudguard.offline-console-provenance.v1")
        && text_is(provenance, "source", "explicit_offline_manager")
        && ["device_authenticated", "live_collection_verified", "real_inference_verified",
            "real_publication_verified", "phone_delivery_verified"]
            .into_iter().all(|key| flag_is(provenance, key, false))
        && text_is(provenance, "health", "unknown")
        && text_is(provenance, "source_coverage", "unqualified")
        && flag_is(digests, "body_digest_verified", true)
        && flag_is(digests, "result_digest_authenticated", false);
    if !supported {
        return Err(CaseDecisionViewError { code: "case_decision_envelope_unsupported" });
    }

    // Copy only fixed allowlisted state/severity, a small integer and exact IDs.
    let state = STATES.into_iter().find(|s| text_is(root, "state", s))
        .ok_or(CaseDecisionViewError { code: "case_decision_summary_invalid" })?;
    let severity = SEVERITIES.into_iter().find(|s| text_is(event, "detector_severity", s))
        .ok_or(CaseDecisionViewError { code: "case_decision_summary_invalid" })?;
    let attempts = root.get("attempts").and_then(Value::as_u64).filter(|n| *n <= 3)
        .ok_or(CaseDecisionViewError { code: "case_decision_summary_invalid" })?;
    let body_digest = digests.get("body_digest").and_then(Value::as_str)
        .and_then(|s| Sha256Hex::parse(s).ok())
        .ok_or(CaseDecisionViewError { code: "case_decision_summary_invalid" })?;

    Ok(CheckedCaseSummary { selected_event, state, severity, attempts, body_digest })
}

/// Compose only after exact selected/detail/card identity and supported claims
/// agree. Archive/raw CaseStore detail and UUID/group selections are unsupported.
/// This checks the spec's offline-active Api.case envelope, not the full event
/// body, its digest, a caller's authenticity, or current effect/freshness/coverage.
/// The established source adapter separately binds body digest and EventId.
///
/// No plan is inferred from detail/model/result/state. For an unavailable plan,
/// the caller must explicitly supply project(selected_case, None)'s typed card.
/// On any refusal no successful fragment is returned, including on size refusal;
/// the complete renderer fragment is never filtered, truncated or replaced.
pub fn summary_with_card(
    selected_case: &CaseId,
    detail: &Value,
    card: &DecisionCard,
) -> Result<Markup, CaseDecisionViewError> {
    let CheckedCaseSummary { selected_event, state, severity, attempts, body_digest } =
        check_case_summary_consistency(selected_case, detail)?;

    // Reuse the sole reviewed renderer and its exact card-selection comparison.
    // Propagate only its known fixed codes, never a formatted/nested error.
    let card_fragment = render_for_case(selected_case, card).map_err(|error| {
        CaseDecisionViewError { code: match error.code() {
            "unsupported_selected_case" => "unsupported_selected_case",
            "decision_card_case_mismatch" => "decision_card_case_mismatch",
            _ => "decision_card_view_format",
        } }
    })?;

    let combined = html! {
        (summary_card("Offline case summary", Some("Private, read-only review"), html! {
            (notice(Tone::Unknown, "Offline test record",
                "Read-only evidence. Execution is unavailable; operator review is required."))
            p { "Freshness is not evaluated. Live collection, device identity, real inference, publication and phone delivery are unverified. Health is unknown; coverage is unqualified." }
            (fold(None, "Stored record details", html! {
                dl.kv {
                    div.kv-row { dt { "Case ID" } dd { code { (selected_event.as_str()) } } }
                    div.kv-row { dt { "Stored processing status" } dd { (state) } }
                    div.kv-row { dt { "Processing attempts" } dd { (attempts) } }
                    div.kv-row { dt { "Recorded detector severity" } dd { (severity) } }
                    div.kv-row { dt { "Recorded body hash" } dd { code { (body_digest.as_str()) } } }
                }
                p { "Severity, processing status and attempts describe this stored record. They do not confirm a host's current condition or recovery." }
                p { "The source adapter reports that it checked the body hash. Source identity, authenticity and result integrity have not been independently verified here; matching record fields does not establish them." }
                p { "Any fix plan must be supplied separately. This page does not create a plan from model output or case status. Target identity, containment, approval, recovery, release and credential safety remain unverified or unavailable in the complete card below." }
                p.fine { "Private review. Sharing requires a separate sanitized export. Matching IDs or hashes grants no permission to execute a fix or release a target." }
            }))
        }))
        (card_fragment)
    };
    // Inspect Maud's complete owned output only. Do not construct raw HTML or
    // truncate safety sections. Allocation precedes this success-bound check.
    if combined.0.len() > MAX_CASE_SUMMARY_HTML_BYTES {
        return Err(CaseDecisionViewError { code: "case_decision_html_bound" });
    }
    Ok(combined)
}
