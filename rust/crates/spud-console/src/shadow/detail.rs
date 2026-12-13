//! Per-case detail, model status and coverage from a shadow snapshot.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value as Json;
use spud_proto::types::{CaseId, EventId};
use spud_remediate::RemediationProposal;
use spud_remediate::proposal::PROPOSAL_LIMITS;
use spud_store::fs::{ModeRule, check_private_dir, read_private_file_bounded};

use super::{CaseRecord, Snapshot};
use crate::census::CensusFile;
use crate::sources::{
    AiReview, CaseDetailSource, CaseFile, CoverageReport, CoverageSource, EvalState, EvidenceItem, ModelSource,
    ModelStatus, PendingDecision, ProfileView, Reading, ReviewVerdict, RoleStatus, TimelineEntry, TimelineKind, Why,
};
use crate::validate::clean_text;
use crate::views::case_page::{FixGlance, fix_glance};

const MAX_PROPOSAL_FILES: usize = 256;
const MAX_CITED: usize = 16;
const MAX_EVIDENCE_ITEMS: usize = 32;

// ------------------------------------------------------------------ models

/// Model status from `model-profiles.json`: digests only. A replay records no
/// profile names, roles or test results, so those stay unknown.
#[derive(Clone, Debug)]
pub(super) struct ShadowModels {
    snap: Arc<Snapshot>,
}

impl ShadowModels {
    pub(super) fn new(snap: Arc<Snapshot>) -> Self {
        ShadowModels { snap }
    }
}

impl ModelSource for ShadowModels {
    fn models(&self) -> Reading<ModelStatus> {
        let total = self.snap.profiles.len();
        let roles = self
            .snap
            .profiles
            .iter()
            .enumerate()
            .map(|(index, digest)| RoleStatus {
                job: format!("Setup {} of {total}", index + 1),
                active: ProfileView {
                    name: format!("unnamed setup {}", digest.get(..12).unwrap_or(digest)),
                    // The replay constructed no real model transport (see the case reviews).
                    external: false,
                    eval: EvalState::Unknown,
                },
                shadow: None,
                fallbacks: Vec::new(),
                fallback_in_use: false,
            })
            .collect();
        Reading::Available(ModelStatus { generated_at: 0.0, roles, roles_recorded: false })
    }
}

// ---------------------------------------------------------------- coverage

/// Detection coverage: the rule census (when configured) plus what this run saw.
#[derive(Clone, Debug)]
pub(super) struct ShadowCoverage {
    snap: Arc<Snapshot>,
    census: Option<PathBuf>,
}

impl ShadowCoverage {
    pub(super) fn new(snap: Arc<Snapshot>, census: Option<PathBuf>) -> Self {
        ShadowCoverage { snap, census }
    }
}

impl CoverageSource for ShadowCoverage {
    fn coverage(&self) -> Reading<CoverageReport> {
        // Counts of written rules come only from the census. Without one they are unknown.
        let Some(path) = &self.census else { return Reading::Unavailable(Why::NotRecorded) };
        let Reading::Available(mut report) = CensusFile::new(path.clone()).coverage() else {
            return Reading::Unavailable(Why::ReadFailed);
        };
        let run = &self.snap.run;
        let matched = run.replay.iter().filter(|e| !e.rule_ids.is_empty()).count();
        report.limitations.push(format!(
            "This replay: {matched} of {} source alerts matched a rule; {} rule-engine capacity gap(s).",
            run.events, run.coverage_gaps
        ));
        if run.parity_checked {
            report.limitations.push(format!("Compared with a recorded Python run: {} difference(s).", run.differences));
        } else {
            report.limitations.push("No recorded Python run was compared.".into());
        }
        Reading::Available(report)
    }
}

// -------------------------------------------------------------------- cases

/// Timeline, evidence, review and proposal for each stored case.
#[derive(Clone, Debug)]
pub(super) struct ShadowCaseDetail {
    snap: Arc<Snapshot>,
}

impl ShadowCaseDetail {
    pub(super) fn new(snap: Arc<Snapshot>) -> Self {
        ShadowCaseDetail { snap }
    }
}

fn text(value: Option<&Json>, limit: usize) -> Option<String> {
    value.and_then(Json::as_str).map(|s| clean_text(s, limit))
}

fn timeline(snap: &Snapshot, record: &CaseRecord) -> Vec<TimelineEntry> {
    let event = &record.event;
    let signature = text(event.get("signature"), 160).unwrap_or_default();
    let rule_id = text(event.get("signature_id"), 40).unwrap_or_default();
    let mut out = vec![TimelineEntry {
        source_seq: None,
        received_at: Some(record.created),
        event_at: event.get("observed_at").and_then(Json::as_f64),
        kind: TimelineKind::Detected,
        text: format!("Source alert: {signature} (source rule {rule_id}), recorded severity {}.", record.severity),
    }];
    let source_digest = event.get("source_digest").and_then(Json::as_str);
    if let Some(replay) = snap.run.replay.iter().find(|e| Some(e.source_digest.as_str()) == source_digest)
        && !replay.rule_ids.is_empty()
    {
        let severity = replay.rule_severity.as_deref().map_or(String::new(), |s| format!(", rule severity {s}"));
        out.push(TimelineEntry {
            source_seq: None,
            received_at: Some(record.created),
            event_at: None,
            kind: TimelineKind::Finding,
            text: format!("Replay rules matched: {}{severity}.", replay.rule_ids.join(", ")),
        });
    }
    if let Some(result) = &record.result {
        let status = result.get("status").and_then(Json::as_str).unwrap_or("unknown");
        let how = if snap.run.model_transport_fake_only {
            "A stand-in test model answered; no real model was used."
        } else {
            "The model used was not recorded."
        };
        out.push(TimelineEntry {
            source_seq: None,
            received_at: Some(record.updated),
            event_at: None,
            kind: TimelineKind::AiReview,
            text: format!("Review status: {}. {how}", clean_text(status, 40)),
        });
    }
    if let Some((state, created)) = &record.notification {
        out.push(TimelineEntry {
            source_seq: None,
            received_at: Some(*created),
            event_at: None,
            kind: TimelineKind::Notified,
            text: format!(
                "A test phone-alert candidate was written to a local file (state: {}). Nothing was sent to a phone.",
                clean_text(state, 20)
            ),
        });
    }
    out
}

/// A one-line, bounded description of a recorded context record.
fn context_line(record: &Json) -> String {
    let get = |k: &str| record.get(k).filter(|v| v.is_string() || v.is_number()).map(|v| match v {
        Json::String(s) => clean_text(s, 64),
        other => other.to_string(),
    });
    if let (Some(from), Some(to)) = (get("orig_h").or_else(|| get("src_addr")), get("resp_h").or_else(|| get("dst_addr"))) {
        let port = get("resp_p").or_else(|| get("dst_port")).map(|p| format!(":{p}")).unwrap_or_default();
        let proto = get("transport").or_else(|| get("proto")).unwrap_or_default();
        let kind = get("kind").map(|k| format!("{k}, ")).unwrap_or_default();
        return format!("{kind}{from} to {to}{port} {proto}").trim_end().to_owned();
    }
    "Context record in an unrecognised shape.".to_owned()
}

fn context_id(value: &Json) -> String {
    spud_proto::Value::try_from(value.clone())
        .map(|v| format!("ctx-{}", spud_proto::digest::digest_value(&v).as_str()))
        .unwrap_or_else(|_| "ctx-unhashable".to_owned())
}

fn evidence(snap: &Snapshot, record: &CaseRecord) -> Vec<EvidenceItem> {
    let event = &record.event;
    let mut out = vec![EvidenceItem {
        id: record.id.clone(),
        source: "source alert (operator import, identity not verified)".into(),
        text: format!(
            "{} (source rule {}), category {}, sensor id claim {}.",
            text(event.get("signature"), 160).unwrap_or_default(),
            text(event.get("signature_id"), 40).unwrap_or_default(),
            text(event.get("category"), 80).unwrap_or_default(),
            text(event.get("source_metadata").and_then(|m| m.get("agent_id_claim")), 8).unwrap_or_default(),
        ),
        observed_at: event.get("observed_at").and_then(Json::as_f64),
    }];
    let Some(item) = event.get("source_digest").and_then(Json::as_str).and_then(|d| snap.evidence.get(d)) else {
        return out;
    };
    for envelope in item.get("context").and_then(Json::as_array).into_iter().flatten().take(8) {
        let inner = envelope.get("record").unwrap_or(envelope);
        out.push(EvidenceItem {
            id: context_id(envelope),
            source: "recorded network context (association not verified)".into(),
            text: context_line(inner),
            observed_at: inner.get("ts").and_then(Json::as_f64),
        });
    }
    for hit in item.get("intel_context").and_then(Json::as_array).into_iter().flatten().take(8) {
        out.push(EvidenceItem {
            id: context_id(hit),
            source: "threat-intelligence match".into(),
            text: clean_text(&hit.to_string(), 240),
            observed_at: None,
        });
    }
    if let Some(triage) = item.get("triage") {
        out.push(EvidenceItem {
            id: "triage".into(),
            source: "advisory triage score (not validated)".into(),
            text: format!(
                "Priority {}, disposition {}.",
                triage.get("effective_priority").and_then(Json::as_i64).map_or("unknown".into(), |p| p.to_string()),
                text(triage.get("disposition"), 40).unwrap_or_else(|| "unknown".into()),
            ),
            observed_at: None,
        });
    }
    out.truncate(MAX_EVIDENCE_ITEMS);
    out
}

fn ai_review(snap: &Snapshot, record: &CaseRecord) -> Option<AiReview> {
    let result = record.result.as_ref()?;
    let status = result.get("status").and_then(Json::as_str);
    let verdict = result.get("verdict").and_then(Json::as_object);
    let disposition = verdict.and_then(|v| v.get("disposition")).and_then(Json::as_str);
    let verdict_kind = match (status, disposition) {
        (Some("investigated"), Some("suspicious")) => ReviewVerdict::Suspicious,
        (Some("investigated"), Some("expected_activity")) => ReviewVerdict::Benign,
        // "needs a person to look" is not the AI deciding anything.
        (Some("investigated"), Some("needs_review" | "insufficient_evidence")) => ReviewVerdict::InsufficientEvidence,
        _ => ReviewVerdict::Incomplete,
    };
    let cited = ["primary_evidence", "context_evidence"]
        .iter()
        .filter_map(|k| verdict.and_then(|v| v.get(*k)).and_then(Json::as_array))
        .flatten()
        .filter_map(Json::as_str)
        .take(MAX_CITED)
        .map(|s| clean_text(s, 128))
        .collect();
    let summary = text(verdict.and_then(|v| v.get("summary_untrusted")).or(result.get("summary_untrusted")), 800)
        .or_else(|| text(result.get("reason"), 80).map(|r| format!("No review. Reason: {r}.")))
        .unwrap_or_else(|| "No explanation was recorded.".into());
    Some(AiReview {
        model: if snap.run.model_transport_fake_only {
            "stand-in test model (no real model was used)".into()
        } else {
            "model not recorded".into()
        },
        verdict: verdict_kind,
        cited,
        summary,
        fallback_used: false,
        eval: EvalState::Unknown,
        reviewed_at: Some(record.updated),
    })
}

/// Stored proposals: `<dir>/proposals/rp-*.json`, the layout `spud_remediate::store` writes.
/// `Unavailable(NotRecorded)` when the replay has no proposal store at all.
fn stored_proposals(root: &Path) -> Reading<Vec<(EventId, i64, Vec<u8>)>> {
    let dir = root.join("proposals");
    match std::fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Reading::Unavailable(Why::NotRecorded),
        Err(_) => return Reading::Unavailable(Why::ReadFailed),
        Ok(_) => {}
    }
    if check_private_dir(&dir).is_err() {
        return Reading::Unavailable(Why::ReadFailed);
    }
    let Ok(entries) = std::fs::read_dir(&dir) else { return Reading::Unavailable(Why::ReadFailed) };
    let mut names: Vec<String> = Vec::new();
    for entry in entries.take(MAX_PROPOSAL_FILES + 1) {
        let Ok(entry) = entry else { return Reading::Unavailable(Why::ReadFailed) };
        if let Some(name) = entry.file_name().to_str()
            && name.starts_with("rp-")
            && name.ends_with(".json")
        {
            names.push(name.to_owned());
        }
    }
    if names.len() > MAX_PROPOSAL_FILES {
        return Reading::Unavailable(Why::ReadFailed);
    }
    names.sort();
    let mut found = Vec::new();
    for name in names {
        let Ok(bytes) =
            read_private_file_bounded(&dir.join(&name), PROPOSAL_LIMITS.max_bytes as u64, ModeRule::ExactlyOwnerRw)
        else {
            return Reading::Unavailable(Why::ReadFailed);
        };
        // Which case does it name? Then the full per-case checks must pass for that case.
        let Ok(draft) = spud_proto::from_slice::<RemediationProposal>(&bytes, &PROPOSAL_LIMITS) else { continue };
        let Some(case) = draft.case_ids.first() else { continue };
        let Some(event) = case.as_event().cloned() else { continue };
        if let Ok(checked) = RemediationProposal::parse_for_case(case, &bytes) {
            found.push((event, checked.created_at, bytes));
        }
    }
    Reading::Available(found)
}

impl CaseDetailSource for ShadowCaseDetail {
    fn case_file(&self, event: &EventId) -> CaseFile {
        let Some(record) = self.snap.cases.iter().find(|c| c.id == event.as_str()) else {
            let gone = Why::ReadFailed;
            return CaseFile {
                timeline: Reading::Unavailable(gone),
                evidence: Reading::Unavailable(gone),
                ai_review: Reading::Unavailable(gone),
                quarantine: Reading::Unavailable(gone),
                proposal: Reading::Unavailable(gone),
            };
        };
        let proposal = match stored_proposals(&self.snap.root) {
            Reading::Unavailable(why) => Reading::Unavailable(why),
            Reading::Available(all) => Reading::Available(
                all.into_iter()
                    .filter(|(e, _, _)| e == event)
                    .max_by_key(|(_, created, _)| *created)
                    .map(|(_, _, bytes)| bytes),
            ),
        };
        CaseFile {
            timeline: Reading::Available(timeline(&self.snap, record)),
            evidence: Reading::Available(evidence(&self.snap, record)),
            ai_review: Reading::Available(ai_review(&self.snap, record)),
            // Containment is performed by response components. A replay has none.
            quarantine: Reading::Unavailable(Why::NotRecorded),
            proposal,
        }
    }

    fn pending_decisions(&self) -> Reading<Vec<PendingDecision>> {
        let all = match stored_proposals(&self.snap.root) {
            Reading::Available(all) => all,
            Reading::Unavailable(why) => return Reading::Unavailable(why),
        };
        let mut out = Vec::new();
        for (event, _, bytes) in all {
            if !self.snap.cases.iter().any(|c| c.id == event.as_str()) {
                continue;
            }
            let Ok(card) = spud_remediate::decision_card::project(&CaseId::from_event(&event), Some(&bytes)) else {
                continue;
            };
            if let FixGlance::Plan { actions, tasks } = fix_glance(&card) {
                let what = if actions.is_empty() { format!("{tasks} job(s) for you") } else { actions.join(", ") };
                out.push(PendingDecision { event, summary: format!("Suggested fix: {what}") });
            }
        }
        Reading::Available(out)
    }
}
