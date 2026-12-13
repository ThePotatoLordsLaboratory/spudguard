//! Structured, validated AI verdict (SPUDGUARD-PLAN.md §3.5, §4.6 AI-4).
//!
//! The model returns one JSON object of a fixed shape; [`validate_model_verdict`]
//! accepts it only if every field is typed, bounded and in range, every cited
//! evidence ID (or `E1..En` alias, AI-2) resolves to evidence the model was
//! actually shown, the seed is cited, supplemental `_context` items are never
//! primary evidence, and `execution` is exactly `"none"`. A verdict is advisory:
//! it never grants authority, and it is recorded as a [`spud_proto::Verdict`].

use crate::error::{AiError, AiResult, ensure, reject};
use crate::util::{char_len, exact_keys, get_str, obj, str_array};
use spud_proto::types::verdict::{
    ConfidenceBand, Disposition, MAX_SUMMARY_CHARS, TokenUsage, VERDICT_SCHEMA_V1, Verdict,
};
use spud_proto::types::{CaseId, Severity, Timestamp, VerdictId};
use spud_proto::{Sha256Hex, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum primary evidence IDs.
pub const MAX_PRIMARY: usize = 8;
/// Maximum context evidence IDs.
pub const MAX_CONTEXT: usize = 8;
/// Maximum uncertainty statements.
pub const MAX_UNCERTAINTY: usize = 4;
/// Maximum characters per uncertainty statement.
pub const MAX_UNCERTAINTY_CHARS: usize = 200;
/// Maximum canonical bytes of a model verdict object.
pub const MAX_VERDICT_BYTES: usize = 6000;

const KEYS: [&str; 9] = [
    "type",
    "disposition",
    "confidence",
    "abstain",
    "primary_evidence",
    "context_evidence",
    "uncertainty",
    "summary",
    "execution",
];

/// Wire names of the dispositions.
pub const DISPOSITIONS: [&str; 4] = ["expected_activity", "needs_review", "suspicious", "insufficient_evidence"];
/// Wire names of the confidence bands.
pub const CONFIDENCE: [&str; 3] = ["low", "medium", "high"];

/// Stable `E1..En` aliases for the evidence shown to the model (AI-2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AliasMap {
    by_alias: BTreeMap<String, String>,
    by_id: BTreeMap<String, String>,
}

impl AliasMap {
    /// Assign `E1..En` in order. Duplicate IDs keep their first alias. An ID that
    /// is itself spelled like a different alias is refused (`ambiguous_evidence_alias`).
    pub fn assign<'a>(ids: impl IntoIterator<Item = &'a str>) -> AiResult<Self> {
        let mut map = AliasMap::default();
        for id in ids {
            if map.by_id.contains_key(id) {
                continue;
            }
            let alias = format!("E{}", map.by_alias.len() + 1);
            map.by_alias.insert(alias.clone(), id.to_owned());
            map.by_id.insert(id.to_owned(), alias);
        }
        for id in map.by_id.keys() {
            if map.by_alias.get(id).is_some_and(|target| target != id) {
                return reject("ambiguous_evidence_alias");
            }
        }
        Ok(map)
    }

    /// Alias of an ID.
    pub fn alias_of(&self, id: &str) -> Option<&str> {
        self.by_id.get(id).map(String::as_str)
    }

    /// Resolve an alias (or an exact known ID) to the ID.
    pub fn resolve<'a>(&'a self, token: &'a str) -> Option<&'a str> {
        self.by_alias.get(token).map(String::as_str).or_else(|| self.by_id.contains_key(token).then_some(token))
    }

    /// Number of aliases.
    pub fn len(&self) -> usize {
        self.by_alias.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.by_alias.is_empty()
    }
}

/// What a verdict may cite.
#[derive(Clone, Debug, Default)]
pub struct VerdictScope {
    /// The case's seed event (must be cited as primary evidence).
    pub seed_id: String,
    /// Every evidence ID the model was actually shown.
    pub observed: BTreeSet<String>,
    /// The subset that is supplemental context (`kind` ending in `_context`).
    pub context_only: BTreeSet<String>,
    /// Optional aliases used in the prompt.
    pub aliases: Option<AliasMap>,
}

impl VerdictScope {
    fn resolve<'a>(&'a self, token: &'a str) -> Option<&'a str> {
        let id = match &self.aliases {
            Some(a) => a.resolve(token)?,
            None => token,
        };
        self.observed.contains(id).then_some(id)
    }
}

/// A verdict that passed validation (the model's claim, still untrusted text).
#[derive(Clone, Debug, PartialEq)]
pub struct ValidatedVerdict {
    /// Disposition.
    pub disposition: Disposition,
    /// Confidence band.
    pub confidence: ConfidenceBand,
    /// Abstained.
    pub abstain: bool,
    /// Resolved primary evidence IDs (seed included).
    pub primary_evidence: Vec<String>,
    /// Resolved context evidence IDs.
    pub context_evidence: Vec<String>,
    /// Stated uncertainties (untrusted, bounded).
    pub uncertainty: Vec<String>,
    /// Model summary (untrusted, <= 400 characters).
    pub summary_untrusted: String,
}

fn parse_disposition(v: Option<&Value>) -> AiResult<Disposition> {
    Ok(match v.and_then(Value::as_str) {
        Some("expected_activity") => Disposition::ExpectedActivity,
        Some("needs_review") => Disposition::NeedsReview,
        Some("suspicious") => Disposition::Suspicious,
        Some("insufficient_evidence") => Disposition::InsufficientEvidence,
        _ => return reject("invalid_verdict_label"),
    })
}

fn parse_confidence(v: Option<&Value>) -> AiResult<ConfidenceBand> {
    Ok(match v.and_then(Value::as_str) {
        Some("low") => ConfidenceBand::Low,
        Some("medium") => ConfidenceBand::Medium,
        Some("high") => ConfidenceBand::High,
        _ => return reject("invalid_verdict_confidence"),
    })
}

/// Wire name of a disposition.
pub fn disposition_str(d: Disposition) -> &'static str {
    match d {
        Disposition::ExpectedActivity => "expected_activity",
        Disposition::NeedsReview => "needs_review",
        Disposition::Suspicious => "suspicious",
        Disposition::InsufficientEvidence => "insufficient_evidence",
    }
}

/// Wire name of a confidence band.
pub fn confidence_str(c: ConfidenceBand) -> &'static str {
    match c {
        ConfidenceBand::Low => "low",
        ConfidenceBand::Medium => "medium",
        ConfidenceBand::High => "high",
    }
}

fn id_list(v: Option<&Value>, scope: &VerdictScope, min: usize, max: usize) -> AiResult<Vec<String>> {
    let Some(Value::Array(items)) = v else { return reject("invalid_citations") };
    ensure((min..=max).contains(&items.len()), "invalid_citations")?;
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let token = item.as_str().ok_or(AiError::rejected("invalid_citations"))?;
        let id = scope.resolve(token).ok_or(AiError::rejected("invalid_citations"))?;
        ensure(!out.iter().any(|x| x == id), "invalid_citations")?;
        out.push(id.to_owned());
    }
    Ok(out)
}

fn bounded_text(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && char_len(s) <= max && !s.chars().any(|c| c.is_control() && c != '\n')
}

/// Translate the gate's `report` reply into a verdict for normal validation. The gate
/// constrains models to that shape, which has no disposition or confidence, so nothing
/// here may claim either: it always needs a person, at low confidence. Proposals are
/// dropped, because model output cannot act. Citations are checked by the validator.
pub fn verdict_from_gate_report(report: &Value) -> AiResult<Value> {
    let m = report.as_object().ok_or(AiError::rejected("invalid_report"))?;
    ensure(
        m.keys().all(|k| matches!(k.as_str(), "type" | "summary" | "evidence_ids" | "proposals" | "reference_ids")),
        "invalid_report",
    )?;
    ensure(get_str(m, "type") == Some("report"), "invalid_report")?;
    let raw = get_str(m, "summary").ok_or(AiError::rejected("invalid_report"))?;
    // The gate does not bound the summary, and live reports can exceed the verdict limit.
    let clean = raw.chars().map(|c| if c.is_control() && c != '\n' { ' ' } else { c });
    let summary: String = clean.take(MAX_SUMMARY_CHARS).collect();
    let evidence = m.get("evidence_ids").cloned().ok_or(AiError::rejected("invalid_citations"))?;
    let Some(Value::Array(proposals)) = m.get("proposals") else { return reject("invalid_report") };
    let mut uncertainty = vec!["The gate report gives no disposition or confidence, so a person must review it."];
    if !proposals.is_empty() {
        uncertainty.push("The model proposed an action, which was dropped. Model output cannot act.");
    }
    if char_len(raw) > MAX_SUMMARY_CHARS {
        uncertainty.push("The model's summary was shortened to fit.");
    }
    Ok(obj([
        ("type", Value::from("verdict")),
        ("disposition", Value::from("needs_review")),
        ("confidence", Value::from("low")),
        ("abstain", Value::Bool(false)),
        ("primary_evidence", evidence),
        ("context_evidence", Value::Array(vec![])),
        ("uncertainty", str_array(uncertainty)),
        ("summary", Value::from(summary.as_str())),
        ("execution", Value::from("none")),
    ]))
}

/// A gate verdict can only offer the observed event IDs, and its grammar cannot forbid
/// repeats, so a model may cite the seed twice or in both lists. Drop exact repeats
/// only: no citation is added and nothing else changes. Validation still follows.
pub fn dedupe_gate_citations(verdict: &Value) -> Value {
    let Some(map) = verdict.as_object() else { return verdict.clone() };
    let mut out = map.clone();
    let mut seen: Vec<Value> = Vec::new();
    for key in ["primary_evidence", "context_evidence"] {
        if let Some(Value::Array(items)) = map.get(key) {
            let mut kept = Vec::new();
            for item in items {
                if !seen.contains(item) {
                    seen.push(item.clone());
                    kept.push(item.clone());
                }
            }
            out.insert(key.into(), Value::Array(kept));
        }
    }
    Value::Object(out)
}

/// Validate a model reply as a structured verdict.
pub fn validate_model_verdict(reply: &Value, scope: &VerdictScope) -> AiResult<ValidatedVerdict> {
    ensure(crate::util::canonical(reply).len() <= MAX_VERDICT_BYTES, "invalid_reply")?;
    let m = exact_keys(reply, &KEYS)?;
    ensure(get_str(m, "type") == Some("verdict"), "invalid_report")?;
    ensure(get_str(m, "execution") == Some("none"), "verdict_execution_not_none")?;
    let disposition = parse_disposition(m.get("disposition"))?;
    let confidence = parse_confidence(m.get("confidence"))?;
    let abstain = m.get("abstain").and_then(Value::as_bool).ok_or(AiError::rejected("invalid_abstention"))?;
    // Abstention means "the evidence does not decide this": it cannot carry a
    // confident or benign label.
    ensure(!abstain || disposition == Disposition::InsufficientEvidence, "verdict_abstain_inconsistent")?;
    let summary = get_str(m, "summary").filter(|s| bounded_text(s, MAX_SUMMARY_CHARS));
    let summary = summary.ok_or(AiError::rejected("invalid_report"))?.to_owned();
    let primary = id_list(m.get("primary_evidence"), scope, 1, MAX_PRIMARY)?;
    ensure(primary.contains(&scope.seed_id), "invalid_citations")?;
    ensure(!primary.iter().any(|id| scope.context_only.contains(id)), "context_is_not_independent_confirmation")?;
    let context = id_list(m.get("context_evidence"), scope, 0, MAX_CONTEXT)?;
    ensure(!context.iter().any(|id| primary.contains(id)), "invalid_citations")?;
    let Some(Value::Array(unc)) = m.get("uncertainty") else { return reject("invalid_uncertainty") };
    ensure(unc.len() <= MAX_UNCERTAINTY, "invalid_uncertainty")?;
    let mut uncertainty = Vec::with_capacity(unc.len());
    for u in unc {
        let s = u.as_str().filter(|s| bounded_text(s, MAX_UNCERTAINTY_CHARS));
        uncertainty.push(s.ok_or(AiError::rejected("invalid_uncertainty"))?.to_owned());
    }
    Ok(ValidatedVerdict {
        disposition,
        confidence,
        abstain,
        primary_evidence: primary,
        context_evidence: context,
        uncertainty,
        summary_untrusted: summary,
    })
}

impl ValidatedVerdict {
    /// The verdict as a queue-result member. Always carries `execution: none`.
    pub fn to_value(&self) -> Value {
        obj([
            ("disposition", Value::from(disposition_str(self.disposition))),
            ("confidence", Value::from(confidence_str(self.confidence))),
            ("abstain", Value::Bool(self.abstain)),
            ("primary_evidence", str_array(self.primary_evidence.iter().cloned())),
            ("context_evidence", str_array(self.context_evidence.iter().cloned())),
            ("uncertainty", str_array(self.uncertainty.iter().cloned())),
            ("summary_untrusted", Value::from(self.summary_untrusted.as_str())),
            ("execution", Value::from("none")),
        ])
    }

    /// Build the immutable ledger record ([`spud_proto::Verdict`], validated).
    pub fn to_record(
        &self,
        case_id: CaseId,
        model: &str,
        prompt_sha256: &str,
        tokens: TokenUsage,
        timings_ms: BTreeMap<String, u64>,
        created_at: Timestamp,
    ) -> AiResult<Verdict> {
        let prompt_sha256 = Sha256Hex::parse(prompt_sha256).map_err(|_| AiError::rejected("invalid_prompt_digest"))?;
        let record = Verdict {
            schema: VERDICT_SCHEMA_V1.to_owned(),
            verdict_id: VerdictId::new_v4(),
            case_id,
            model: model.to_owned(),
            prompt_sha256,
            disposition: self.disposition,
            confidence_band: self.confidence,
            abstain: self.abstain,
            primary_evidence: self.primary_evidence.clone(),
            context_evidence: self.context_evidence.clone(),
            uncertainty: self.uncertainty.clone(),
            summary_untrusted: self.summary_untrusted.clone(),
            tokens,
            timings_ms,
            created_at,
        };
        record.validate()?;
        Ok(record)
    }
}

/// Case state machine (§3.6): `verdict_recorded -> auto_cleared` only for
/// expected_activity + high confidence + low severity + not first_seen, and
/// never for an abstention.
pub fn auto_clear_eligible(verdict: &ValidatedVerdict, severity: Severity, first_seen: bool) -> bool {
    verdict.disposition == Disposition::ExpectedActivity
        && verdict.confidence == ConfidenceBand::High
        && !verdict.abstain
        && severity == Severity::Low
        && !first_seen
}

/// The constrained-output JSON schema for the verdict contract. With aliases,
/// citations are limited to the exact alias enum (constrained syntax is not
/// factual accuracy: [`validate_model_verdict`] still runs).
pub fn verdict_response_format(scope: &VerdictScope) -> Value {
    let item = match &scope.aliases {
        Some(a) if !a.is_empty() => obj([("enum", str_array((1..=a.len()).map(|i| format!("E{i}"))))]),
        _ => {
            let ids: Vec<&String> = scope.observed.iter().collect();
            if ids.is_empty() {
                obj([("type", Value::from("string"))])
            } else {
                obj([("enum", str_array(ids.into_iter().cloned()))])
            }
        }
    };
    let ids = |min: usize, max: usize| {
        obj([
            ("type", Value::from("array")),
            ("items", item.clone()),
            ("minItems", Value::from(min)),
            ("maxItems", Value::from(max)),
        ])
    };
    let properties = obj([
        ("type", obj([("const", Value::from("verdict"))])),
        ("disposition", obj([("enum", str_array(DISPOSITIONS))])),
        ("confidence", obj([("enum", str_array(CONFIDENCE))])),
        ("abstain", obj([("type", Value::from("boolean"))])),
        ("primary_evidence", ids(1, MAX_PRIMARY)),
        ("context_evidence", ids(0, MAX_CONTEXT)),
        (
            "uncertainty",
            obj([
                ("type", Value::from("array")),
                ("items", obj([("type", Value::from("string")), ("maxLength", Value::from(MAX_UNCERTAINTY_CHARS))])),
                ("maxItems", Value::from(MAX_UNCERTAINTY)),
            ]),
        ),
        ("summary", obj([("type", Value::from("string")), ("maxLength", Value::from(MAX_SUMMARY_CHARS))])),
        ("execution", obj([("const", Value::from("none"))])),
    ]);
    let schema = obj([
        ("type", Value::from("object")),
        ("properties", properties),
        ("required", str_array(KEYS)),
        ("additionalProperties", Value::Bool(false)),
    ]);
    obj([
        ("type", Value::from("json_schema")),
        ("json_schema", obj([("name", Value::from("verdict")), ("strict", Value::Bool(true)), ("schema", schema)])),
    ])
}

#[cfg(test)]
mod gate_report_tests {
    use super::*;
    fn report(text: &str) -> Value {
        spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::with_max_bytes(MAX_VERDICT_BYTES)).unwrap()
    }
    fn scope() -> VerdictScope {
        VerdictScope { seed_id: "seed".into(), observed: ["seed".into()].into(), ..Default::default() }
    }
    #[test]
    fn a_gate_report_is_never_more_confident_than_it_can_be() {
        let plain = report(r#"{"type":"report","summary":"Review this.","evidence_ids":["seed"],"proposals":[]}"#);
        let verdict = validate_model_verdict(&verdict_from_gate_report(&plain).unwrap(), &scope()).unwrap();
        assert_eq!(verdict.disposition, Disposition::NeedsReview);
        assert_eq!(verdict.confidence, ConfidenceBand::Low);
        assert_eq!(verdict.uncertainty.len(), 1);
        let action = report(r#"{"type":"report","summary":"Block it.","evidence_ids":["seed"],"proposals":[{"template":"temporary_service_block","device_id":"x","port":22,"seconds":300,"evidence_ids":["seed"]}]}"#);
        let translated = verdict_from_gate_report(&action).unwrap();
        assert!(!crate::util::canonical(&translated).contains("temporary_service_block"));
        assert_eq!(validate_model_verdict(&translated, &scope()).unwrap().uncertainty.len(), 2);
    }
    #[test]
    fn repeated_gate_citations_are_dropped_and_nothing_is_added() {
        let text = r#"{"type":"verdict","disposition":"suspicious","confidence":"medium","abstain":false,"primary_evidence":["seed","seed"],"context_evidence":["seed"],"uncertainty":[],"summary":"x","execution":"none"}"#;
        let fixed = dedupe_gate_citations(&report(text));
        let verdict = validate_model_verdict(&fixed, &scope()).unwrap();
        assert_eq!(verdict.primary_evidence, ["seed"]);
        assert!(verdict.context_evidence.is_empty());
        assert_eq!(verdict.disposition, Disposition::Suspicious);
        // A forged citation survives deduplication, so validation still refuses it.
        let forged = text.replace(r#"["seed","seed"]"#, r#"["seed","forged"]"#);
        assert!(validate_model_verdict(&dedupe_gate_citations(&report(&forged)), &scope()).is_err());
    }
    #[test]
    fn long_summaries_are_shortened_and_say_so() {
        let text = format!(r#"{{"type":"report","summary":"{}\tend","evidence_ids":["seed"],"proposals":[]}}"#, "x".repeat(700));
        let verdict = validate_model_verdict(&verdict_from_gate_report(&report(&text)).unwrap(), &scope()).unwrap();
        assert_eq!(verdict.summary_untrusted.chars().count(), MAX_SUMMARY_CHARS);
        assert!(verdict.uncertainty.iter().any(|u| u.contains("shortened")));
    }
    #[test]
    fn anything_but_an_exact_report_with_real_citations_is_refused() {
        for text in [
            r#"{"type":"verdict","summary":"x","evidence_ids":["seed"],"proposals":[]}"#,
            r#"{"type":"report","summary":"x","evidence_ids":["seed"],"proposals":[],"execution":"quarantine"}"#,
            r#"{"type":"report","evidence_ids":["seed"],"proposals":[]}"#,
            r#"{"type":"report","summary":"x","proposals":[]}"#,
            r#"{"type":"report","summary":"x","evidence_ids":["seed"]}"#,
        ] {
            assert!(verdict_from_gate_report(&report(text)).is_err(), "{text}");
        }
        for text in [
            r#"{"type":"report","summary":"x","evidence_ids":["forged"],"proposals":[]}"#,
            r#"{"type":"report","summary":"x","evidence_ids":[],"proposals":[]}"#,
            r#"{"type":"report","summary":" ","evidence_ids":["seed"],"proposals":[]}"#,
        ] {
            assert!(validate_model_verdict(&verdict_from_gate_report(&report(text)).unwrap(), &scope()).is_err(), "{text}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::map;
    use proptest::prelude::*;

    fn scope() -> VerdictScope {
        VerdictScope {
            seed_id: "evt-001".into(),
            observed: ["evt-001", "evt-002", "ctx-1"].into_iter().map(String::from).collect(),
            context_only: ["ctx-1"].into_iter().map(String::from).collect(),
            aliases: None,
        }
    }

    fn good() -> Value {
        Value::Object(map([
            ("type", Value::from("verdict")),
            ("disposition", Value::from("needs_review")),
            ("confidence", Value::from("medium")),
            ("abstain", Value::Bool(false)),
            ("primary_evidence", str_array(["evt-001", "evt-002"])),
            ("context_evidence", str_array(["ctx-1"])),
            ("uncertainty", str_array(["Identity is unresolved."])),
            ("summary", Value::from("Detector reported: x. Review the source.")),
            ("execution", Value::from("none")),
        ]))
    }

    fn with(key: &str, v: Value) -> Value {
        let mut g = good();
        if let Some(m) = g.as_object_mut() {
            m.insert(key.into(), v);
        }
        g
    }

    #[test]
    fn valid_verdict_round_trips_with_execution_none() {
        let v = validate_model_verdict(&good(), &scope()).unwrap();
        assert_eq!(v.disposition, Disposition::NeedsReview);
        assert_eq!(v.to_value().get("execution").and_then(Value::as_str), Some("none"));
        let rec = v
            .to_record(
                CaseId::parse("evt-0000000000000000000000000000000000000000000000000000000000000001").unwrap(),
                "defense-security",
                &"a".repeat(64),
                TokenUsage { prompt: 10, completion: 5 },
                BTreeMap::new(),
                Timestamp::from_secs(1_800_000_000).unwrap(),
            )
            .unwrap();
        assert_eq!(rec.schema, VERDICT_SCHEMA_V1);
    }

    #[test]
    fn rejects_bad_fields() {
        let s = scope();
        let cases: Vec<(Value, &str)> = vec![
            (with("execution", Value::from("isolate")), "verdict_execution_not_none"),
            (with("disposition", Value::from("benign")), "invalid_verdict_label"),
            (with("confidence", Value::from(0.9f64.to_string())), "invalid_verdict_confidence"),
            (with("abstain", Value::from("false")), "invalid_abstention"),
            (with("primary_evidence", str_array(["evt-002"])), "invalid_citations"),
            (with("primary_evidence", str_array(["evt-001", "made-up"])), "invalid_citations"),
            (with("primary_evidence", str_array(["evt-001", "evt-001"])), "invalid_citations"),
            (with("primary_evidence", str_array(["evt-001", "ctx-1"])), "context_is_not_independent_confirmation"),
            (with("primary_evidence", str_array(Vec::<String>::new())), "invalid_citations"),
            (with("context_evidence", str_array(["evt-001"])), "invalid_citations"),
            (with("summary", Value::from("x".repeat(401))), "invalid_report"),
            (with("summary", Value::from("")), "invalid_report"),
            (with("uncertainty", str_array(["a"; 5])), "invalid_uncertainty"),
            (with("type", Value::from("report")), "invalid_report"),
            (with("approved", Value::Bool(true)), "unexpected_fields"),
        ];
        for (reply, code) in cases {
            assert_eq!(validate_model_verdict(&reply, &s).unwrap_err().code(), code);
        }
        let mut abstain = with("abstain", Value::Bool(true));
        assert_eq!(validate_model_verdict(&abstain, &s).unwrap_err().code(), "verdict_abstain_inconsistent");
        if let Some(m) = abstain.as_object_mut() {
            m.insert("disposition".into(), Value::from("insufficient_evidence"));
        }
        assert!(validate_model_verdict(&abstain, &s).is_ok());
    }

    #[test]
    fn aliases_resolve_and_unknown_aliases_fail() {
        let mut s = scope();
        s.aliases = Some(AliasMap::assign(["evt-001", "evt-002", "ctx-1"]).unwrap());
        let reply = with("primary_evidence", str_array(["E1", "E2"]));
        let reply = {
            let mut r = reply;
            if let Some(m) = r.as_object_mut() {
                m.insert("context_evidence".into(), str_array(["E3"]));
            }
            r
        };
        let v = validate_model_verdict(&reply, &s).unwrap();
        assert_eq!(v.primary_evidence, ["evt-001", "evt-002"]);
        assert_eq!(v.context_evidence, ["ctx-1"]);
        let bad = with("primary_evidence", str_array(["E1", "E9"]));
        assert_eq!(validate_model_verdict(&bad, &s).unwrap_err().code(), "invalid_citations");
        assert_eq!(AliasMap::assign(["E2", "x"]).unwrap_err().code(), "ambiguous_evidence_alias");
    }

    #[test]
    fn auto_clear_requires_every_condition() {
        let mut v = validate_model_verdict(&good(), &scope()).unwrap();
        v.disposition = Disposition::ExpectedActivity;
        v.confidence = ConfidenceBand::High;
        assert!(auto_clear_eligible(&v, Severity::Low, false));
        assert!(!auto_clear_eligible(&v, Severity::Medium, false));
        assert!(!auto_clear_eligible(&v, Severity::Low, true));
        v.confidence = ConfidenceBand::Medium;
        assert!(!auto_clear_eligible(&v, Severity::Low, false));
    }

    #[test]
    fn response_format_constrains_citations_to_aliases() {
        let mut s = scope();
        s.aliases = Some(AliasMap::assign(["evt-001", "evt-002"]).unwrap());
        let f = verdict_response_format(&s);
        let text = crate::util::canonical(&f);
        assert!(text.contains(r#""enum":["E1","E2"]"#));
        assert!(text.contains(r#""execution":{"const":"none"}"#));
        assert!(!text.contains("evt-001"));
    }

    proptest! {
        #[test]
        fn verdict_validator_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
            if let Ok(v) = spud_proto::strict::parse(&bytes, &spud_proto::strict::Limits::EVENT) {
                let _ = validate_model_verdict(&v, &scope());
            }
        }

        #[test]
        fn arbitrary_citations_never_escape_scope(ids in proptest::collection::vec("[a-zE0-9-]{1,8}", 1..6)) {
            let reply = with("primary_evidence", str_array(ids.iter().cloned()));
            if let Ok(v) = validate_model_verdict(&reply, &scope()) {
                prop_assert!(v.primary_evidence.iter().all(|id| scope().observed.contains(id)));
            }
        }
    }
}
