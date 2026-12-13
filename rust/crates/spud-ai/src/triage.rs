//! Typed advisory decision stage (port of `triage.py` and `intake.priority`).
//!
//! It cannot discard an event or authorize action. Raw confidence never changes
//! priority or disposition until a held-out evaluation supports a calibration.

use crate::error::{AiError, AiResult, ensure};
use crate::util::{digest, exact_keys, finite_number, get_or_null, get_str, obj, str_array, unit_interval};
use spud_proto::{Map, Value};

/// Detector severities.
pub const SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];
/// Decision categories.
pub const CATEGORIES: [&str; 7] =
    ["discovery", "policy", "authentication", "malware", "lateral_movement", "other", "unknown"];

/// Python `intake.priority(event, now)`: rule severity stays intact; context is
/// evidence, never an automatic verdict.
pub fn priority(event: &Map, now: f64) -> AiResult<Value> {
    ensure(now.is_finite() && (0.0..=4_102_444_800.0).contains(&now), "invalid_timestamp")?;
    let severity = get_str(event, "detector_severity").ok_or(AiError::rejected("invalid_detector_severity"))?;
    let base: i64 = match severity {
        "low" => 25,
        "medium" => 50,
        "high" => 75,
        "critical" => 95,
        _ => return Err(AiError::rejected("invalid_detector_severity")),
    };
    let mut factors = vec![format!("detector_severity:{severity}")];
    let mut uncertainties: Vec<String> = Vec::new();
    let mdns = get_str(event, "transport") == Some("udp")
        && matches!(get_str(event, "dst_ip"), Some("224.0.0.251" | "ff02::fb"))
        && finite_number(get_or_null(event, "dst_port")) == Some(5353.0);
    if mdns {
        factors.push("mdns_destination_context".into());
        uncertainties.push("mDNS destination is consistent with discovery; payload is required to confirm.".into());
    }
    if get_str(event, "signature_id") == Some("2009967") {
        factors.push("p2p_policy_signature_2009967".into());
        uncertainties.push("A P2P signature match alone does not establish compromise or benign intent.".into());
    }
    let observed = finite_number(get_or_null(event, "observed_at")).ok_or(AiError::rejected("invalid_timestamp"))?;
    let age = now - observed;
    if age < -300.0 {
        uncertainties.push("Event timestamp is over five minutes in the future; check collector clock.".into());
    }
    if age > 86400.0 {
        uncertainties.push("Historical event; freshness must be verified before any response.".into());
    }
    uncertainties.push("No authenticated event-time asset mapping; containment is ineligible.".into());
    Ok(obj([
        ("score", Value::from(base)),
        ("floor", Value::from(base)),
        ("critical_bypass", Value::Bool(severity == "critical")),
        ("factors", str_array(factors)),
        ("uncertainties", str_array(uncertainties)),
        ("source_severity_preserved", Value::Bool(true)),
    ]))
}

/// The bridge contract's questions (`triage.QUESTIONS`).
pub fn questions() -> Value {
    obj([
        (
            "p_true_positive",
            Value::from(
                "Probability the alert represents the activity named by its detector, not proof of compromise.",
            ),
        ),
        (
            "p_policy_noise",
            Value::from("Probability this is expected activity under this home's policy, given limited evidence."),
        ),
        ("severity_band", str_array(["low", "medium", "high", "critical", "unknown"])),
        ("category", str_array(CATEGORIES)),
        ("abstain", Value::from("True when the evidence is insufficient or outside model competence.")),
    ])
}

/// The advisory decision model (the decision bridge in production).
pub trait DecisionScorer {
    /// Model label the answer must be bound to.
    fn model(&self) -> &str;
    /// Score one event with its rule context.
    fn score(&mut self, event: &Map, rule: &Value) -> AiResult<Value>;
}

/// The bridge request body (`DecisionBridge.score`). Our contract, not a claim
/// that any served model implements it.
pub fn decision_bridge_body(event: &Map, rule_context: &Value, model: &str) -> Value {
    let event_value = Value::Object(event.clone());
    obj([
        ("schema_version", Value::from(1)),
        ("model_id", Value::from(model)),
        ("event_digest", Value::from(digest(&event_value))),
        ("untrusted_event", event_value),
        ("rule_context", rule_context.clone()),
        ("questions", questions()),
    ])
}

/// Python `validate_answer(answer, event, expected_model)`.
pub fn validate_answer(answer: &Value, event: &Map, expected_model: &str) -> AiResult<Value> {
    let a = exact_keys(
        answer,
        &[
            "schema_version",
            "model_id",
            "event_digest",
            "p_true_positive",
            "p_policy_noise",
            "severity_band",
            "category",
            "abstain",
        ],
    )?;
    let bound = a.get("schema_version").and_then(Value::as_i64) == Some(1)
        && get_str(a, "model_id") == Some(expected_model)
        && get_str(a, "event_digest") == Some(digest(&Value::Object(event.clone())).as_str());
    ensure(bound, "decision_binding_mismatch")?;
    let abstain = a.get("abstain").and_then(Value::as_bool).ok_or(AiError::rejected("invalid_abstention"))?;
    for key in ["p_true_positive", "p_policy_noise"] {
        let value = get_or_null(a, key);
        if value.is_null() && abstain {
            continue;
        }
        ensure(unit_interval(value).is_some(), "invalid_probability")?;
    }
    let band_ok = matches!(get_str(a, "severity_band"), Some(b) if SEVERITIES.contains(&b) || b == "unknown");
    let category_ok = matches!(get_str(a, "category"), Some(c) if CATEGORIES.contains(&c));
    ensure(band_ok && category_ok, "invalid_decision_label")?;
    Ok(answer.clone())
}

/// Python `triage(event, now, decision_model)`. Never fails because of the
/// decision model: any model failure becomes `unavailable_or_invalid`.
pub fn triage(event: &Map, now: f64, decision_model: Option<&mut dyn DecisionScorer>) -> AiResult<Value> {
    let rule = priority(event, now)?;
    let score = get_or_null(rule.as_object().unwrap_or(&Map::new()), "score").clone();
    let critical = rule.get("critical_bypass").and_then(Value::as_bool) == Some(true);
    let decision = if critical {
        obj([("status", Value::from("bypassed_for_critical_alert"))])
    } else if let Some(model) = decision_model {
        let expected = model.model().to_owned();
        match model.score(event, &rule).and_then(|a| validate_answer(&a, event, &expected)) {
            Ok(answer) => {
                let abstained = answer.get("abstain").and_then(Value::as_bool) == Some(true);
                obj([("status", Value::from(if abstained { "abstained" } else { "scored" })), ("answer", answer)])
            }
            // Keep priority unchanged; raw confidence cannot suppress alerts.
            Err(_) => obj([
                ("status", Value::from("unavailable_or_invalid")),
                ("reason", Value::from("decision_stage_failed")),
            ]),
        }
    } else {
        obj([("status", Value::from("not_configured"))])
    };
    Ok(obj([
        ("rules", rule),
        ("decision", decision),
        ("effective_priority", score),
        ("disposition", Value::from("needs_investigation")),
        ("calibration", Value::from("unvalidated; scores are advisory only")),
        ("execution", Value::from("none")),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{eve_event, vectors};
    use crate::util::float;

    const NOW: f64 = 1_793_600_000.0; // test vectors; DecisionTests use NOW below

    struct Double {
        calls: usize,
        failure: bool,
        updates: Vec<(&'static str, Value)>,
    }

    impl Double {
        fn new(updates: Vec<(&'static str, Value)>) -> Self {
            Double { calls: 0, failure: false, updates }
        }
    }

    fn answer(item: &Map, updates: &[(&'static str, Value)]) -> Value {
        let mut a = crate::util::map([
            ("schema_version", Value::from(1)),
            ("model_id", Value::from("test-decision")),
            ("event_digest", Value::from(digest(&Value::Object(item.clone())))),
            ("p_true_positive", float(0.25)),
            ("p_policy_noise", float(0.8)),
            ("severity_band", Value::from("low")),
            ("category", Value::from("policy")),
            ("abstain", Value::Bool(false)),
        ]);
        for (k, v) in updates {
            a.insert((*k).to_owned(), v.clone());
        }
        Value::Object(a)
    }

    impl DecisionScorer for Double {
        fn model(&self) -> &str {
            "test-decision"
        }
        fn score(&mut self, event: &Map, _rule: &Value) -> AiResult<Value> {
            self.calls += 1;
            if self.failure {
                return Err(AiError::rejected("timeout_error"));
            }
            Ok(answer(event, &self.updates))
        }
    }

    /// Ported from test_pipeline.py::test_scores_do_not_downgrade_or_dispose
    #[test]
    fn test_scores_do_not_downgrade_or_dispose() {
        let item = eve_event();
        let mut d = Double::new(vec![("p_policy_noise", Value::from(1)), ("p_true_positive", Value::from(0))]);
        let result = triage(&item, NOW, Some(&mut d)).unwrap();
        assert_eq!(result.get("effective_priority"), priority(&item, NOW).unwrap().get("score"));
        assert_eq!(result.get("disposition").and_then(Value::as_str), Some("needs_investigation"));
        assert_eq!(result.get("decision").and_then(|d| d.get("status")).and_then(Value::as_str), Some("scored"));
    }

    /// Ported from test_pipeline.py::test_bad_probabilities_identity_schema_and_injection_rejected
    #[test]
    fn test_bad_probabilities_identity_schema_and_injection_rejected() {
        let item = eve_event();
        let updates: Vec<(&'static str, Value)> = vec![
            ("p_policy_noise", Value::from(2)),
            ("p_policy_noise", Value::Bool(true)),
            ("p_policy_noise", Value::Null),
            ("event_digest", Value::from("0".repeat(64))),
            ("model_id", Value::from("wrong")),
            ("schema_version", Value::Bool(true)),
            ("abstain", Value::from("false")),
            ("command", Value::from("reboot")),
            ("category", Value::from("run-shell")),
        ];
        for (k, v) in updates {
            let a = answer(&item, &[(k, v)]);
            assert!(validate_answer(&a, &item, "test-decision").is_err(), "{k}");
        }
        // NaN cannot even be represented in a Value; the strict parser rejects it.
        assert!(spud_proto::strict::parse(br#"{"p_true_positive":NaN}"#, &Default::default()).is_err());
    }

    /// Ported from test_pipeline.py::test_abstention_with_null_scores_is_retained
    #[test]
    fn test_abstention_with_null_scores_is_retained() {
        let mut d = Double::new(vec![
            ("abstain", Value::Bool(true)),
            ("p_true_positive", Value::Null),
            ("p_policy_noise", Value::Null),
        ]);
        let result = triage(&eve_event(), NOW, Some(&mut d)).unwrap();
        assert_eq!(result.get("decision").and_then(|d| d.get("status")).and_then(Value::as_str), Some("abstained"));
        assert_eq!(result.get("disposition").and_then(Value::as_str), Some("needs_investigation"));
    }

    /// Ported from test_pipeline.py::test_critical_bypasses_slow_decision_stage
    #[test]
    fn test_critical_bypasses_slow_decision_stage() {
        let mut item = eve_event();
        item.insert("detector_severity".into(), Value::from("critical"));
        let mut d = Double::new(vec![]);
        let result = triage(&item, NOW, Some(&mut d)).unwrap();
        assert_eq!(d.calls, 0);
        assert_eq!(
            result.get("decision").and_then(|d| d.get("status")).and_then(Value::as_str),
            Some("bypassed_for_critical_alert")
        );
    }

    /// Ported from test_pipeline.py::test_invalid_decision_falls_through_to_investigator (triage half)
    #[test]
    fn decision_failure_is_fixed_code_without_text() {
        let mut d = Double::new(vec![]);
        d.failure = true;
        let result = triage(&eve_event(), NOW, Some(&mut d)).unwrap();
        let text = crate::util::canonical(&result);
        assert!(text.contains("unavailable_or_invalid") && text.contains("decision_stage_failed"));
        assert!(!text.contains("timeout_error"));
    }

    #[test]
    fn priority_and_triage_match_python_vectors() {
        let v = vectors();
        for case in v.get("evidence_for").and_then(Value::as_array).unwrap() {
            let event = case.get("event").and_then(Value::as_object).unwrap();
            assert_eq!(&priority(event, NOW).unwrap(), case.get("priority").unwrap());
            assert_eq!(&triage(event, NOW, None).unwrap(), case.get("triage").unwrap());
        }
    }

    #[test]
    fn bridge_body_binds_event_digest() {
        let item = eve_event();
        let rule = priority(&item, NOW).unwrap();
        let body = decision_bridge_body(&item, &rule, "m");
        assert_eq!(body.get("event_digest").and_then(Value::as_str), Some(digest(&Value::Object(item)).as_str()));
    }
}
