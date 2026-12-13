//! Tests of the AI explanation and budget pane.

use super::*;
use serde_json::{Value, json};

fn full() -> Value {
    json!({
        "schema": AI_BUDGET_SCHEMA,
        "generated_at_unix": 1_765_000_000u64,
        "authority": "none",
        "performs_nothing": true,
        "line1": {
            "mode": "kev4b_3q", "thresholds_version": "kev4b_delta_v1", "status": "trial",
            "answered": 40, "would_clear": 12, "strict_would_clear": 9, "passed_on": 28,
            "context_guard": 5, "context_anomaly": 3,
            "leans": {"likely_routine": 10, "likely_suspicious": 6, "needs_triage": 24},
            "refused": 2, "faults": 1, "fault_codes": [{"code": "inference_deadline", "count": 1}],
            "budget": {"used": 42, "cap": 60, "unit": "calls_per_hour"}
        },
        "line2": {"status": "advice", "model": "second-line", "permit": "quiet_only", "serving_attested": true,
                  "performs_nothing": true, "authority": "none", "answered": 7,
                  "calls": {"used": 7, "cap": 20, "unit": "calls_per_hour"}},
        "line3": {"status": "trial", "model": "27B", "permit": "quiet_only", "serving_attested": false,
                  "performs_nothing": true, "authority": "none",
                  "calls": {"used": 3, "cap": 3, "unit": "calls_per_window"}},
        "admitted_evidence": [{"kind": "case", "reference": "case:0001"}, {"kind": "receipt", "reference": "sha256:ab12"}],
        "deterministic_findings": [{"code": "sg-privilege-denied-v1", "count": 2}],
        "limitations": ["Line 3 runs on a quiet permit only."]
    })
}

fn with(mut v: Value, pointer: &str, new: Value) -> Value {
    *v.pointer_mut(pointer).unwrap() = new;
    v
}

fn render(v: &Value) -> String {
    render_member(Some(&json!({"status": "available", "summary": v}))).unwrap().into_string()
}

fn refused(v: &Value) -> AiBudgetError {
    summary_from_value(v).unwrap_err()
}

#[test]
fn absent_member_draws_nothing() {
    assert!(render_member(None).is_none());
}

#[test]
fn full_summary_renders_every_part_with_fixed_disclosures() {
    let html = render(&full());
    for want in [
        "AI explanation and budget", NO_AUTHORITY, "Line 1: the front line", "Three questions",
        "kev4b_delta_v1", "Of those, held by ContextGuard", "Likely routine", "Needs triage",
        "inference_deadline", "42", "60", "calls this hour", "Line 2: the second opinion", "Advice only",
        "Line 3: the big-model trial", "27B", "Asked only while the shared model host is quiet",
        "cap reached", "Serving status not attested.", "Line 3 is shown as reported", "None: performs nothing",
        "case:0001", "sha256:ab12", "sg-privilege-denied-v1", "From the summary: Line 3 runs on a quiet permit only.",
        "does not authenticate the producer",
    ] {
        assert!(html.contains(want), "{want}");
    }
    for forbidden in ["<form", "<button", "<input", "<script", "<a ", " style=", "href="] {
        assert!(!html.contains(forbidden), "{forbidden}");
    }
}

#[test]
fn minimal_summary_says_not_reported_for_each_line() {
    let v = json!({"schema": AI_BUDGET_SCHEMA, "generated_at_unix": 0, "authority": "none", "performs_nothing": true});
    let html = render(&v);
    assert_eq!(html.matches("Not reported in this summary.").count(), 3);
    assert_eq!(html.matches("None listed.").count(), 2);
    assert!(!html.contains("Serving status not attested."));
}

#[test]
fn any_claim_of_authority_refuses_the_whole_pane() {
    assert_eq!(refused(&with(full(), "/authority", json!("operator"))), AUTHORITY);
    assert_eq!(refused(&with(full(), "/performs_nothing", json!(false))), AUTHORITY);
    assert_eq!(refused(&with(full(), "/line2/authority", json!("clear"))), AUTHORITY);
    assert_eq!(refused(&with(full(), "/line3/performs_nothing", json!(false))), AUTHORITY);
    let html = render(&with(full(), "/line3/authority", json!("isolate")));
    assert!(html.contains("could not be validated") && !html.contains("27B"));
}

#[test]
fn contradicting_counts_are_refused() {
    for (pointer, value) in [
        ("/line1/would_clear", json!(30)),           // 30 + 28 > 40
        ("/line1/strict_would_clear", json!(13)),    // > would_clear
        ("/line1/context_guard", json!(26)),         // 26 + 3 > 28
        ("/line1/leans/needs_triage", json!(25)),    // leans sum 41 > 40
        ("/line1/fault_codes", json!([{"code": "x", "count": 2}])), // > faults
        ("/line1/budget/cap", json!(0)),             // used with no cap
        ("/line1/passed_on", json!(29)),             // 12 + 29 > 40
    ] {
        let v = with(full(), pointer, value);
        assert_eq!(summary_from_value(&v).err(), Some(CONTRADICTION), "{pointer}");
    }
    // Overflowing sums never wrap into a pass.
    let v = with(with(full(), "/line1/would_clear", json!(u64::MAX)), "/line1/passed_on", json!(2));
    assert_eq!(refused(&v), CONTRADICTION);
    // The context-anomaly question does not exist in two-question mode.
    assert_eq!(refused(&with(full(), "/line1/mode", json!("legacy_2q"))), CONTRADICTION);
    let legacy = with(with(full(), "/line1/mode", json!("legacy_2q")), "/line1/context_anomaly", json!(0));
    let html = render(&legacy);
    assert!(html.contains("Two questions") && !html.contains("context-anomaly question"));
    // An "off" line answered nothing.
    assert_eq!(refused(&with(full(), "/line1/status", json!("off"))), CONTRADICTION);
    assert_eq!(refused(&with(full(), "/line2/status", json!("off"))), CONTRADICTION);
}

#[test]
fn unknown_codes_members_and_schemas_are_refused() {
    assert_eq!(refused(&with(full(), "/schema", json!("spudguard.ai_budget_summary/v2"))), UNSUPPORTED);
    assert_eq!(refused(&with(full(), "/line1/mode", json!("kev5"))), UNSUPPORTED);
    assert_eq!(refused(&with(full(), "/line2/status", json!("enforcing"))), UNSUPPORTED);
    assert_eq!(refused(&with(full(), "/line3/permit", json!("always"))), UNSUPPORTED);
    assert_eq!(refused(&with(full(), "/line1/budget/unit", json!("tokens"))), UNSUPPORTED);
    assert_eq!(refused(&with(full(), "/admitted_evidence/0/kind", json!("url"))), UNSUPPORTED);
    let mut extra = full();
    extra["line1"]["can_clear"] = json!(true);
    assert_eq!(refused(&extra), FORMAT);
    let mut extra = full();
    extra["actions"] = json!([]);
    assert_eq!(refused(&extra), FORMAT);
    // Floats are refused by the strict limits.
    assert_eq!(refused(&with(full(), "/line1/answered", json!(40.5))), BOUND);
}

#[test]
fn hostile_text_is_inert_and_codes_keep_a_narrow_alphabet() {
    // Codes and references outside the alphabet are refused outright.
    let long = "a".repeat(MAX_CODE_CHARS + 1);
    for bad in ["<script>", "a b", "x\u{202e}y", "", long.as_str()] {
        assert_eq!(refused(&with(full(), "/admitted_evidence/0/reference", json!(bad))), FORMAT, "{bad:?}");
        assert_eq!(refused(&with(full(), "/deterministic_findings/0/code", json!(bad))), FORMAT, "{bad:?}");
        assert_eq!(refused(&with(full(), "/line1/thresholds_version", json!(bad))), FORMAT, "{bad:?}");
    }
    // Free text is escaped and defanged: markup, controls, bidi overrides, zero-width marks.
    let text = "<img src=x onerror=alert(1)>\u{1b}[31m\u{202e}evil\u{200b}\"'&";
    let v = with(with(full(), "/limitations/0", json!(text)), "/line2/model", json!("<b>m\u{2066}</b>"));
    let html = render(&v);
    assert!(!html.contains("<img") && !html.contains("<b>") && !html.contains('\u{1b}'));
    assert!(!html.contains('\u{202e}') && !html.contains('\u{200b}') && !html.contains('\u{2066}'));
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;") && html.contains('\u{fffd}'));
    assert!(html.contains("&lt;b&gt;m\u{fffd}&lt;/b&gt;"));
    // A blank limitation is refused rather than drawn as an empty line.
    assert_eq!(refused(&with(full(), "/limitations/0", json!("   "))), FORMAT);
}

#[test]
fn list_caps_are_enforced() {
    let refs: Vec<Value> = (0..=MAX_EVIDENCE_REFS).map(|i| json!({"kind": "case", "reference": format!("c{i}")})).collect();
    assert_eq!(refused(&with(full(), "/admitted_evidence", json!(refs))), BOUND);
    let codes: Vec<Value> = (0..=MAX_FAULT_CODES).map(|i| json!({"code": format!("f{i}"), "count": 0})).collect();
    assert_eq!(refused(&with(full(), "/line1/fault_codes", json!(codes))), BOUND);
    let limits: Vec<Value> = (0..=MAX_LIMITATIONS).map(|i| json!(format!("l{i}"))).collect();
    assert_eq!(refused(&with(full(), "/limitations", json!(limits))), BOUND);
}

/// Every list at its cap, every string at the longest the strict limits admit, every character
/// the most expensive to escape: still inside the JSON limits and the markup ceiling.
#[test]
fn saturated_summary_fits_json_limits_and_html_ceiling() {
    let code = |i: usize| format!("{i:0>width$}", width = MAX_CODE_CHARS);
    let worst = "\"".repeat(AI_BUDGET_JSON_LIMITS.max_string_bytes);
    let mut v = full();
    v["admitted_evidence"] = json!((0..MAX_EVIDENCE_REFS).map(|i| json!({"kind": "receipt", "reference": code(i)})).collect::<Vec<_>>());
    v["deterministic_findings"] = json!((0..MAX_FINDINGS).map(|i| json!({"code": code(i), "count": u64::MAX})).collect::<Vec<_>>());
    v["limitations"] = json!((0..MAX_LIMITATIONS).map(|_| json!(worst)).collect::<Vec<_>>());
    v["line1"]["fault_codes"] = json!((0..MAX_FAULT_CODES).map(|i| json!({"code": code(i), "count": 0})).collect::<Vec<_>>());
    v["line2"]["model"] = json!("\"".repeat(MAX_LABEL_CHARS));
    v["line3"]["model"] = json!("\"".repeat(MAX_LABEL_CHARS));
    let bytes = serde_json::to_vec(&v).unwrap();
    assert!(bytes.len() <= MAX_AI_BUDGET_JSON_BYTES, "{}", bytes.len());
    assert!(summary_from_bytes(&bytes).is_ok());
    let html = render(&v);
    assert!(html.len() <= MAX_AI_BUDGET_HTML_BYTES, "{}", html.len());
    assert!(html.contains("AI explanation and budget") && !html.contains("could not be validated"));
}

#[test]
fn oversize_and_malformed_bytes_are_refused() {
    assert_eq!(summary_from_bytes(&vec![b' '; MAX_AI_BUDGET_JSON_BYTES + 1]).unwrap_err(), BOUND);
    assert_eq!(summary_from_bytes(b"{\"schema\":").unwrap_err(), BOUND);
    // Duplicate members are refused by the strict parser.
    assert_eq!(summary_from_bytes(br#"{"authority":"none","authority":"all"}"#).unwrap_err(), BOUND);
    // A value in memory is held to the same limits as file bytes.
    let deep = (0..20).fold(json!(1), |v, _| json!([v]));
    assert_eq!(refused(&with(full(), "/limitations", deep)), BOUND);
}

#[test]
fn member_envelopes_fail_closed_with_fixed_words() {
    let ok = member(Ok(serde_json::to_vec(&full()).unwrap()));
    assert_eq!(ok["status"], "available");
    assert_eq!(member(Err(Unavailable::Missing)), json!({"status": "unavailable", "reason": "snapshot_missing"}));
    assert_eq!(member(Err(Unavailable::Unreadable))["reason"], "snapshot_unreadable");
    assert_eq!(member(Ok(b"[]".to_vec()))["reason"], "snapshot_invalid");
    let words = |m: Value| render_member(Some(&m)).unwrap().into_string();
    assert!(words(member(Err(Unavailable::Missing))).contains("file is missing"));
    assert!(words(member(Err(Unavailable::Unreadable))).contains("could not be read as a private file"));
    assert!(words(member(Ok(b"{}".to_vec()))).contains("was refused"));
    // Malformed envelopes, and an unknown reason, never echo their input.
    for m in [json!(null), json!("x"), json!({"status": "available"}), json!({"status": "unavailable", "reason": "<i>x</i>"}),
              json!({"status": "unavailable", "summary": full()})] {
        let html = words(m);
        assert!(html.contains("The AI summary is not shown.") && !html.contains("<i>") && !html.contains("27B"));
    }
}

/// A line 1 that is off from answers, refusals, faults and spent calls alike.
fn line1_off() -> Value {
    let mut v = full();
    v["line1"] = json!({
        "mode": "kev4b_3q", "status": "off", "answered": 0, "would_clear": 0, "strict_would_clear": 0,
        "passed_on": 0, "context_guard": 0, "refused": 0, "faults": 0,
        "budget": {"used": 0, "cap": 60, "unit": "calls_per_hour"}
    });
    v
}

/// Pass 2 #3: an "off" line 1 reports no faults and no used calls, as lines 2 and 3 already must.
#[test]
fn off_line1_with_faults_or_used_calls_is_refused() {
    assert!(summary_from_value(&line1_off()).is_ok());
    assert!(render(&line1_off()).contains("Off"));
    assert_eq!(refused(&with(line1_off(), "/line1/faults", json!(1))), CONTRADICTION);
    assert_eq!(refused(&with(line1_off(), "/line1/budget/used", json!(1))), CONTRADICTION);
    assert_eq!(refused(&with(line1_off(), "/line1/refused", json!(1))), CONTRADICTION);
    // Not off: the same counts are fine.
    assert!(summary_from_value(&with(with(line1_off(), "/line1/status", json!("faulted")), "/line1/faults", json!(1))).is_ok());
}

/// Pass 2 #8: more used than the cap is a contradiction; a zero cap with nothing used is drawn as a
/// zero cap, not "cap reached"; a blank model label is refused.
#[test]
fn budget_edges_and_blank_model_labels() {
    for (pointer, used) in [("/line1/budget/used", 61), ("/line2/calls/used", 21), ("/line3/calls/used", 4)] {
        assert_eq!(refused(&with(full(), pointer, json!(used))), CONTRADICTION, "{pointer}");
    }
    // A cap reached exactly is still drawn and still warned.
    assert!(render(&full()).contains("cap reached"));
    // Zero of zero: neutral, never "cap reached".
    let mut zero = with(full(), "/line3/calls", json!({"used": 0, "cap": 0, "unit": "calls_per_window"}));
    zero = with(zero, "/line1/budget/used", json!(1));
    let html = render(&zero);
    assert!(html.contains("zero cap") && !html.contains("cap reached"), "{html}");
    for blank in ["", " ", "\t\n", "\u{3000}"] {
        assert_eq!(refused(&with(full(), "/line2/model", json!(blank))), FORMAT, "{blank:?}");
    }
    assert!(render(&with(full(), "/line2/model", json!(" 27B "))).contains("27B"));
}

/// Pass 2 #7: an envelope is exactly two members; extra, missing or contradictory siblings fail
/// closed without drawing the pane.
#[test]
fn envelopes_with_extra_or_contradictory_members_fail_closed() {
    let words = |m: Value| render_member(Some(&m)).unwrap().into_string();
    assert!(words(json!({"status": "available", "summary": full()})).contains("27B"));
    for m in [
        json!({"status": "available", "summary": full(), "reason": "snapshot_missing"}),
        json!({"status": "available", "summary": full(), "authority": "all"}),
        json!({"status": "unavailable", "reason": "snapshot_missing", "summary": full()}),
        json!({"status": "unavailable", "reason": "snapshot_unreadable", "extra": 1}),
        json!({"status": "unavailable"}),
        json!({"status": "unavailable", "reason": "snapshot_other"}),
        json!({"status": "unavailable", "reason": 1}),
        json!({"summary": full(), "reason": "snapshot_missing"}),
        json!({}),
    ] {
        let html = words(m.clone());
        assert!(html.contains("could not be validated") && !html.contains("27B") && !html.contains("file is missing"), "{m}");
    }
    assert_eq!(envelope(&json!({"status": "unavailable", "reason": "snapshot_invalid"}), "summary"), Envelope::Unavailable(Unavailable::Invalid));
    assert_eq!(envelope(&json!({"status": "available", "summary": 1}), "summary"), Envelope::Available(&json!(1)));
    assert_eq!(envelope(&json!({"status": "available", "manifest": 1}), "summary"), Envelope::Malformed);
}
