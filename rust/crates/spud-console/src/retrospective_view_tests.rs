//! Tests for the "Related cases" card. Reports are made by hand in the shape
//! `spud_cases::retrospective` writes; made-up ids, documentation addresses only.

use serde_json::{Value as Json, json};

use super::*;

fn id(c: char) -> String {
    format!("evt-{}", c.to_string().repeat(64))
}

fn case(c: char) -> Json {
    json!({
        "case_id": id(c), "state": "complete", "severity": "high",
        "original_verdict": {"status": format!("status-{c}"), "reason": "review_required"},
        "opened_at": 1_700_000_000.5, "clock_uncertainty": false, "source_clock_untrusted": false,
        "evidence_available": true, "record_digest": "1".repeat(64),
        "evidence_count": 1, "evidence_considered": 1, "evidence_digest": "2".repeat(64),
        "evidence_refs": [id(c)], "indicators_considered": 2, "indicators_rejected": 0, "invalid_timestamps": 0
    })
}

fn link(kind: &str, value: &str, cases: &[char]) -> Json {
    json!({
        "kind": kind, "value": value, "case_ids": cases.iter().map(|c| id(*c)).collect::<Vec<_>>(),
        "supporting_evidence_refs": cases.iter().map(|c| json!({"case_id": id(*c), "evidence_ref": id(*c)})).collect::<Vec<_>>(),
        "refs_truncated": false, "clock_ordering_uncertain": kind == "overlapping_time_window"
    })
}

fn report(cases: &[char], links: Vec<Json>) -> Json {
    json!({
        "schema": REPORT_SCHEMA, "statement": REPORT_STATEMENT,
        "selected_case_ids": cases.iter().map(|c| id(*c)).collect::<Vec<_>>(),
        "duplicates_removed": 0, "time_window_secs": 900,
        "link_kinds": ["shared_source_ip", "shared_asset", "shared_rule_id", "shared_principal", "shared_artifact_digest", "overlapping_time_window"],
        "cases": cases.iter().map(|c| case(*c)).collect::<Vec<_>>(),
        "missing_case_ids": [], "unavailable_case_ids": [], "links": links,
        "incomplete": false, "bounds_hit": [], "execution": "none"
    })
}

/// The report's bytes with its digest filled in, as the producer does.
fn sealed(report: &Json) -> Vec<u8> {
    let mut report = report.clone();
    let Ok(Value::Object(map)) = strict::parse(&serde_json::to_vec(&report).unwrap(), &LIMITS) else { panic!("an object") };
    report["report_digest"] = json!(digest_excluding(&map, "report_digest").as_str());
    serde_json::to_vec(&report).unwrap()
}

fn run(report: &Json) -> std::result::Result<RelatedCases, &'static str> {
    project(&id('a'), &sealed(report)).map_err(|e| e.code())
}

fn page(r: &RelatedCases) -> String {
    render_related_cases(Some(r), CaseLinks::Page).into_string()
}

fn incomplete(mut report: Json, bounds: Json) -> Json {
    report["incomplete"] = json!(true);
    report["bounds_hit"] = bounds;
    report
}

#[test]
fn nothing_asked_for_shows_nothing() {
    assert_eq!(render_related_cases(None, CaseLinks::Page).into_string(), "");
}

#[test]
fn a_report_with_no_links_says_so_within_its_limits() {
    let r = run(&report(&['a', 'b'], vec![])).unwrap();
    assert!(!r.incomplete_at_bound() && r.bounds().is_empty());
    assert_eq!(r.cases().len(), 1);
    assert!(r.cases()[0].reasons().is_empty());
    let html = page(&r);
    assert!(html.contains("No shared recorded fact found.") && html.contains("covers only the selected cases"), "{html}");
    assert!(html.contains("Selected cases with nothing shared (1)"));
    assert!(!html.contains("incomplete_at_bound") && !html.contains("not proof"), "{html}");
}

#[test]
fn a_related_case_lists_every_reason_and_keeps_its_own_verdict() {
    let links = vec![
        link("shared_source_ip", "198.51.100.7", &['a', 'b', 'c']),
        link("shared_asset", "unit-7", &['b', 'c']),
        link("shared_rule_id", "rule-5710", &['a', 'b']),
        link("shared_artifact_digest", &"f".repeat(64), &['a', 'b']),
        link("overlapping_time_window", "within_900s", &['a', 'b']),
    ];
    let r = run(&report(&['a', 'b', 'c'], links)).unwrap();
    let kinds: Vec<_> = r.cases().iter().map(|c| c.reasons().iter().map(Reason::kind).collect::<Vec<_>>()).collect();
    use LinkKind::*;
    assert_eq!(kinds, [vec![SharedSourceIp, SharedRuleId, SharedArtifactDigest, OverlappingTimeWindow], vec![SharedSourceIp]]);
    assert_eq!(r.cases()[0].verdict(), Some("status-b · reason: review_required"));
    let window = r.cases()[0].reasons().last().unwrap();
    assert!(window.clock_ordering_uncertain() && window.value() == "within 15 min of each other");
    let html = page(&r);
    for want in [
        "share a recorded fact with this one: 2 of 2.",
        "<strong>Same source address</strong>: [redacted-ip]",
        "<strong>Same rule</strong>: rule-5710",
        "<strong>Same file digest</strong>",
        "<strong>Close in time</strong>: within 15 min of each other. Clocks may disagree; this says nothing about which came first.",
        "Its own verdict, unchanged: status-b · reason: review_required",
        "Its own verdict, unchanged: status-c · reason: review_required",
        "Links only between the other selected cases: 1.",
        "Cases are listed by id, not by time.",
        "A link does not merge cases",
        "2023-11-14 22:13:20 UTC",
    ] {
        assert!(html.contains(want), "{want}: {html}");
    }
    assert!(html.contains(&format!("<a href=\"/cases/{}\">", id('b'))), "{html}");
    assert!(!html.contains("unit-7") && !html.contains("status-a"), "only what concerns this case: {html}");
    for bad in ["<form", "<script", "<button", "style="] {
        assert!(!html.contains(bad), "{bad}");
    }
    assert!(!render_related_cases(Some(&r), CaseLinks::None).into_string().contains("href="));
}

#[test]
fn an_incomplete_report_says_so_with_every_kind_of_reason() {
    let mut rep = report(&['a', 'b', 'c', 'd', 'e'], vec![]);
    rep["cases"] = json!([case('a'), case('b'), case('c')]);
    rep["missing_case_ids"] = json!([id('d')]);
    rep["unavailable_case_ids"] = json!([id('e')]);
    rep["cases"][1]["evidence_available"] = json!(false);
    let bounds = json!([
        {"reason": "missing_case", "case_id": id('d')},
        {"reason": "archived_evidence_unavailable", "case_id": id('b')},
        {"reason": "evidence_unreadable", "case_id": id('e')},
        {"reason": "indicators_unavailable", "case_id": id('a'), "kind": "shared_principal", "unavailable": "store_lacks_principal_fields"},
        {"reason": "indicators_unavailable", "case_id": id('b'), "kind": "shared_principal", "unavailable": "store_lacks_principal_fields"},
        {"reason": "indicators_unavailable", "case_id": id('b'), "kind": "shared_asset", "unavailable": "stored_asset_claim_incomplete"},
        {"reason": "indicators_unavailable", "case_id": id('b'), "kind": "shared_asset", "unavailable": "store_lacks_non_wazuh_asset_fields"},
        {"reason": "indicators_unavailable", "case_id": id('b'), "kind": "shared_artifact_digest", "unavailable": "store_lacks_artifact_digest_fields"},
        {"reason": "evidence_bound_hit", "case_id": id('c'), "supplied": 70, "kept": 64},
        {"reason": "indicator_bound_hit", "case_id": id('c'), "found": 65, "kept": 64},
        {"reason": "ref_bound_hit", "kind": "shared_source_ip", "value": "198.51.100.9", "found": 40, "kept": 32},
        {"reason": "link_bound_hit", "found": 300, "kept": 128}
    ]);
    let r = run(&incomplete(rep, bounds)).unwrap();
    assert!(r.incomplete_at_bound());
    assert_eq!(r.bounds().len(), 11, "{:?}", r.bounds());
    assert_eq!(r.bounds()[0], "300 links were found and only 128 are in the report.");
    let html = page(&r);
    for want in [
        "incomplete_at_bound",
        "a case or link that is not listed may still exist",
        "That is not proof that there is none",
        "&quot;Same account&quot; cannot be checked for 2 of the selected cases: the stored record has no account name.",
        "&quot;Same source address&quot;: links that list only some of their evidence: 1.",
        "Its evidence could not be read here.",
        "Selected, not found:",
        "Selected, evidence not readable here:",
    ] {
        assert!(html.contains(want), "{want}: {html}");
    }
    for c in ['d', 'e'] {
        assert!(html.contains(&id(c)));
    }
    assert!(!html.contains("198.51.100.9"), "{html}");
}

#[test]
fn a_report_that_lost_its_incomplete_mark_is_refused() {
    let lies = |edit: fn(&mut Json)| {
        let mut rep = report(&['a', 'b'], vec![link("shared_rule_id", "r1", &['a', 'b'])]);
        edit(&mut rep);
        run(&rep).unwrap_err()
    };
    let edits: [fn(&mut Json); 6] = [
        |r| r["bounds_hit"] = json!([{"reason": "link_bound_hit", "found": 300, "kept": 128}]),
        |r| r["incomplete"] = json!(true),
        |r| r["cases"][1]["evidence_available"] = json!(false),
        |r| r["links"][0]["refs_truncated"] = json!(true),
        |r| {
            r["cases"].as_array_mut().unwrap().pop();
            r["links"] = json!([]);
            r["missing_case_ids"] = json!([id('b')]);
        },
        |r| r["cases"][1]["evidence_considered"] = json!(0),
    ];
    for edit in edits {
        assert_eq!(lies(edit), "retrospective_report_contradiction");
    }
}

#[test]
fn markup_in_a_report_is_inert() {
    let mut rep = report(&['a', 'b'], vec![link("shared_rule_id", "<script>alert(1)</script>", &['a', 'b'])]);
    rep["cases"][1]["state"] = json!("<img src=x onerror=alert(1)>");
    rep["cases"][1]["severity"] = json!("\" autofocus onfocus=alert(1)");
    rep["cases"][1]["original_verdict"] = json!({"status": "<b>x</b>", "reason": null});
    let html = page(&run(&rep).unwrap());
    for want in ["&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;img src=x", "&lt;b&gt;x&lt;/b&gt; · reason: not recorded"] {
        assert!(html.contains(want), "{want}: {html}");
    }
    for bad in ["<script", "<img", "<b>", "\" autofocus"] {
        assert!(!html.contains(bad), "{bad}: {html}");
    }
}

#[test]
fn private_details_are_redacted_in_the_value_and_on_the_page() {
    let links = vec![
        link("shared_source_ip", "2001:db8::42", &['a', 'b']),
        link("shared_asset", "box.lan/agent:7", &['a', 'b']),
        link("shared_principal", "owner@example.org", &['a', 'b']),
    ];
    let mut rep = report(&['a', 'b'], links);
    rep["cases"][1]["original_verdict"] = json!({"status": "complete", "reason": "token=abc123 in /var/lib/app/q.db at 203.0.113.9"});
    let r = run(&rep).unwrap();
    let all = format!("{r:?}{}", page(&r));
    for leak in ["2001:db8", "box.lan", "owner@", "abc123", "/var/lib", "203.0.113.9"] {
        assert!(!all.contains(leak), "{leak}: {all}");
    }
    assert_eq!(r.redactions().total(), 6);
    assert!(all.contains("Private details replaced with a marker: 6."));
}

#[test]
fn only_a_whole_bounded_report_of_this_schema_is_read() {
    let good = report(&['a', 'b'], vec![link("overlapping_time_window", "within_900s", &['a', 'b'])]);
    assert!(run(&good).is_ok());

    // A changed byte, a wrong digest and a missing one.
    let mut changed: Json = serde_json::from_slice(&sealed(&good)).unwrap();
    changed["cases"][1]["original_verdict"]["status"] = json!("cleared");
    let refused = |v: &Json| project(&id('a'), &serde_json::to_vec(v).unwrap()).unwrap_err().code();
    assert_eq!(refused(&changed), "retrospective_report_digest");
    assert_eq!(refused(&good), "retrospective_report_format");

    let with = |pointer: &str, value: Json| {
        let mut rep = good.clone();
        *rep.pointer_mut(pointer).unwrap() = value;
        run(&rep).unwrap_err()
    };
    assert_eq!(with("/schema", json!("spudguard.retrospective_links.v2")), "retrospective_report_unsupported");
    assert_eq!(with("/execution", json!("block")), "retrospective_report_unsupported");
    assert_eq!(with("/statement", json!("These cases are one attack.")), "retrospective_report_unsupported");
    assert_eq!(with("/time_window_secs", json!(0)), "retrospective_report_bound");
    assert_eq!(with("/links/0/kind", json!("shared_blame")), "retrospective_report_format");
    assert_eq!(with("/links/0/value", json!("within_60s")), "retrospective_report_contradiction");
    assert_eq!(with("/links/0/clock_ordering_uncertain", json!(false)), "retrospective_report_contradiction");
    assert_eq!(with("/links/0/case_ids", json!([id('a'), id('f')])), "retrospective_report_contradiction");
    assert_eq!(with("/links/0/case_ids", json!([id('b'), id('a')])), "retrospective_report_contradiction");
    assert_eq!(with("/links/0/case_ids", json!([id('a')])), "retrospective_report_contradiction");
    assert_eq!(with("/links/0/supporting_evidence_refs", json!([])), "retrospective_report_contradiction");
    assert_eq!(with("/link_kinds", json!(["shared_asset"])), "retrospective_report_contradiction");
    assert_eq!(with("/selected_case_ids/1", json!("10.0.0.0")), "retrospective_report_identifier");
    assert_eq!(with("/cases/1/case_id", json!(id('c'))), "retrospective_report_contradiction");
    let mut extra = good.clone();
    extra["cases"][0]["note"] = json!("x");
    assert_eq!(run(&extra).unwrap_err(), "retrospective_report_format");

    let mut many = good.clone();
    many["links"] = json!(vec![link("shared_rule_id", "r", &['a', 'b']); MAX_LINKS + 1]);
    assert_eq!(run(&many).unwrap_err(), "retrospective_report_bound");
    assert_eq!(project(&id('a'), &vec![b' '; MAX_REPORT_BYTES + 1]).unwrap_err().code(), "retrospective_report_bound");
    assert_eq!(project(&id('a'), b"[]").unwrap_err().code(), "retrospective_report_format");
    assert_eq!(project("evt-x", &sealed(&good)).unwrap_err().code(), "retrospective_report_identifier");
    assert_eq!(project(&id('f'), &sealed(&good)).unwrap_err().code(), "retrospective_case_not_selected");
}
