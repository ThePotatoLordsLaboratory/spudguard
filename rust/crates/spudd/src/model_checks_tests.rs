//! Unit tests of the daily check cases: the sections, the two judges, the kept days and the
//! brief's and the phone message's lines. Made-up cases only (the library's own probe case).
use super::*;
use spud_ai::front_line::{Clearing, DispositionAnswer, DispositionProbabilities, FrontLineAnswer, PassReason, RuleAnswer, RuleProbabilities};
use spud_proto::types::verdict::{Disposition, RuleAssessment};
use spud_store::rusqlite::Connection;

const PROBE: &str = include_str!("../../spud-ai/config/receipt-probe-v2.json");
const T0: f64 = 1_700_006_400.0; // 00:00 UTC
const DAY: f64 = 86_400.0;

/// A set of `n` copies of the library's probe case (`needs_review`, `inconsistent`, `none`),
/// with ids `case-1`..; the second copy (when there is one) expects `expected_activity` and
/// `consistent`.
fn set_text(n: usize) -> String {
    let mut top: serde_json::Value = serde_json::from_str(PROBE).unwrap();
    let case = top["cases"][0].clone();
    let mut cases = Vec::new();
    for k in 1..=n {
        let mut c = case.clone();
        c["id"] = format!("case-{k}").into();
        if k == 2 {
            c["expect"] = serde_json::json!({"disposition": "expected_activity", "rule_assessment": "consistent", "proposals": ["none"]});
            c.as_object_mut().unwrap().remove("target");
        }
        cases.push(c);
    }
    top["cases"] = cases.into();
    top.to_string()
}

fn check_set(n: usize, line: Line) -> CheckSet {
    let set = spud_ai::verdict_eval::load_set(set_text(n).as_bytes()).unwrap();
    let (set_id, second_shape) = qualify::canary_identity(&set);
    let permit = PermitSettings { path: "/nonexistent/permit.json".into(), max_age_seconds: 180, quiet_seconds: 180 };
    CheckSet { set, set_id, second_shape, line, after_hour: DEFAULT_AFTER_HOUR, permit }
}

fn store() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    Checks::prepare(&conn).unwrap();
    conn
}

fn verdict(d: &str, r: &str, p: &str) -> Result<Map> {
    let mut v = Map::new();
    v.insert("disposition".into(), Value::from(d));
    v.insert("rule_assessment".into(), Value::from(r));
    v.insert("proposed_action".into(), Value::from(p));
    let mut found = Map::new();
    found.insert("verdict".into(), Value::Object(v));
    Ok(found)
}

#[test]
fn the_sections_are_checked_and_need_a_budget_a_permit_and_evidence_version_2() {
    let parse = |text: &str| {
        toml::from_str::<crate::live_review::ReviewSection>(text).map_err(|_| "parse".to_owned()).and_then(|s| s.validate().map(|()| s))
    };
    let base = "max_per_hour = 20\npermit_file = \"/etc/example/permit.json\"\nverdict_version = 2\nevidence_version = 2\n";
    let ok = parse(&format!("{base}[canary]\nset_file = \"/etc/example/checks.json\"\n")).unwrap();
    let canary = ok.canary.unwrap();
    assert_eq!((canary.after_hour_utc, canary.set_file.unwrap().to_str()), (18, Some("/etc/example/checks.json")));
    assert_eq!(parse(&format!("{base}[canary]\nset_file = \"/etc/example/c.json\"\nafter_hour_utc = 0\n")).unwrap().canary.unwrap().after_hour_utc, 0);
    for (text, code) in [
        (format!("{base}[canary]\n"), "review.canary.set_file: required"),
        (format!("{base}[canary]\nset_file = \"checks.json\"\n"), "review.canary.set_file: not_absolute"),
        (format!("{base}[canary]\nset_file = \"/c.json\"\nafter_hour_utc = 24\n"), "review.canary.after_hour_utc: out_of_range"),
        ("permit_file = \"/p.json\"\nverdict_version = 2\nevidence_version = 2\n[canary]\nset_file = \"/c.json\"\n".to_owned(), "review.canary: needs_max_per_hour"),
        ("max_per_hour = 20\nverdict_version = 2\nevidence_version = 2\n[canary]\nset_file = \"/c.json\"\n".to_owned(), "review.canary: needs_permit_file"),
        ("max_per_hour = 20\npermit_file = \"/p.json\"\n[canary]\nset_file = \"/c.json\"\n".to_owned(), "review.canary: needs_evidence_version_2"),
        ("[front]\nmode = \"trial\"\n[front.canary]\nset_file = \"/c.json\"\n".to_owned(), "review.front.canary: needs_permit_file"),
        ("permit_file = \"/p.json\"\n[front]\nmode = \"trial\"\n[front.canary]\nset_file = \"c.json\"\n".to_owned(), "review.front.canary.set_file: not_absolute"),
    ] {
        assert_eq!(parse(&text).unwrap_err(), code, "{text}");
    }
    assert_eq!(parse(&format!("{base}[canary]\nset_file = \"/c.json\"\nother = 1\n")).unwrap_err(), "parse");
    // The front line's needs only the permit file: line 1 has its own budget and evidence.
    let front = parse("permit_file = \"/p.json\"\n[front]\nmode = \"trial\"\n[front.canary]\nset_file = \"/c.json\"\n").unwrap();
    assert!(front.front.unwrap().canary.is_some() && front.canary.is_none());
    // Absent: nothing.
    assert!(parse(base).unwrap().canary.is_none());
}

#[test]
fn a_set_that_cannot_be_used_is_refused_with_a_fixed_code() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let section = |name: &str| CheckSection { set_file: Some(dir.path().join(name)), after_hour_utc: 18 };
    let permit = Some(PermitSettings { path: dir.path().join("permit.json"), max_age_seconds: 180, quiet_seconds: 180 });
    let write = |name: &str, text: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    assert!(load(None, Line::Second, None, Default::default()).unwrap().is_none(), "no section, nothing read");
    write("six.json", &set_text(6));
    let six = load(Some(&section("six.json")), Line::Second, permit.clone(), Default::default()).unwrap().unwrap();
    assert_eq!((six.set.cases.len(), six.set_id.starts_with("ev2-")), (6, true));
    write("seven.json", &set_text(7));
    write("bad.json", "{\"schema\":\"spudguard.verdict-eval.v1\",\"cases\":[]}");
    let mut v1: serde_json::Value = serde_json::from_str(&set_text(1)).unwrap();
    v1.as_object_mut().unwrap().remove("evidence_version");
    write("v1.json", &v1.to_string());
    write("loose.json", &set_text(1));
    std::fs::set_permissions(dir.path().join("loose.json"), std::fs::Permissions::from_mode(0o666)).unwrap();
    for (name, code) in [
        ("seven.json", "check_set_too_many_cases"),
        ("bad.json", "check_set_invalid"),
        ("v1.json", "check_set_invalid"),
        ("missing.json", "check_set_unreadable"),
        ("loose.json", "check_set_unreadable"),
    ] {
        assert_eq!(load(Some(&section(name)), Line::Second, permit.clone(), Default::default()).unwrap_err().code(), code, "{name}");
    }
    assert_eq!(load(Some(&section("six.json")), Line::Front, None, Default::default()).unwrap_err().code(), "check_set_without_permit");
}

#[test]
fn the_second_line_is_judged_by_the_library_s_judge_and_busy_is_not_an_answer() {
    let cs = check_set(2, Line::Second);
    let (one, two) = (&cs.set.cases[0], &cs.set.cases[1]);
    let right = judge_second(one, &verdict("needs_review", "inconsistent", "none"), false);
    assert_eq!(right, Came::Answer { code: "needs_review:inconsistent:none".into(), wrong: None });
    assert_eq!(
        judge_second(one, &verdict("needs_review", "consistent", "none"), false),
        Came::Answer { code: "needs_review:consistent:none".into(), wrong: Some("rule_assessment".into()) }
    );
    assert_eq!(
        judge_second(two, &verdict("needs_review", "consistent", "none"), false),
        Came::Answer { code: "needs_review:consistent:none".into(), wrong: Some("disposition".into()) }
    );
    for code in ["inference_busy", "inference_rate_limited", "inference_transport_failed", "inference_unavailable"] {
        assert_eq!(judge_second(one, &Err(Error::new(code)), false), Came::TurnedAway(code.into()), "{code}");
    }
    // A transport failure that took the whole time limit is a timeout: an answer, wrong.
    assert_eq!(
        judge_second(one, &Err(Error::new("inference_transport_failed")), true),
        Came::Answer { code: "refused:inference_deadline".into(), wrong: Some("refused:inference_deadline".into()) }
    );
    assert_eq!(
        judge_second(one, &Err(Error::new("invalid_citations")), false),
        Came::Answer { code: "refused:invalid_citations".into(), wrong: Some("refused:invalid_citations".into()) }
    );
}

fn front_answer(choice: Disposition) -> FrontLineAnswer {
    FrontLineAnswer {
        model: "defense-d1".into(),
        elapsed_seconds: 1.0,
        disposition: DispositionAnswer {
            choice,
            probabilities: DispositionProbabilities { expected_activity: 0.97, needs_review: 0.01, suspicious: 0.01, insufficient_evidence: 0.01 },
            confidence: 0.97,
        },
        rule_assessment: RuleAnswer {
            choice: RuleAssessment::Consistent,
            probabilities: RuleProbabilities { consistent: 0.98, inconsistent: 0.01, not_assessed: 0.01 },
            confidence: 0.98,
        },
        context_anomaly: None,
    }
}

#[test]
fn the_front_line_is_judged_by_which_side_of_the_clearing_rule_it_lands() {
    let cs = check_set(2, Line::Front);
    let (review, expected) = (&cs.set.cases[0], &cs.set.cases[1]);
    let a = front_answer(Disposition::ExpectedActivity);
    let cleared = Clearing::Cleared;
    let passed = Clearing::PassedOn(PassReason::Severity);
    assert_eq!(judge_front(expected, Some((&a, cleared)), None, false), Came::Answer { code: "expected_activity:consistent:cleared".into(), wrong: None });
    assert_eq!(
        judge_front(review, Some((&a, cleared)), None, false),
        Came::Answer { code: "expected_activity:consistent:cleared".into(), wrong: Some("cleared_wrongly".into()) }
    );
    assert_eq!(
        judge_front(expected, Some((&a, passed)), None, false),
        Came::Answer { code: "expected_activity:consistent:passed_on:severity".into(), wrong: Some("not_cleared".into()) }
    );
    assert_eq!(judge_front(review, Some((&a, passed)), None, false).clone(), Came::Answer { code: "expected_activity:consistent:passed_on:severity".into(), wrong: None });
    assert_eq!(judge_front(review, None, Some("busy"), false), Came::TurnedAway("busy".into()));
    assert_eq!(
        judge_front(review, None, Some("answer_invalid"), false),
        Came::Answer { code: "refused:answer_invalid".into(), wrong: Some("refused:answer_invalid".into()) }
    );
}

/// Ask every due case at `t` and keep `came` for each; returns the positions asked.
fn ask_all(checks: &mut Checks, conn: &Connection, t: f64, came: &dyn Fn(usize) -> Came) -> Vec<usize> {
    let mut asked = Vec::new();
    while let Some(position) = checks.due(conn, t).unwrap() {
        let asking = checks.begin(conn, position, t, t + 90.0, true).unwrap();
        checks.kept(conn, &asking, &came(position), 1200, "shape", t + 1.0).unwrap();
        asked.push(position);
        if asked.len() > 20 {
            break;
        }
    }
    asked
}

#[test]
fn attested_readiness_leaves_a_daily_check_open_until_the_retry_limit() {
    let conn = store();
    let mut checks = Checks::new(check_set(1, Line::Front));
    let mut t = T0 + 10.0;
    for code in ["request_schema", "loaded_identity_unavailable", "evidence_helper_unavailable"] {
        let pos = checks.due(&conn, t).unwrap().unwrap();
        let asking = checks.begin(&conn, pos, t, t + 90.0, true).unwrap();
        let came = judge_front(&checks.set().cases[pos], None, Some(code), true);
        assert_eq!(came, Came::TurnedAway(code.into()));
        checks.kept(&conn, &asking, &came, 1, "unused", t).unwrap();
        assert_eq!(checks.due(&conn, t + RETRY_SECONDS - 1.0).unwrap(), None);
        t += RETRY_SECONDS;
    }
    assert_eq!(checks.due(&conn, t).unwrap(), None);
    let summary = summary(&conn, crate::brief_days::day_of(t), Line::Front).unwrap().unwrap();
    assert_eq!((summary.asked, summary.calls, summary.why.as_deref()), (0, 3, Some("turned_away")));
    assert_eq!(checks.due(&conn, t + DAY).unwrap(), Some(0));
    assert!(matches!(judge_front(&checks.set().cases[0], None, Some("request_schema"), false), Came::Answer { .. }));
}

#[test]
fn each_case_is_asked_once_a_day_in_set_order_and_a_busy_case_three_times_at_most() {
    let conn = store();
    let mut checks = Checks::new(check_set(3, Line::Second));
    let right = |_| Came::Answer { code: "needs_review:inconsistent:none".into(), wrong: None };
    assert_eq!(ask_all(&mut checks, &conn, T0 + 100.0, &right), vec![0, 1, 2]);
    assert_eq!(checks.due(&conn, T0 + 5000.0).unwrap(), None, "once a day");
    assert_eq!(ask_all(&mut checks, &conn, T0 + DAY + 100.0, &right), vec![0, 1, 2], "and again the next day");
    // A busy case stays open, waits, and is tried three times in all.
    let day3 = T0 + 2.0 * DAY;
    let mut t = day3 + 10.0;
    let mut tries = 0;
    while let Some(position) = checks.due(&conn, t).unwrap() {
        assert_eq!(position, 0);
        let asking = checks.begin(&conn, position, t, t + 90.0, true).unwrap();
        checks.kept(&conn, &asking, &Came::TurnedAway("inference_busy".into()), 5, "shape", t).unwrap();
        tries += 1;
        assert_eq!(checks.due(&conn, t + RETRY_SECONDS - 1.0).unwrap(), Some(1), "the next case meanwhile");
        t += RETRY_SECONDS;
        if tries >= MAX_TRIES {
            break;
        }
    }
    assert_eq!(tries, MAX_TRIES);
    ask_all(&mut checks, &conn, t, &right);
    let s = summary(&conn, crate::brief_days::day_of(day3), Line::Second).unwrap().unwrap();
    assert_eq!((s.asked, s.right, s.cases, s.calls), (2, 2, 3, 5));
    assert_eq!(s.why.as_deref(), Some("turned_away"));
}

#[test]
fn a_case_wrong_two_days_running_and_days_not_asked_are_called_out() {
    let conn = store();
    let mut checks = Checks::new(check_set(3, Line::Second));
    let wrong_first = |p: usize| Came::Answer {
        code: "suspicious:consistent:none".into(),
        wrong: (p == 0).then(|| "disposition".to_owned()),
    };
    ask_all(&mut checks, &conn, T0 + 100.0, &wrong_first);
    let d0 = crate::brief_days::day_of(T0);
    let one = brief_section(&conn, d0).unwrap().unwrap();
    assert_eq!((one["second"]["asked"].as_u64(), one["second"]["right"].as_u64()), (Some(3), Some(2)));
    assert_eq!(one["second"]["wrong_two_days_running"], false);
    assert!(one.get("front").is_none(), "only lines that kept the day");
    let lines = brief_lines(&one);
    assert_eq!(lines, ["- Daily check cases, second line: 2 of 3 right (one wrong answer on one day is not an alarm: answers move between runs)."]);
    assert!(digest_lines(&one).is_empty(), "one wrong answer on one day is not an alarm");
    ask_all(&mut checks, &conn, T0 + DAY + 100.0, &wrong_first);
    let two = brief_section(&conn, d0 + 1).unwrap().unwrap();
    assert_eq!(two["second"]["wrong_two_days_running"], true);
    assert_eq!(two["second"]["wrong_two_days_running_cases"], serde_json::json!([1]));
    assert_eq!(brief_lines(&two), ["- Daily check cases, second line: 2 of 3 right; one case answered wrongly for the second day."]);
    assert_eq!(digest_lines(&two), ["Model check cases: the second line answered the same case wrongly two days running."]);
    // Health says it too, today and yesterday.
    let h = checks.health(&conn, T0 + DAY + 200.0, false);
    assert_eq!((h["today"]["wrong"].as_u64(), h["yesterday"]["wrong"].as_u64()), (Some(1), Some(1)));
    assert_eq!(h["wrong_two_days_running"], true);
    assert_eq!(h["today"]["wrong_cases"][0]["kind"], "needs_review.rule_inconsistent");
    // Two days on which the permit never granted: not asked, the host never quiet, and the phone says so.
    for k in [2.0, 3.0] {
        let t = T0 + k * DAY + 100.0;
        assert!(checks.permit(&conn, t).unwrap().is_some(), "no permit file");
    }
    let d3 = d0 + 3;
    let four = brief_section(&conn, d3).unwrap().unwrap();
    assert_eq!((four["second"]["asked"].as_u64(), four["second"]["why_not_asked"].as_str()), (Some(0), Some("host_never_quiet")));
    assert_eq!(four["second"]["not_asked_two_days"], true);
    assert_eq!(brief_lines(&four), ["- Daily check cases, second line: not asked: the model host was never quiet. Not asked for two days."]);
    assert_eq!(digest_lines(&four), ["Model check cases: the second line's were not asked for two days."]);
}

#[test]
fn real_cases_come_first_before_the_hour_and_take_turns_after_it() {
    let conn = store();
    let mut checks = Checks::new(check_set(2, Line::Front));
    assert!(!checks.first(T0 + 17.0 * 3600.0), "before 18:00 UTC a check never goes first");
    assert!(checks.first(T0 + 18.0 * 3600.0), "from 18:00 UTC it may");
    let asking = checks.begin(&conn, 0, T0 + 18.0 * 3600.0, T0 + 18.0 * 3600.0 + 90.0, true).unwrap();
    assert!(!checks.first(T0 + 18.0 * 3600.0 + 60.0), "never twice in a row");
    checks.real_call_started();
    assert!(checks.first(T0 + 18.0 * 3600.0 + 120.0), "after a real call, a check again");
    let _ = asking;
    // A refusal of no call (no case is open) is not kept as the day's reason.
    checks.note(&conn, T0 + 100.0, "spacing").unwrap();
    checks.note(&conn, T0 + 100.0, "real_cases_first").unwrap();
    let s = summary(&conn, crate::brief_days::day_of(T0), Line::Front).unwrap().unwrap();
    assert_eq!(s.why.as_deref(), Some("real_cases_first"));
    assert_eq!(brief_lines(&brief_section(&conn, crate::brief_days::day_of(T0)).unwrap().unwrap()), [
        "- Daily check cases, front line: not asked: real cases came first."
    ]);
}

#[test]
fn days_are_kept_thirty_five_days() {
    let conn = store();
    let mut checks = Checks::new(check_set(1, Line::Second));
    let right = |_| Came::Answer { code: "needs_review:inconsistent:none".into(), wrong: None };
    ask_all(&mut checks, &conn, T0 + 100.0, &right);
    let d0 = crate::brief_days::day_of(T0);
    let mut later = Checks::new(check_set(1, Line::Second));
    ask_all(&mut later, &conn, T0 + 35.0 * DAY + 100.0, &right);
    assert!(summary(&conn, d0, Line::Second).unwrap().is_some(), "35 days back is kept");
    let mut last = Checks::new(check_set(1, Line::Second));
    ask_all(&mut last, &conn, T0 + 36.0 * DAY + 100.0, &right);
    assert!(summary(&conn, d0, Line::Second).unwrap().is_none(), "36 days back is gone");
}

#[test]
fn the_front_line_s_shape_names_its_model_and_the_second_line_s_is_the_library_s() {
    let cs = check_set(1, Line::Front);
    assert_ne!(front_shape(&cs.set, "defense-d1", false), front_shape(&cs.set, "defense-d2", false));
    assert_ne!(front_shape(&cs.set, "defense-d1", true), front_shape(&cs.set, "defense-d1", false));
    assert_eq!(front_shape(&cs.set, "defense-d1", false).len(), 64);
    assert_eq!(cs.second_shape, qualify::canary_identity(&cs.set).1);
}

#[test]
fn the_full_brief_and_the_phone_message_carry_the_lines() {
    let conn = store();
    let mut checks = Checks::new(check_set(3, Line::Second));
    let wrong_first = |p: usize| Came::Answer { code: "suspicious:consistent:none".into(), wrong: (p == 0).then(|| "disposition".to_owned()) };
    ask_all(&mut checks, &conn, T0 + 100.0, &wrong_first);
    let d0 = crate::brief_days::day_of(T0);
    let quiet = |section: serde_json::Value| {
        serde_json::json!({"deciding_without_a_person": {"check_cases": section, "nothing_closed_or_done_for_real": true},
            "needs_a_person": {"complete": true, "count": 0}})
    };
    let one = quiet(brief_section(&conn, d0).unwrap().unwrap());
    assert!(crate::daily_brief::render_text(&one).contains("- Daily check cases, second line: 2 of 3 right (one wrong answer on one day is not an alarm"));
    let body = crate::brief_digest::body_of(&one, d0, d0 + 1, &std::collections::BTreeMap::new());
    assert!(!body.contains("check cases"), "one wrong answer on one day says nothing on the phone: {body}");
    ask_all(&mut checks, &conn, T0 + DAY + 100.0, &wrong_first);
    let two = quiet(brief_section(&conn, d0 + 1).unwrap().unwrap());
    assert!(crate::daily_brief::render_text(&two).contains("- Daily check cases, second line: 2 of 3 right; one case answered wrongly for the second day."));
    let body = crate::brief_digest::body_of(&two, d0 + 1, d0 + 2, &std::collections::BTreeMap::new());
    assert!(body.contains("\nModel check cases: the second line answered the same case wrongly two days running."), "{body}");
}
