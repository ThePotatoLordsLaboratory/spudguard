//! Tests of the notification backlog page. `REAL` is a summary as `spud-notify` writes it.

use super::*;
use serde_json::{Value, json};

const REAL: &str = r#"{"acknowledgements":{"accepted":1,"refused":{},"unexamined":0},"authority":"none","awaiting_send":2,"clock":{"reason":null,"status":"usable"},"counts":{"acceptance_unproven":1,"failed":2,"handset_acknowledged":1,"provider_accepted":1,"queued":1,"uncertain":1},"limitations":["provider_acceptance_is_not_handset_delivery","handset_acknowledgement_is_telemetry_not_authority","missing_acknowledgement_is_not_proof_of_non_delivery","failed_is_not_proof_of_non_delivery","counts_do_not_authenticate_records","no_retry_eligibility_or_response_authority"],"observed_at":1200,"oldest_pending":{"age_seconds":100,"reason":null,"status":"known"},"outbox_states":{"failed":1,"held_stale":1,"pending":2,"published":3,"publishing":0},"outbox_unrecognized":0,"phone_delivery_verified":false,"read_only":true,"real_publication_verified":false,"reasons":{"handset_receipt":1,"held_stale":1,"http_accepted":1,"no_acceptance_record":1,"retry_exhausted":1,"uncertain_after_restart":1,"waiting":1},"recent":[{"age_seconds":49,"attempts":0,"awaiting_send":false,"case_ref":"0000000000000005","outbox_state":"held_stale","reason":"held_stale","severity":"critical","state":"failed","test_event":true},{"age_seconds":50,"attempts":0,"awaiting_send":true,"case_ref":"0000000000000004","outbox_state":"pending","reason":"waiting","severity":"high","state":"queued","test_event":false},{"age_seconds":60,"attempts":3,"awaiting_send":false,"case_ref":"0000000000000006","outbox_state":"failed","reason":"retry_exhausted","severity":"high","state":"failed","test_event":false},{"age_seconds":100,"attempts":1,"awaiting_send":true,"case_ref":"0000000000000003","outbox_state":"pending","reason":"uncertain_after_restart","severity":"high","state":"uncertain","test_event":false},{"age_seconds":200,"attempts":1,"awaiting_send":false,"case_ref":"0000000000000001","outbox_state":"published","reason":"http_accepted","severity":"high","state":"provider_accepted","test_event":false},{"age_seconds":200,"attempts":1,"awaiting_send":false,"case_ref":"0000000000000002","outbox_state":"published","reason":"handset_receipt","severity":"high","state":"handset_acknowledged","test_event":false},{"age_seconds":200,"attempts":1,"awaiting_send":false,"case_ref":"0000000000000007","outbox_state":"published","reason":"no_acceptance_record","severity":"high","state":"acceptance_unproven","test_event":false}],"schema":"spudguard.notification-backlog.v1","total":7,"truncated":0,"unexamined":0}"#;

/// One from before dry runs were counted apart (its own writer's bytes).
const OLDER: &str = r#"{"acknowledgements":{"accepted":1,"refused":{},"unexamined":0},"authority":"none","awaiting_send":2,"clock":{"reason":null,"status":"usable"},"counts":{"failed":2,"handset_acknowledged":1,"provider_accepted":1,"queued":1,"uncertain":1},"limitations":["provider_acceptance_is_not_handset_delivery","handset_acknowledgement_is_telemetry_not_authority","missing_acknowledgement_is_not_proof_of_non_delivery","failed_is_not_proof_of_non_delivery","counts_do_not_authenticate_records","no_retry_eligibility_or_response_authority"],"observed_at":1200,"oldest_pending":{"age_seconds":100,"reason":null,"status":"known"},"outbox_states":{"failed":1,"held_stale":1,"pending":2,"published":2,"publishing":0},"outbox_unrecognized":0,"phone_delivery_verified":false,"read_only":true,"real_publication_verified":false,"reasons":{"handset_receipt":1,"held_stale":1,"http_accepted":1,"retry_exhausted":1,"uncertain_after_restart":1,"waiting":1},"recent":[{"age_seconds":49,"attempts":0,"awaiting_send":false,"case_ref":"0000000000000005","outbox_state":"held_stale","reason":"held_stale","severity":"critical","state":"failed","test_event":true},{"age_seconds":50,"attempts":0,"awaiting_send":true,"case_ref":"0000000000000004","outbox_state":"pending","reason":"waiting","severity":"high","state":"queued","test_event":false},{"age_seconds":60,"attempts":3,"awaiting_send":false,"case_ref":"0000000000000006","outbox_state":"failed","reason":"retry_exhausted","severity":"high","state":"failed","test_event":false},{"age_seconds":100,"attempts":1,"awaiting_send":true,"case_ref":"0000000000000003","outbox_state":"pending","reason":"uncertain_after_restart","severity":"high","state":"uncertain","test_event":false},{"age_seconds":200,"attempts":1,"awaiting_send":false,"case_ref":"0000000000000001","outbox_state":"published","reason":"http_accepted","severity":"high","state":"provider_accepted","test_event":false},{"age_seconds":200,"attempts":1,"awaiting_send":false,"case_ref":"0000000000000002","outbox_state":"published","reason":"handset_receipt","severity":"high","state":"handset_acknowledged","test_event":false}],"schema":"spudguard.notification-backlog.v1","total":6,"truncated":0,"unexamined":0}"#;

/// The writer's own summary, made at `made`.
pub(crate) fn sample(made: u64) -> Value {
    with(serde_json::from_str(REAL).unwrap(), "/observed_at", json!(made))
}

fn real() -> Value {
    sample(1200)
}

fn with(mut v: Value, pointer: &str, new: Value) -> Value {
    *v.pointer_mut(pointer).unwrap_or_else(|| panic!("{pointer}")) = new;
    v
}

/// `v` with every named member changed.
fn changed(v: Value, changes: &[(&str, Value)]) -> Value {
    changes.iter().fold(v, |v, (pointer, new)| with(v, pointer, new.clone()))
}

fn read(v: &Value) -> Result<Backlog> {
    parse(&serde_json::to_vec(v).unwrap())
}

fn page(v: &Value) -> String {
    render(&read(v).unwrap()).into_string()
}

/// Every place a member can be taken from, as (the object's pointer, the member).
pub(crate) fn members(v: &Value) -> Vec<(String, String)> {
    fn walk(v: &Value, at: &str, out: &mut Vec<(String, String)>) {
        match v {
            Value::Object(m) => m.iter().for_each(|(k, v)| {
                out.push((at.to_owned(), k.clone()));
                walk(v, &format!("{at}/{k}"), out);
            }),
            Value::Array(a) => a.iter().enumerate().for_each(|(i, v)| walk(v, &format!("{at}/{i}"), out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(v, "", &mut out);
    out
}

/// Nothing is waiting and nothing is listed.
fn empty() -> Value {
    changed(real(), &[
        ("/counts", json!({"queued": 0, "provider_accepted": 0, "acceptance_unproven": 0, "failed": 0, "uncertain": 0, "handset_acknowledged": 0})),
        ("/reasons", json!({})),
        ("/outbox_states", json!({"pending": 0, "held_stale": 0, "publishing": 0, "published": 0, "failed": 0})),
        ("/total", json!(0)),
        ("/awaiting_send", json!(0)),
        ("/oldest_pending", json!({"status": "none", "age_seconds": null, "reason": null})),
        ("/recent", json!([])),
        ("/acknowledgements/accepted", json!(0)),
    ])
}

/// `n` notifications the provider accepted and no phone acknowledged.
fn accepted_only(n: u64) -> Value {
    let record = json!({"case_ref": "00000000000000aa", "severity": "high", "state": "provider_accepted", "reason": "http_accepted",
                        "outbox_state": "published", "awaiting_send": false, "attempts": 1, "age_seconds": 60, "test_event": false});
    let listed = n.min(MAX_RECENT as u64);
    changed(empty(), &[
        ("/counts/provider_accepted", json!(n)),
        ("/reasons", json!({"http_accepted": n})),
        ("/outbox_states/published", json!(n)),
        ("/total", json!(n)),
        ("/recent", Value::Array(vec![record; listed as usize])),
        ("/truncated", json!(n - listed)),
    ])
}

// ------------------------------------------------------------------ what it shows

#[test]
fn the_writers_own_summary_shows_every_state_apart() {
    assert!(parse(REAL.as_bytes()).is_ok() && parse(format!("{REAL}\n").as_bytes()).is_ok());
    let html = page(&real());
    for want in [
        NOT_DELIVERY, "Queued", "Provider accepted", "Dry run or unproven", "Failed", "Uncertain", "Handset acknowledged", "Independent receipt",
        "Whether a phone received it is not known.", "1 accepted by the provider with no word from a phone. 1 acknowledged by a handset.",
        &format!("{} when the summary was made", format_duration(Some(100.0))),
        "the manager stopped during an attempt", "held back as too old; never sent", "(test)", "still to be sent", "0000000000000002",
        "Critical", "7 in the outbox.",
    ] {
        assert!(html.contains(want), "{want}");
    }
    for (code, words) in LIMITATIONS {
        assert!(html.contains(code) && html.contains(words), "{code}");
    }
}

#[test]
fn provider_accepted_never_reads_as_a_handset_acknowledgement() {
    let html = page(&accepted_only(3));
    assert!(html.contains("3 accepted by the provider with no word from a phone. 0 acknowledged by a handset."));
    // Nothing is drawn as good, and the records say that no phone answered.
    assert!(!html.contains("tone-ok"), "{html}");
    assert_eq!(html.matches("the provider accepted it; no word from a phone").count(), 4, "each record, and the list of reasons");
    // The one that a phone did acknowledge is the only one drawn as good.
    let html = page(&real());
    let row = |case: &str| {
        let at = html.find(case).unwrap();
        html[at..].split("</tr>").next().unwrap().to_owned()
    };
    let (accepted, acknowledged) = (row("0000000000000001"), row("0000000000000002"));
    assert!(accepted.contains("Provider accepted") && !accepted.contains("acknowledged") && !accepted.contains("tone-ok"));
    assert!(acknowledged.contains("Handset acknowledged") && acknowledged.contains("tone-ok") && !acknowledged.contains("rovider"));
}

/// Wave 15K, catch 5: a dry run, which sends nothing, was drawn as provider accepted.
#[test]
fn a_dry_run_never_reads_as_provider_accepted() {
    let n = 3;
    let record = json!({"case_ref": "00000000000000aa", "severity": "high", "state": "acceptance_unproven", "reason": "no_acceptance_record",
                        "outbox_state": "published", "awaiting_send": false, "attempts": 1, "age_seconds": 60, "test_event": false});
    let html = page(&changed(empty(), &[
        ("/counts/acceptance_unproven", json!(n)),
        ("/reasons", json!({"no_acceptance_record": n})),
        ("/outbox_states/published", json!(n)),
        ("/total", json!(n)),
        ("/recent", Value::Array(vec![record; n])),
    ]));
    assert!(html.contains("0 accepted by the provider with no word from a phone."), "{html}");
    assert!(html.contains("3 more not shown to have been sent at all") && html.contains("a dry run, which sends nothing"));
    assert_eq!(html.matches("a dry run, or no record that a provider took it").count(), 4, "each record, and the list of reasons");
    assert!(!html.contains("the provider accepted it") && !html.contains("tone-ok"), "{html}");
    // Beside one a provider did take.
    let html = page(&real());
    let row = html[html.find("0000000000000007").unwrap()..].split("</tr>").next().unwrap();
    assert!(row.contains("Dry run or unproven") && !row.contains("ccepted"), "{row}");
    assert!(html.contains("1 accepted by the provider") && html.contains("1 more not shown to have been sent"));
    assert!(!page(&accepted_only(3)).contains("more not shown to have been sent"));
}

#[test]
fn an_older_summary_is_read_and_its_acceptances_may_be_dry_runs() {
    let older: Value = serde_json::from_str(OLDER).unwrap();
    let html = render(&parse(OLDER.as_bytes()).unwrap()).into_string();
    assert!(html.contains("1 recorded as published. This older summary does not say whether a provider took them"), "{html}");
    let row = html[html.find("0000000000000001").unwrap()..].split("</tr>").next().unwrap();
    assert!(row.contains("Provider accepted or dry run") && row.contains("whether it was sent is not said"), "{row}");
    for claim in ["accepted by the provider", "the provider accepted it", "Dry run or unproven"] {
        assert!(!html.contains(claim), "{claim}");
    }
    assert!(html.contains("1 acknowledged by a handset."), "the phone's own word stands");
    // It may not hold what only a newer one can.
    let mixed = changed(older, &[("/recent/4/state", json!("acceptance_unproven")), ("/recent/4/reason", json!("no_acceptance_record"))]);
    assert_eq!(read(&mixed).unwrap_err(), CONTRADICTION);
}

#[test]
fn an_age_nobody_can_give_is_unknown_with_its_reason() {
    let ages = |v: Value| {
        let n = v["recent"].as_array().unwrap().len();
        (0..n).fold(v, |v, i| with(v, &format!("/recent/{i}/age_seconds"), Value::Null))
    };
    for (code, observed, words) in [
        ("clock_invalid", Value::Null, "clock could not be read"),
        ("clock_behind_records", json!(900), "clock is behind times it already recorded"),
    ] {
        let v = changed(ages(real()), &[
            ("/clock", json!({"status": "unusable", "reason": code})),
            ("/oldest_pending", json!({"status": "unknown", "age_seconds": null, "reason": code})),
            ("/observed_at", observed),
        ]);
        let html = page(&v);
        assert!(html.contains("Ages are not known.") && html.contains(words) && html.contains(code) && html.contains("unknown"), "{code}");
        assert!(!html.contains("when the summary was made"), "{code}");
    }
    for (code, words) in [("age_implausible", "longer than any real one"), ("record_time_unreadable", "no readable time")] {
        let html = page(&with(real(), "/oldest_pending", json!({"status": "unknown", "age_seconds": null, "reason": code})));
        assert!(html.contains(words) && html.contains(code) && !html.contains("when the summary was made"), "{code}");
    }
    assert!(page(&empty()).contains("nothing is waiting"));
    // Records left out: the age is unknown and the page says the counts are short.
    let v = changed(real(), &[
        ("/total", json!(10)),
        ("/unexamined", json!(3)),
        ("/truncated", json!(3)),
        ("/oldest_pending", json!({"status": "unknown", "age_seconds": null, "reason": "records_not_examined"})),
    ]);
    let html = page(&v);
    assert!(html.contains("3 were not examined") && html.contains("an older one may exist") && html.contains("3 more are not listed."));
}

#[test]
fn refused_receipts_are_counted_by_reason() {
    let v = changed(real(), &[("/acknowledgements/refused", json!({"code_mismatch": 2, "not_independent": 1})), ("/acknowledgements/unexamined", json!(4))]);
    let html = page(&v);
    assert!(html.contains("carries the wrong code") && html.contains("did not come from the phone") && html.contains("value=\"3\""));
}

// ------------------------------------------------------------------ what it refuses

#[test]
fn a_summary_that_claims_more_than_it_may_is_refused() {
    for (pointer, value, code) in [
        ("/schema", json!("spudguard.notification-backlog.v2"), UNSUPPORTED),
        ("/authority", json!("retry"), AUTHORITY),
        ("/read_only", json!(false), AUTHORITY),
        ("/real_publication_verified", json!(true), AUTHORITY),
        ("/phone_delivery_verified", json!(true), AUTHORITY),
        ("/limitations", json!([]), UNSUPPORTED),
        ("/limitations/0", json!("provider_acceptance_is_handset_delivery"), UNSUPPORTED),
    ] {
        assert_eq!(read(&with(real(), pointer, value)).unwrap_err(), code, "{pointer}");
    }
}

#[test]
fn every_member_must_be_there_and_no_other_may() {
    let v = real();
    let all = members(&v);
    assert!(all.len() > 80);
    for (at, member) in all {
        let mut cut = v.clone();
        cut.pointer_mut(&at).unwrap().as_object_mut().unwrap().remove(&member);
        // The two open tallies may lack a code; what that leaves contradicts the counts.
        // So does one count alone, which an older summary has not got.
        let expected = if at == "/reasons" || member == "acceptance_unproven" { CONTRADICTION } else { FORMAT };
        assert_eq!(read(&cut).unwrap_err(), expected, "{at}/{member} absent");
    }
    for at in ["", "/clock", "/counts", "/outbox_states", "/oldest_pending", "/recent/0", "/acknowledgements"] {
        let mut more = v.clone();
        more.pointer_mut(at).unwrap().as_object_mut().unwrap().insert("last_error".into(), json!("secret"));
        assert_eq!(read(&more).unwrap_err(), FORMAT, "{at}");
    }
}

#[test]
fn counts_and_records_that_contradict_each_other_are_refused() {
    let cases: Vec<(&str, Vec<(&str, Value)>)> = vec![
        ("an acknowledgement with no receipt", vec![("/counts/handset_acknowledged", json!(2)), ("/counts/provider_accepted", json!(0))]),
        ("a receipt with no acknowledgement", vec![("/acknowledgements/accepted", json!(2))]),
        ("a count too many", vec![("/counts/queued", json!(2))]),
        ("a total too large", vec![("/total", json!(8))]),
        ("more left out than there are", vec![("/unexamined", json!(8))]),
        ("a reason that is never", vec![("/reasons/waiting", json!(0))]),
        ("an outbox count too many", vec![("/outbox_states/published", json!(4))]),
        ("another number waiting", vec![("/awaiting_send", json!(1))]),
        ("nothing waiting", vec![("/oldest_pending", json!({"status": "none", "age_seconds": null, "reason": null}))]),
        ("an age younger than a record's", vec![("/oldest_pending/age_seconds", json!(99))]),
        ("no age and no reason", vec![("/oldest_pending/age_seconds", Value::Null)]),
        ("an age nobody has", vec![("/oldest_pending/age_seconds", json!(MAX_AGE_SECONDS + 1))]),
        ("a broken clock that gives ages", vec![("/clock", json!({"status": "unusable", "reason": "clock_invalid"})), ("/observed_at", Value::Null)]),
        ("a good clock with a fault", vec![("/clock/reason", json!("clock_invalid"))]),
        ("a good clock with no time", vec![("/observed_at", Value::Null)]),
        ("an acknowledged record the provider only accepted", vec![("/recent/4/state", json!("handset_acknowledged"))]),
        ("a dry run counted as accepted", vec![("/counts/provider_accepted", json!(2)), ("/counts/acceptance_unproven", json!(0))]),
        ("a dry run listed as accepted", vec![("/recent/6/state", json!("provider_accepted"))]),
        ("a dry run the outbox still means to send", vec![("/recent/6/outbox_state", json!("pending")), ("/recent/6/awaiting_send", json!(true))]),
        ("a receipt for one never sent", vec![("/recent/0/state", json!("handset_acknowledged")), ("/recent/0/reason", json!("handset_receipt"))]),
        ("a published record waiting", vec![("/recent/4/awaiting_send", json!(true))]),
        ("a case reference that is none", vec![("/recent/4/case_ref", json!("box.lan"))]),
        ("a readable record with no case", vec![("/recent/4/case_ref", Value::Null)]),
        ("a record left out", vec![("/truncated", json!(1))]),
        ("no records", vec![("/recent", json!([]))]),
        ("too many receipts", vec![("/acknowledgements/refused", json!({"no_challenge": 256}))]),
    ];
    for (what, changes) in cases {
        assert_eq!(read(&changed(real(), &changes)).unwrap_err(), CONTRADICTION, "{what}");
    }
    // A number no counter can hold does not overflow the sums.
    assert_eq!(read(&changed(real(), &[("/counts/queued", json!(u64::MAX)), ("/counts/failed", json!(u64::MAX))])).unwrap_err(), CONTRADICTION);
}

#[test]
fn unknown_codes_odd_encodings_and_oversized_files_are_refused() {
    for (pointer, value) in [
        ("/recent/0/reason", json!("notification_http_status https://push.example/secret-topic")),
        ("/recent/0/state", json!("delivered")),
        ("/recent/0/outbox_state", json!("sent")),
        ("/recent/0/severity", json!("low")),
        ("/clock/status", json!("fine")),
        ("/reasons", json!({"token=abcdef": 6})),
        ("/acknowledgements/refused", json!({"192.0.2.7": 1})),
        ("/total", json!(6.0)),
        ("/total", json!(-6)),
        ("/total", json!("6")),
        ("/counts/acceptance_unproven", Value::Null),
    ] {
        assert_eq!(read(&with(real(), pointer, value)).unwrap_err(), FORMAT, "{pointer}");
    }
    let text = serde_json::to_string(&real()).unwrap();
    let spaced = serde_json::to_vec_pretty(&real()).unwrap();
    let twice = text.replacen("\"authority\":\"none\"", "\"authority\":\"all\",\"authority\":\"none\"", 1);
    let oversized = format!("{text}{}", " ".repeat(MAX_BACKLOG_JSON_BYTES));
    for bad in [b"".as_slice(), b"{}", b"null", b"[]", b"\xff", &spaced, twice.as_bytes(), &text.as_bytes()[..text.len() - 1], oversized.as_bytes()] {
        assert_eq!(parse(bad).unwrap_err(), FORMAT);
    }
    // One record over the most that are listed.
    let mut v = accepted_only(65);
    let one = v["recent"][0].clone();
    v["recent"].as_array_mut().unwrap().push(one);
    assert_eq!(read(&v).unwrap_err(), FORMAT);
}

#[test]
fn the_longest_list_is_read_and_stays_small() {
    let html = page(&accepted_only(MAX_ROWS));
    assert!(html.contains("19936 more are not listed."));
    assert!(html.len() < 64 * 1024, "{}", html.len());
    assert_eq!(read(&accepted_only(MAX_ROWS + 1)).unwrap_err(), CONTRADICTION);
}
