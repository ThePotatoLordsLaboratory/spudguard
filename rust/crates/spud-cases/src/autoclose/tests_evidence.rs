//! Tests for what lets a class start earning its go-live evidence: stored facts, deferred
//! decisions, shadow repeats, rule codes, the share-tripwire exemption and the progress read.

use super::deferred::{self, Due, Put};
use super::ledger::{self, Applied, Loc, Recorded, Review};
use super::policy::{self, tripwire_for};
use super::stored::{self, STORED_FACTS_FORMAT};
use super::tests::{
    DAY, T0, all, anchor_for, arb_board, arb_facts, base_for, board_with, clean, record_shadow, store, sure, ts,
};
use super::*;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use spud_proto::types::verdict::{ConfidenceBand, Disposition};
use spud_proto::types::{Severity, Timestamp};
use spud_proto::{Map, Value};

const CODE: &str = "sg-cron-success-v1";

fn coded(id: &str) -> CaseFacts {
    let mut f = clean(id);
    f.rule = RuleFacts::from_code(CODE, 3, &["login", "session"]).unwrap();
    f
}

/// Facts with every optional part filled in, and a fractional opening time.
fn full(id: &str) -> CaseFacts {
    let mut f = coded(id);
    f.opened_at = Timestamp::from_secs_f64(T0 as f64 - 1_000.25).unwrap();
    f.site_binding = Some("binding-1".into());
    f.verdicts = vec![
        sure("v-1"),
        ModelVerdict::new("v-2", "other@2", Disposition::NeedsReview, ConfidenceBand::Medium, true, Fact::NotSupplied)
            .unwrap(),
    ];
    let mut a = anchor_for(&f, AnchorBasis::ModelReviewed(sure("v-0")));
    a.shadow = true;
    a.reopened_or_disagreed = true;
    f.anchor = Some(a);
    f.first_appearance = Fact::NotSupplied;
    f.message_too_long = true;
    f
}

/// Rebuild a stored form around changed facts, with a correct digest, so only the change is
/// wrong.
fn reseal(facts: Value) -> String {
    let d = spud_proto::digest::sha256_hex(spud_proto::canonical::to_string(&facts).as_bytes());
    let mut o = Map::new();
    o.insert("digest".into(), Value::from(d.as_str()));
    o.insert("facts".into(), facts);
    o.insert("format".into(), Value::from(STORED_FACTS_FORMAT));
    spud_proto::canonical::to_string(&Value::Object(o))
}

fn facts_of(text: &str) -> Map {
    let v = spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::with_max_bytes(1 << 20)).unwrap();
    v.get("facts").and_then(Value::as_object).unwrap().clone()
}

fn code_of(r: crate::error::Result<CaseFacts>) -> &'static str {
    r.unwrap_err().code()
}

// ---- stored facts ----

#[test]
fn stored_facts_round_trip_exactly() {
    for f in [clean("case-1"), coded("case-2"), full("case-3"), {
        let mut u = clean("case-4");
        u.machine = Machine::Unmapped;
        u.addresses = Addresses::default();
        u
    }] {
        let text = f.to_stored().unwrap();
        let back = CaseFacts::from_stored(&text).unwrap();
        assert_eq!(back, f);
        assert_eq!(back.to_stored().unwrap(), text);
        // The time keeps its form (a whole second stays whole, a fraction stays a fraction).
        assert_eq!(back.opened_at.is_int_form(), f.opened_at.is_int_form());
        // The same decision either way.
        let p = Policy::compiled();
        for b in [all(ClassMode::Shadow), all(ClassMode::Live)] {
            assert_eq!(decide(&back, &p, &b, ts(T0)), decide(&f, &p, &b, ts(T0)));
        }
    }
    let text = full("case-3").to_stored().unwrap();
    assert!(text.starts_with("{\"digest\":\""));
    assert!(text.ends_with(&format!("\"format\":\"{STORED_FACTS_FORMAT}\"}}")));
}

#[test]
fn stored_facts_refusals() {
    let f = full("case-1");
    let text = f.to_stored().unwrap();
    // Another version, or none.
    let v2 = text.replace(STORED_FACTS_FORMAT, "spudguard.case_facts.v2");
    assert_eq!(code_of(CaseFacts::from_stored(&v2)), "stored_facts_unknown_format");
    let mut o = Map::new();
    o.insert("facts".into(), Value::Object(facts_of(&text)));
    assert_eq!(
        code_of(CaseFacts::from_stored(&spud_proto::canonical::to_string(&Value::Object(o)))),
        "stored_facts_unknown_format"
    );
    // A changed fact under the old digest.
    let tampered = text.replace("\"message_too_long\":true", "\"message_too_long\":false");
    assert_ne!(tampered, text);
    assert_eq!(code_of(CaseFacts::from_stored(&tampered)), "stored_facts_digest");
    // Not canonical: a space, or keys out of order.
    assert_eq!(code_of(CaseFacts::from_stored(&format!(" {text}"))), "stored_facts_not_canonical");
    let reordered = text.replacen("{\"digest\"", "{\"format\":\"x\",\"digest\"", 1);
    assert!(CaseFacts::from_stored(&reordered).is_err());
    // Not JSON at all, or too large.
    assert_eq!(code_of(CaseFacts::from_stored("not json")), "stored_facts_invalid");
    assert_eq!(code_of(CaseFacts::from_stored(&"x".repeat(stored::MAX_STORED_FACTS_BYTES + 1))), "stored_facts_too_large");
    // Correctly sealed but wrong inside: each is refused, never repaired.
    type Change = Box<dyn Fn(&mut Map)>;
    let changes: Vec<(&str, Change)> = vec![
        ("extra key", Box::new(|m| {
            m.insert("extra".into(), Value::Null);
        })),
        ("missing key", Box::new(|m| {
            m.remove("sensor_problem");
        })),
        ("unknown fact", Box::new(|m| {
            m.insert("sensor_problem".into(), Value::from("maybe"));
        })),
        ("bool as fact", Box::new(|m| {
            m.insert("sensor_problem".into(), Value::Bool(false));
        })),
        ("upper-case address", Box::new(|m| {
            m.insert("addresses".into(), Value::Array(vec![Value::from("ABC")]));
        })),
        ("unsorted addresses", Box::new(|m| {
            m.insert("addresses".into(), Value::Array(vec![Value::from("b"), Value::from("a")]));
        })),
        ("bad severity", Box::new(|m| {
            m.insert("severity".into(), Value::from("tiny"));
        })),
        ("bad digest", Box::new(|m| {
            m.insert("evidence_digest".into(), Value::from("abc"));
        })),
        ("time as text", Box::new(|m| {
            m.insert("opened_at".into(), Value::from("1700000000"));
        })),
        ("code beside a number", Box::new(|m| {
            if let Some(Value::Object(r)) = m.get_mut("rule") {
                r.insert("id".into(), Value::from(5_i64));
            }
        })),
        ("malformed code", Box::new(|m| {
            if let Some(Value::Object(r)) = m.get_mut("rule") {
                r.insert("code".into(), Value::from("SG-Upper"));
            }
        })),
        ("level 16", Box::new(|m| {
            if let Some(Value::Object(r)) = m.get_mut("rule") {
                r.insert("level".into(), Value::from(16_i64));
            }
        })),
        ("five verdicts", Box::new(|m| {
            let v = m.get("verdicts").and_then(Value::as_array).and_then(|a| a.first()).cloned().unwrap();
            m.insert("verdicts".into(), Value::Array(vec![v; 5]));
        })),
        ("two anchor bases", Box::new(|m| {
            if let Some(Value::Object(a)) = m.get_mut("anchor")
                && let Some(Value::Object(b)) = a.get_mut("basis")
            {
                b.insert("closed_by".into(), Value::from("site_binding"));
            }
        })),
        ("unknown anchor class", Box::new(|m| {
            if let Some(Value::Object(a)) = m.get_mut("anchor") {
                let mut b = Map::new();
                b.insert("closed_by".into(), Value::from("anything"));
                a.insert("basis".into(), Value::Object(b));
            }
        })),
        ("anchor address key not a digest", Box::new(|m| {
            if let Some(Value::Object(a)) = m.get_mut("anchor") {
                a.insert("address_key".into(), Value::from("k"));
            }
        })),
    ];
    for (name, change) in changes {
        let mut m = facts_of(&text);
        change(&mut m);
        let r = CaseFacts::from_stored(&reseal(Value::Object(m)));
        assert!(r.is_err(), "{name} was accepted");
        assert_ne!(r.unwrap_err().code(), "stored_facts_digest", "{name}");
    }
    // Unchanged and resealed: accepted (the refusals above are the changes, not the sealing).
    assert_eq!(CaseFacts::from_stored(&reseal(Value::Object(facts_of(&text)))).unwrap(), f);
    // Malformed facts are not written in the first place.
    let mut bad = clean("case-2");
    bad.verdicts = vec![sure("a"), sure("b"), sure("c"), sure("d"), sure("e")];
    assert!(bad.to_stored().is_err());
    let mut bad = clean("case-3");
    let mut a = anchor_for(&bad, AnchorBasis::ClosedBy(ClosingClass::SiteBinding));
    a.address_key = "not-a-digest".into();
    bad.anchor = Some(a);
    assert!(bad.to_stored().is_err());
}

// ---- rule codes ----

#[test]
fn rule_code_format_is_strict() {
    for ok in ["a", "sg-account-change-v1", "x1", &format!("a{}", "b".repeat(63))] {
        assert!(facts::valid_rule_code(ok), "{ok}");
        assert!(RuleFacts::from_code(ok, 3, &["login"]).is_ok());
    }
    for bad in ["", "1abc", "-abc", "abc-", "a--b", "Abc", "a_b", "a.b", "a b", "é", &"a".repeat(65)] {
        assert!(!facts::valid_rule_code(bad), "{bad:?}");
        assert_eq!(RuleFacts::from_code(bad, 3, &["login"]).unwrap_err().code(), "invalid_rule_code");
    }
    assert_eq!(RuleFacts::from_code("abc", 16, &["login"]).unwrap_err().code(), "invalid_rule_level");
    let r = RuleFacts::from_code(CODE, 3, &["login"]).unwrap();
    assert_eq!((r.id(), r.code()), (0, Some(CODE)));
    assert!(r.is_rule(0, Some(CODE)));
    assert!(!r.is_rule(0, None));
    let n = RuleFacts::new(0, 3, &["login"]).unwrap();
    assert!(n.is_rule(0, None) && !n.is_rule(0, Some(CODE)));
    assert_ne!(r, n);
}

#[test]
fn a_rule_code_case_goes_through_decide_ledger_and_anchor() {
    let mut s = store();
    crate::testkit::insert(&s.q, "case-c", "pending");
    let mut f = coded("case-c");
    f.site_binding = Some("binding-1".into());
    let d = decide(&f, &Policy::compiled(), &board_with(ClosingClass::SiteBinding, ClassMode::Live), ts(T0));
    let Decision::Closes(o) = &d else { panic!("{d:?}") };
    assert_eq!((o.rule_id(), o.rule_code()), (0, Some(CODE)));
    assert_eq!(o.facts().get("rule_code").and_then(Value::as_str), Some(CODE));
    let tx = s.q.db.immediate().unwrap();
    assert!(matches!(ledger::apply(&tx, &d, None).unwrap(), Applied::Closed { .. }));
    tx.commit().unwrap();
    let row = &ledger::rows_for_case(&s.q.db, Loc::Attached, "case-c").unwrap()[0];
    assert_eq!((row.rule_id, row.rule_code.as_deref(), row.anchor_shadow), (0, Some(CODE), false));
    // The old lookup takes numbers only: it never returns a coded row, even for rule 0.
    let key = f.addresses.key();
    assert!(ledger::find_anchor(&s.q.db, Loc::Attached, "asset-a", 0, &key, ts(T0 + 60), policy::REPEAT_WINDOW_SECS)
        .unwrap()
        .is_none());
    // The new lookup finds it by code, and not for numbered rule 0 or another code.
    let find = |rule: &RuleFacts, mode| {
        ledger::find_anchor_in_mode(&s.q.db, Loc::Attached, "asset-a", rule, &key, ts(T0 + 60), policy::REPEAT_WINDOW_SECS, mode)
            .unwrap()
    };
    let a = find(&f.rule, ClassMode::Live).unwrap();
    assert_eq!((a.case_id.as_str(), a.rule_id, a.rule_code.as_deref(), a.shadow), ("case-c", 0, Some(CODE), false));
    assert!(find(&RuleFacts::new(0, 3, &["login"]).unwrap(), ClassMode::Live).is_none());
    assert!(find(&RuleFacts::from_code("sg-other-v1", 3, &["login"]).unwrap(), ClassMode::Live).is_none());
    assert!(find(&f.rule, ClassMode::Off).is_none());
    // A repeat of it closes with the same code; a numbered rule 0 case does not follow it.
    let mut repeat = coded("case-r");
    repeat.anchor = Some(a.clone());
    let live = board_with(ClosingClass::RepeatOfClosed, ClassMode::Live);
    let d = decide(&repeat, &Policy::compiled(), &live, ts(T0 + 60));
    let Decision::Closes(o) = &d else { panic!("{d:?}") };
    assert_eq!((o.class(), o.rule_code()), (ClosingClass::RepeatOfClosed, Some(CODE)));
    let mut numbered = clean("case-n");
    numbered.rule = RuleFacts::new(0, 3, &["login", "session"]).unwrap();
    numbered.anchor = Some(a);
    let Decision::StaysOpen(open) = decide(&numbered, &Policy::compiled(), &live, ts(T0 + 60)) else { panic!() };
    assert!(open.unmet.contains(&(ClosingClass::RepeatOfClosed, Unmet::EarlierCaseOtherRule)));
    // The column refuses a code beside a rule number.
    let r = s.q.db.execute("UPDATE closings.auto_outcomes SET rule_id=5 WHERE case_id='case-c'", []);
    assert!(r.is_err());
}

#[test]
fn the_ledger_migrates_forward_and_keeps_old_rows() {
    let dir = crate::testkit::dir();
    let path = spud_store::DbPath::new(dir.path().join("closings.sqlite")).unwrap();
    // A version 1 ledger with one row, as an older build wrote it.
    {
        let mut db = spud_store::open_rw(&path, &ledger::ledger_open_options()).unwrap();
        assert_eq!(spud_store::migrate::migrate(&mut db, &ledger::MIGRATIONS[..1], T0 as f64).unwrap(), vec![1]);
        assert_eq!(ledger::verify_known(&db, Loc::Main).unwrap(), 1);
        assert_eq!(ledger::verify(&db, Loc::Main).unwrap_err().code(), "ledger_schema_version");
        db.execute(
            "INSERT INTO auto_outcomes(case_id,class,outcome,ending,decided_at,day,rule_id,rule_level,severity,asset_id,\
             address_key,verdict_ids,models,evidence_digest,facts,facts_sha256) VALUES('case-old','site_binding',\
             'would_close','clean',?1,?2,5501,3,'low','asset-a','k','[]','[]','d','{}',?3)",
            rusqlite::params![T0, DAY, spud_proto::digest::sha256_hex(b"{}").as_str()],
        )
        .unwrap();
        db.close().unwrap();
    }
    assert_eq!(ledger::prepare_ledger_file(&path, T0 as f64).unwrap(), vec![2]);
    let db = spud_store::open_rw(&path, &ledger::ledger_open_options()).unwrap();
    ledger::verify(&db, Loc::Main).unwrap();
    assert_eq!(ledger::verify_known(&db, Loc::Main).unwrap(), 2);
    let row = &ledger::rows_for_case(&db, Loc::Main, "case-old").unwrap()[0];
    assert_eq!((row.rule_code.as_deref(), row.anchor_shadow), (None, false));
    assert_eq!(deferred::count_deferred(&db, Loc::Main).unwrap(), 0);
    // A build that knows only version 1 refuses the migrated file and changes nothing.
    let mut db = db;
    assert!(spud_store::migrate::migrate(&mut db, &ledger::MIGRATIONS[..1], T0 as f64).is_err());
    db.close().unwrap();
}

// ---- shadow repeats ----

#[test]
fn a_shadow_repeat_follows_a_shadow_would_close_and_is_refused_when_live() {
    let mut s = store();
    record_shadow(&mut s, ClosingClass::SiteBinding, "case-first", T0);
    let first = clean("case-first");
    let key = first.addresses.key();
    let find = |s: &super::tests::Store, mode, at| {
        ledger::find_anchor_in_mode(&s.q.db, Loc::Attached, "asset-a", &first.rule, &key, ts(at), policy::REPEAT_WINDOW_SECS, mode)
            .unwrap()
    };
    // Only in shadow does a would-close count; the old lookup and live mode see nothing.
    assert!(ledger::find_anchor(&s.q.db, Loc::Attached, "asset-a", 5501, &key, ts(T0 + 60), policy::REPEAT_WINDOW_SECS)
        .unwrap()
        .is_none());
    assert!(find(&s, ClassMode::Live, T0 + 60).is_none());
    assert!(find(&s, ClassMode::Off, T0 + 60).is_none());
    let a = find(&s, ClassMode::Shadow, T0 + 60).unwrap();
    assert_eq!((a.case_id.as_str(), a.shadow, &a.basis), ("case-first", true, &AnchorBasis::ClosedBy(ClosingClass::SiteBinding)));
    // In shadow the repeat records its own would-close, marked as following a shadow anchor.
    let mut repeat = clean("case-repeat");
    repeat.anchor = Some(a.clone());
    crate::testkit::insert(&s.q, "case-repeat", "pending");
    let d = decide(&repeat, &Policy::compiled(), &board_with(ClosingClass::RepeatOfClosed, ClassMode::Shadow), ts(T0 + 60));
    let Decision::WouldClose(o) = &d else { panic!("{d:?}") };
    assert_eq!((o.class(), o.anchor_shadow()), (ClosingClass::RepeatOfClosed, true));
    assert_eq!(
        o.facts().get("earlier_case").and_then(|e| e.get("shadow")).and_then(Value::as_bool),
        Some(true)
    );
    let tx = s.q.db.immediate().unwrap();
    ledger::apply(&tx, &d, None).unwrap();
    tx.commit().unwrap();
    let row = &ledger::rows_for_case(&s.q.db, Loc::Attached, "case-repeat").unwrap()[0];
    assert!(row.anchor_shadow);
    assert_eq!(row.anchor_case_id.as_deref(), Some("case-first"));
    // The same facts with the repeat class live: refused, the case stays open.
    let d = decide(&repeat, &Policy::compiled(), &board_with(ClosingClass::RepeatOfClosed, ClassMode::Live), ts(T0 + 60));
    let Decision::StaysOpen(open) = &d else { panic!("{d:?}") };
    assert!(open.unmet.contains(&(ClosingClass::RepeatOfClosed, Unmet::EarlierCaseShadowWhileLive)));
    // An unreviewed would-close is never an anchor, nor is the repeat's own (no chains).
    record_shadow(&mut s, ClosingClass::UnreviewedAfterADay, "case-u", T0 + 100);
    assert_eq!(find(&s, ClassMode::Shadow, T0 + 200).unwrap().case_id.as_str(), "case-first");
    // A disputed would-close is no anchor.
    let seq = ledger::rows_for_case(&s.q.db, Loc::Attached, "case-first").unwrap()[0].seq;
    let tx = s.q.db.immediate().unwrap();
    sampling::record_review(&tx, seq, Review::Disagree, ts(T0 + 300)).unwrap();
    tx.commit().unwrap();
    assert!(find(&s, ClassMode::Shadow, T0 + 400).is_none());
    // A real closing comes before a shadow anchor.
    record_shadow(&mut s, ClosingClass::ModelExpected, "case-model", T0 + 450);
    assert!(find(&s, ClassMode::Shadow, T0 + 500).unwrap().shadow);
    crate::testkit::insert(&s.q, "case-real", "pending");
    let d = decide(
        &base_for(ClosingClass::SiteBinding, "case-real"),
        &Policy::compiled(),
        &board_with(ClosingClass::SiteBinding, ClassMode::Live),
        ts(T0 - 500),
    );
    let tx = s.q.db.immediate().unwrap();
    ledger::apply(&tx, &d, None).unwrap();
    tx.commit().unwrap();
    let real = find(&s, ClassMode::Shadow, T0 + 500).unwrap();
    assert_eq!((real.case_id.as_str(), real.shadow), ("case-real", false));
    assert_eq!(find(&s, ClassMode::Live, T0 + 500).unwrap().case_id.as_str(), "case-real");
}

// ---- the share tripwire per class ----

#[test]
fn share_tripwire_exemption_only_for_unreviewed() {
    let exempt = |names: &[&str]| {
        Policy::for_site(&SiteSettings {
            share_tripwire_exempt: names.iter().map(|n| (*n).to_owned()).collect(),
            ..Default::default()
        })
    };
    let p = exempt(&["unreviewed_after_a_day"]).unwrap();
    assert!(p.share_tripwire_exempt(ClosingClass::UnreviewedAfterADay));
    for c in [ClosingClass::SiteBinding, ClosingClass::RepeatOfClosed, ClosingClass::ModelExpected] {
        assert!(!p.share_tripwire_exempt(c));
        assert_eq!(exempt(&[c.code()]).unwrap_err().code(), "share_tripwire_exemption_not_allowed");
        assert_eq!(exempt(&["unreviewed_after_a_day", c.code()]).unwrap_err().code(), "share_tripwire_exemption_not_allowed");
    }
    assert_eq!(exempt(&["new_class"]).unwrap_err().code(), "unknown_closing_class");
    assert!(!Policy::compiled().share_tripwire_exempt(ClosingClass::UnreviewedAfterADay));
    // The share rule is skipped for it; the median rule still applies.
    let c = ClosingClass::UnreviewedAfterADay;
    let compiled = Policy::compiled();
    assert!(matches!(tripwire_for(&compiled, c, 95, 1_000, 100), Some(Trip::AboveShare { .. })));
    assert_eq!(tripwire_for(&p, c, 95, 1_000, 100), None);
    assert!(matches!(tripwire_for(&p, c, 31, 10, 100), Some(Trip::AboveMedian { .. })));
    assert!(matches!(tripwire_for(&p, ClosingClass::SiteBinding, 95, 1_000, 100), Some(Trip::AboveShare { .. })));
    // Through decide: a live unreviewed closing that would trip only the share rule.
    let mut b = board_with(c, ClassMode::Live);
    b.set(c, ClassStatus { mode: ClassMode::Live, closed_today: 94, median_14d: 1_000 });
    b.cases_today = 100;
    let f = base_for(c, "case-1");
    let Decision::WouldClose(held) = decide(&f, &compiled, &b, ts(T0)) else { panic!() };
    assert_eq!(held.held_by().map(|t| t.code()), Some("tripwire_above_share"));
    let Decision::Closes(o) = decide(&f, &p, &b, ts(T0)) else { panic!() };
    assert_eq!(o.facts().get("thresholds").and_then(|t| t.get("tripwire_share_exempt")).and_then(Value::as_bool), Some(true));
    b.set(c, ClassStatus { mode: ClassMode::Live, closed_today: 30, median_14d: 10 });
    let Decision::WouldClose(held) = decide(&f, &p, &b, ts(T0)) else { panic!() };
    assert_eq!(held.held_by().map(|t| t.code()), Some("tripwire_above_median"));
}

// ---- deferred decisions ----

/// A case opened an hour before T0: not old enough at T0, due a day after it was opened.
fn young(id: &str) -> CaseFacts {
    let mut f = clean(id);
    f.opened_at = ts(T0 - 3_600);
    f
}

const DUE: i64 = T0 - 3_600 + 86_400;

fn put(s: &mut super::tests::Store, f: &CaseFacts) -> Put {
    let p = Policy::compiled();
    let d = decide(f, &p, &all(ClassMode::Shadow), ts(T0));
    assert!(deferred::deferrable(&d), "{d:?}");
    let tx = s.q.db.immediate().unwrap();
    let r = deferred::put_deferred(&tx, Loc::Attached, f, &p, ts(T0)).unwrap();
    tx.commit().unwrap();
    r
}

fn decide_at(s: &mut super::tests::Store, row: &deferred::DeferredRow, at: i64) -> Due {
    let tx = s.q.db.immediate().unwrap();
    let r = deferred::decide_due(&tx, row, &Policy::compiled(), &all(ClassMode::Shadow), ts(at)).unwrap();
    tx.commit().unwrap();
    r
}

#[test]
fn deferrable_is_only_not_old_enough() {
    let p = Policy::compiled();
    let b = all(ClassMode::Shadow);
    assert!(deferred::deferrable(&decide(&young("c"), &p, &b, ts(T0))));
    assert!(!deferred::deferrable(&decide(&clean("c"), &p, &b, ts(T0))));
    let mut never = young("c");
    never.first_appearance = Fact::NotSupplied;
    assert!(!deferred::deferrable(&decide(&never, &p, &b, ts(T0))));
    let mut high = young("c");
    high.severity = Severity::High;
    assert!(!deferred::deferrable(&decide(&high, &p, &b, ts(T0))));
    let mut reviewed = young("c");
    reviewed.verdicts = vec![ModelVerdict::new("v", "m@1", Disposition::Suspicious, ConfidenceBand::High, false, Fact::No).unwrap()];
    assert!(!deferred::deferrable(&decide(&reviewed, &p, &b, ts(T0))));
}

#[test]
fn a_deferred_case_is_decided_when_due_as_would_close() {
    let mut s = store();
    let f = young("case-d");
    assert!(matches!(put(&mut s, &f), Put::New { due_at: DUE, evicted: None, .. }));
    // Idempotent per case.
    assert!(matches!(put(&mut s, &f), Put::Already { .. }));
    assert_eq!(deferred::count_deferred(&s.q.db, Loc::Attached).unwrap(), 1);
    // Outside a transaction: refused.
    assert_eq!(
        deferred::put_deferred(&s.q.db, Loc::Attached, &f, &Policy::compiled(), ts(T0)).unwrap_err().code(),
        "ledger_needs_transaction"
    );
    assert!(deferred::take_due(&s.q.db, Loc::Attached, ts(DUE - 1), 10).unwrap().is_empty());
    assert!(deferred::take_due(&s.q.db, Loc::Attached, ts(DUE), 0).is_err());
    let rows = deferred::take_due(&s.q.db, Loc::Attached, ts(DUE), 10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].facts().unwrap(), f);
    // Not yet due: nothing changes.
    assert_eq!(decide_at(&mut s, &rows[0], DUE - 1), Due::NotDue);
    let Due::Decided { decision, applied } = decide_at(&mut s, &rows[0], DUE) else { panic!() };
    let Decision::WouldClose(o) = *decision else { panic!() };
    assert_eq!(o.class(), ClosingClass::UnreviewedAfterADay);
    assert!(matches!(applied, Applied::WouldClose { recorded: Recorded::New(_), demoted: None }));
    assert_eq!(deferred::count_deferred(&s.q.db, Loc::Attached).unwrap(), 0);
    let rows_now = ledger::rows_for_case(&s.q.db, Loc::Attached, "case-d").unwrap();
    assert_eq!(rows_now.len(), 1);
    assert_eq!(rows_now[0].outcome, ledger::RowOutcome::WouldClose);
    // The copy taken earlier is now stale.
    assert_eq!(decide_at(&mut s, &rows[0], DUE), Due::Gone);
    // And the case is not deferred again once the ledger holds it.
    assert_eq!(put(&mut s, &f), Put::AlreadyDecided);
}

#[test]
fn a_deferred_case_stays_open_when_reopened_or_an_earlier_case_was_disputed() {
    let mut s = store();
    // Reopened in between: a live class closed it and the owner reopened it.
    let f = young("case-r");
    put(&mut s, &f);
    crate::testkit::insert(&s.q, "case-r", "pending");
    let mut bound = f.clone();
    bound.site_binding = Some("binding-1".into());
    let d = decide(&bound, &Policy::compiled(), &board_with(ClosingClass::SiteBinding, ClassMode::Live), ts(T0 + 10));
    let tx = s.q.db.immediate().unwrap();
    assert!(matches!(ledger::apply(&tx, &d, None).unwrap(), Applied::Closed { .. }));
    ledger::reopen(&tx, "case-r", ts(T0 + 20), "owner tapped reopen").unwrap();
    tx.commit().unwrap();
    let row = deferred::deferred_row(&s.q.db, Loc::Attached, "case-r").unwrap().unwrap();
    let Due::Decided { decision, applied: Applied::LeftOpen } = decide_at(&mut s, &row, DUE) else { panic!() };
    let Decision::StaysOpen(open) = *decision else { panic!() };
    assert!(open.never.iter().any(|h| h.kind == NeverKind::ReopenedBefore));
    assert_eq!(ledger::rows_for_case(&s.q.db, Loc::Attached, "case-r").unwrap().len(), 1, "no would-close added");
    // An earlier case on the same machine, rule and addresses was disputed in between.
    // (Other addresses than case-r, which is itself such a disputed case.)
    let other_addresses = Addresses::new(&["203.0.113.5"]).unwrap();
    let mut g = young("case-g");
    g.addresses = other_addresses.clone();
    put(&mut s, &g);
    let mut other = base_for(ClosingClass::SiteBinding, "case-other");
    other.addresses = other_addresses;
    other.opened_at = ts(T0 - 2 * 86_400);
    let d = decide(&other, &Policy::compiled(), &board_with(ClosingClass::SiteBinding, ClassMode::Shadow), ts(T0 + 30));
    let tx = s.q.db.immediate().unwrap();
    ledger::apply(&tx, &d, None).unwrap();
    tx.commit().unwrap();
    let seq = ledger::rows_for_case(&s.q.db, Loc::Attached, "case-other").unwrap()[0].seq;
    let tx = s.q.db.immediate().unwrap();
    sampling::record_review(&tx, seq, Review::Disagree, ts(T0 + 40)).unwrap();
    tx.commit().unwrap();
    let row = deferred::deferred_row(&s.q.db, Loc::Attached, "case-g").unwrap().unwrap();
    assert_eq!(decide_at(&mut s, &row, DUE), Due::HeldEarlierDisputed { earlier_case_id: "case-other".into() });
    assert!(ledger::rows_for_case(&s.q.db, Loc::Attached, "case-g").unwrap().is_empty());
    assert_eq!(deferred::count_deferred(&s.q.db, Loc::Attached).unwrap(), 0);
    assert_eq!(deferred::deferred_stats(&s.q.db, Loc::Attached).unwrap().held_earlier_disputed, 1);
    // An earlier case stored with the facts and disputed since: held too.
    let mut h = young("case-h");
    h.addresses = Addresses::new(&["192.0.2.1"]).unwrap();
    let mut a = anchor_for(&h, AnchorBasis::ClosedBy(ClosingClass::SiteBinding));
    a.case_id = CaseRef::parse("case-other").unwrap();
    h.anchor = Some(a);
    // (Put directly: with that anchor the repeat class would match at T0.)
    let tx = s.q.db.immediate().unwrap();
    deferred::put_deferred(&tx, Loc::Attached, &h, &Policy::compiled(), ts(T0)).unwrap();
    tx.commit().unwrap();
    let row = deferred::deferred_row(&s.q.db, Loc::Attached, "case-h").unwrap().unwrap();
    assert_eq!(decide_at(&mut s, &row, DUE), Due::HeldEarlierDisputed { earlier_case_id: "case-other".into() });
}

#[test]
fn a_deferred_case_follows_a_fresh_anchor_found_when_due() {
    let mut s = store();
    let mut f = young("case-late");
    f.site_binding = None;
    put(&mut s, &f);
    // After the put, a would-close by the site-binding class on the same machine and rule.
    record_shadow(&mut s, ClosingClass::SiteBinding, "case-first", T0 + 100);
    let row = deferred::deferred_row(&s.q.db, Loc::Attached, "case-late").unwrap().unwrap();
    let Due::Decided { decision, .. } = decide_at(&mut s, &row, DUE) else { panic!() };
    let Decision::WouldClose(o) = *decision else { panic!() };
    // The repeat class comes before the unreviewed one and now matches, on a shadow anchor.
    assert_eq!((o.class(), o.anchor_shadow()), (ClosingClass::RepeatOfClosed, true));
    assert_eq!(o.anchor_case_id().map(CaseRef::as_str), Some("case-first"));
}

#[test]
fn deferred_rows_postpone_refuse_unreadable_and_need_a_transaction() {
    let mut s = store();
    let f = young("case-p");
    put(&mut s, &f);
    let row = deferred::deferred_row(&s.q.db, Loc::Attached, "case-p").unwrap().unwrap();
    // The site lengthened the wait: still not old enough, the row moves on.
    let longer = Policy::for_site(&SiteSettings { unreviewed_after_secs: Some(2 * 86_400), ..Default::default() }).unwrap();
    let tx = s.q.db.immediate().unwrap();
    let r = deferred::decide_due(&tx, &row, &longer, &all(ClassMode::Shadow), ts(DUE)).unwrap();
    tx.commit().unwrap();
    assert_eq!(r, Due::Postponed { due_at: T0 - 3_600 + 2 * 86_400 });
    assert!(deferred::take_due(&s.q.db, Loc::Attached, ts(DUE), 10).unwrap().is_empty());
    assert_eq!(decide_at(&mut s, &row, DUE), Due::Gone, "the old copy is stale");
    // Facts changed under their digest: never guessed at.
    s.q.db.execute("UPDATE closings.deferred_decisions SET facts=replace(facts,'asset-a','asset-z')", []).unwrap();
    let row = deferred::deferred_row(&s.q.db, Loc::Attached, "case-p").unwrap().unwrap();
    assert!(row.facts().is_err());
    assert!(deferred::verify_deferred(&s.q.db, Loc::Attached).is_err());
    assert_eq!(decide_at(&mut s, &row, T0 + 3 * 86_400), Due::Unreadable);
    assert!(ledger::rows_for_case(&s.q.db, Loc::Attached, "case-p").unwrap().is_empty());
    assert_eq!(deferred::deferred_stats(&s.q.db, Loc::Attached).unwrap().unreadable, 1);
    assert_eq!(deferred::verify_deferred(&s.q.db, Loc::Attached).unwrap(), 0);
    // Removing and decide need a transaction.
    put(&mut s, &young("case-q"));
    let row = deferred::deferred_row(&s.q.db, Loc::Attached, "case-q").unwrap().unwrap();
    assert!(deferred::remove_deferred(&s.q.db, Loc::Attached, "case-q").is_err());
    assert!(deferred::decide_due(&s.q.db, &row, &Policy::compiled(), &all(ClassMode::Shadow), ts(DUE)).is_err());
    let tx = s.q.db.immediate().unwrap();
    assert!(deferred::remove_deferred(&tx, Loc::Attached, "case-q").unwrap());
    assert!(!deferred::remove_deferred(&tx, Loc::Attached, "case-q").unwrap());
    tx.commit().unwrap();
    assert_eq!(decide_at(&mut s, &row, DUE), Due::Gone);
}

#[test]
fn a_live_closing_of_a_deferred_case_that_is_no_longer_open_records_nothing() {
    let mut s = store();
    put(&mut s, &young("case-l"));
    crate::testkit::insert(&s.q, "case-l", "incomplete");
    let row = deferred::deferred_row(&s.q.db, Loc::Attached, "case-l").unwrap().unwrap();
    let tx = s.q.db.immediate().unwrap();
    let r = deferred::decide_due(&tx, &row, &Policy::compiled(), &all(ClassMode::Live), ts(DUE)).unwrap();
    tx.commit().unwrap();
    assert_eq!(r, Due::CaseNotOpen);
    assert!(ledger::rows_for_case(&s.q.db, Loc::Attached, "case-l").unwrap().is_empty());
    assert_eq!(deferred::count_deferred(&s.q.db, Loc::Attached).unwrap(), 0);
}

#[test]
fn the_deferred_table_is_bounded_and_an_evicted_case_is_never_decided() {
    assert_eq!(deferred::MAX_DEFERRED, 50_000);
    let mut s = store();
    fn put_small(s: &mut super::tests::Store, id: &str) -> Put {
        let tx = s.q.db.immediate().unwrap();
        let r = deferred::put_bounded(&tx, Loc::Attached, &young(id), &Policy::compiled(), ts(T0), 3, 2).unwrap();
        tx.commit().unwrap();
        r
    }
    for id in ["c-1", "c-2", "c-3"] {
        assert!(matches!(put_small(&mut s, id), Put::New { evicted: None, .. }));
    }
    assert!(matches!(put_small(&mut s, "c-4"), Put::New { evicted: Some(ref e), .. } if e == "c-1"));
    assert_eq!(deferred::count_deferred(&s.q.db, Loc::Attached).unwrap(), 3);
    // The evicted case is not taken back, so it is never decided as would close.
    assert_eq!(put_small(&mut s, "c-1"), Put::WasEvicted);
    let due = deferred::take_due(&s.q.db, Loc::Attached, ts(DUE), 10).unwrap();
    assert_eq!(due.iter().map(|r| r.case_id.as_str()).collect::<Vec<_>>(), ["c-2", "c-3", "c-4"]);
    for row in &due {
        assert!(matches!(decide_at(&mut s, row, DUE), Due::Decided { decision, .. } if matches!(*decision, Decision::WouldClose(_))));
    }
    assert!(ledger::rows_for_case(&s.q.db, Loc::Attached, "c-1").unwrap().is_empty());
    let st = deferred::deferred_stats(&s.q.db, Loc::Attached).unwrap();
    assert_eq!((st.rows, st.evicted, st.refused_evicted), (0, 1, 1));
    // The memory of evicted cases has its own bound: the oldest is forgotten first.
    for id in ["c-5", "c-6", "c-7", "c-8", "c-9"] {
        put_small(&mut s, id);
    }
    // Evicted so far: c-1, c-5, c-6; only the last two are remembered.
    assert_eq!(deferred::deferred_stats(&s.q.db, Loc::Attached).unwrap().evicted, 3);
    assert_eq!(put_small(&mut s, "c-6"), Put::WasEvicted);
    assert_eq!(put_small(&mut s, "c-5"), Put::WasEvicted);
}

#[test]
fn a_row_decided_twice_after_a_crash_records_nothing_twice() {
    let mut s = store();
    put(&mut s, &young("case-x"));
    let row = deferred::deferred_row(&s.q.db, Loc::Attached, "case-x").unwrap().unwrap();
    // A crash before the commit: nothing stays, the row is still there.
    {
        let tx = s.q.db.immediate().unwrap();
        assert!(matches!(
            deferred::decide_due(&tx, &row, &Policy::compiled(), &all(ClassMode::Shadow), ts(DUE)).unwrap(),
            Due::Decided { .. }
        ));
        drop(tx);
    }
    assert!(ledger::rows_for_case(&s.q.db, Loc::Attached, "case-x").unwrap().is_empty());
    assert_eq!(deferred::deferred_row(&s.q.db, Loc::Attached, "case-x").unwrap().as_ref(), Some(&row));
    let Due::Decided { applied: Applied::WouldClose { recorded: Recorded::New(seq), .. }, .. } = decide_at(&mut s, &row, DUE) else {
        panic!()
    };
    // The same row back again (for example restored from an older copy) and decided again.
    s.q.db
        .execute(
            "INSERT INTO closings.deferred_decisions(seq,case_id,due_at,put_at,facts) VALUES(?1,?2,?3,?4,?5)",
            rusqlite::params![row.seq, row.case_id, row.due_at, row.put_at, row.stored],
        )
        .unwrap();
    let Due::Decided { applied: Applied::WouldClose { recorded, .. }, .. } = decide_at(&mut s, &row, DUE) else { panic!() };
    assert_eq!(recorded, Recorded::Already(seq));
    assert_eq!(ledger::rows_for_case(&s.q.db, Loc::Attached, "case-x").unwrap().len(), 1);
    assert_eq!(deferred::count_deferred(&s.q.db, Loc::Attached).unwrap(), 0);
}

/// A dispute made while the clock was ahead (so dated later than now) still holds the case.
#[test]
fn a_dispute_from_a_clock_that_ran_ahead_still_holds_a_deferred_case() {
    let mut s = store();
    put(&mut s, &young("case-g"));
    record_shadow(&mut s, ClosingClass::SiteBinding, "case-other", DUE + 3_600);
    let seq = ledger::rows_for_case(&s.q.db, Loc::Attached, "case-other").unwrap()[0].seq;
    let tx = s.q.db.immediate().unwrap();
    sampling::record_review(&tx, seq, Review::Disagree, ts(DUE + 3_700)).unwrap();
    tx.commit().unwrap();
    // The clock was set back before the case came due.
    let row = deferred::deferred_row(&s.q.db, Loc::Attached, "case-g").unwrap().unwrap();
    assert_eq!(decide_at(&mut s, &row, DUE), Due::HeldEarlierDisputed { earlier_case_id: "case-other".into() });
    assert!(ledger::rows_for_case(&s.q.db, Loc::Attached, "case-g").unwrap().is_empty());
}

/// The same for a closing: a row whose case the ledger already closed goes, closes nothing
/// twice, and does not come back as an error at the head of every later pass.
#[test]
fn a_row_of_a_case_already_closed_is_dropped_and_not_retried_forever() {
    let mut s = store();
    put(&mut s, &young("case-x"));
    crate::testkit::insert(&s.q, "case-x", "pending");
    let row = deferred::deferred_row(&s.q.db, Loc::Attached, "case-x").unwrap().unwrap();
    let live = |s: &mut super::tests::Store| {
        let tx = s.q.db.immediate().unwrap();
        let r = deferred::decide_due(&tx, &row, &Policy::compiled(), &all(ClassMode::Live), ts(DUE));
        tx.commit().unwrap();
        r
    };
    assert!(matches!(live(&mut s).unwrap(), Due::Decided { applied: Applied::Closed { .. }, .. }));
    let closed = ledger::rows_for_case(&s.q.db, Loc::Attached, "case-x").unwrap();
    s.q.db
        .execute(
            "INSERT INTO closings.deferred_decisions(seq,case_id,due_at,put_at,facts) VALUES(?1,?2,?3,?4,?5)",
            rusqlite::params![row.seq, row.case_id, row.due_at, row.put_at, row.stored],
        )
        .unwrap();
    assert_eq!(live(&mut s).unwrap(), Due::CaseNotOpen);
    assert_eq!(deferred::count_deferred(&s.q.db, Loc::Attached).unwrap(), 0);
    assert_eq!(ledger::rows_for_case(&s.q.db, Loc::Attached, "case-x").unwrap(), closed);
}

// ---- progress ----

#[test]
fn progress_towards_going_live() {
    let mut s = store();
    let tx = s.q.db.immediate().unwrap();
    ledger::start_classes(&tx, Loc::Attached, DAY - 5, T0).unwrap();
    tx.commit().unwrap();
    for n in 0..3 {
        record_shadow(&mut s, ClosingClass::SiteBinding, &format!("c-{n}"), T0 - 86_400);
    }
    let seq = ledger::rows_for_case(&s.q.db, Loc::Attached, "c-0").unwrap()[0].seq;
    let tx = s.q.db.immediate().unwrap();
    sampling::record_review(&tx, seq, Review::Agree, ts(T0)).unwrap();
    tx.commit().unwrap();
    let p = Policy::for_site(&SiteSettings { off: vec!["model_expected".into()], go_live_min_would_close: Some(500), ..Default::default() })
        .unwrap();
    let all_p = progress::class_progress(&s.q.db, Loc::Attached, &p, DAY).unwrap();
    assert_eq!(all_p.len(), 4);
    let sb = all_p[0];
    assert_eq!(sb.class, ClosingClass::SiteBinding);
    assert_eq!((sb.mode, sb.stored_mode, sb.since_day, sb.days_in_mode), (ClassMode::Shadow, Some(ClassMode::Shadow), Some(DAY - 5), 5));
    assert_eq!((sb.would_close, sb.disputed, sb.agreed), (3, 0, 1));
    assert_eq!((sb.days_needed, sb.would_close_needed, sb.agreed_needed), (9, 497, 9));
    assert!(!sb.counts_met());
    let v = sb.to_value();
    assert_eq!(v.get("would_close_needed").and_then(Value::as_u64), Some(497));
    assert_eq!(v.get("class").and_then(Value::as_str), Some("site_binding"));
    assert_eq!(all_p[2].mode, ClassMode::Off);
    assert_eq!((all_p[2].days_needed, all_p[2].would_close_needed), (0, 0));
    // A disagreement shows as disputed (and restarts the shadow when evaluated).
    let seq = ledger::rows_for_case(&s.q.db, Loc::Attached, "c-1").unwrap()[0].seq;
    // The answer alone, without the mode change `record_review` makes, to see the count on
    // the current period.
    s.q.db
        .execute(
            "UPDATE closings.auto_outcomes SET review='disagree',reviewed_at=?1,review_day=?2 WHERE seq=?3",
            rusqlite::params![T0, DAY, seq],
        )
        .unwrap();
    let sb = progress::class_progress(&s.q.db, Loc::Attached, &p, DAY).unwrap()[0];
    assert_eq!(sb.disputed, 1);
    // A class never started reads as shadow with no day.
    let fresh = store();
    let f0 = progress::class_progress(&fresh.q.db, Loc::Attached, &Policy::compiled(), DAY).unwrap()[0];
    assert_eq!((f0.mode, f0.stored_mode, f0.since_day, f0.would_close_needed), (ClassMode::Shadow, None, None, 200));
    // Enough of everything: counts met.
    let mut e = sb;
    e.disputed = 0;
    e.days_needed = 0;
    e.would_close_needed = 0;
    e.agreed_needed = 0;
    assert!(e.counts_met());
}

// ---- properties ----

proptest! {
    #![proptest_config(ProptestConfig { cases: 2_000, ..ProptestConfig::default() })]

    #[test]
    fn stored_facts_round_trip_for_any_facts(f in arb_facts()) {
        let text = f.to_stored().unwrap();
        let back = CaseFacts::from_stored(&text).unwrap();
        prop_assert_eq!(&back, &f);
        prop_assert_eq!(back.to_stored().unwrap(), text);
    }

    #[test]
    fn a_shadow_anchor_never_makes_a_live_repeat(mut f in arb_facts(), b in arb_board()) {
        if let Some(a) = f.anchor.as_mut() {
            a.shadow = true;
        }
        let mut b = b;
        let st = b.get(ClosingClass::RepeatOfClosed);
        b.set(ClosingClass::RepeatOfClosed, ClassStatus { mode: ClassMode::Live, ..st });
        let d = decide(&f, &Policy::compiled(), &b, ts(T0));
        if let Some(o) = d.outcome() {
            prop_assert!(o.class() != ClosingClass::RepeatOfClosed);
        }
    }

    #[test]
    fn no_input_closes_a_never_list_case_with_codes_shadow_anchors_or_exemptions(f in arb_facts(), b in arb_board(), ex in any::<bool>()) {
        let p = if ex {
            Policy::for_site(&SiteSettings { share_tripwire_exempt: vec!["unreviewed_after_a_day".into()], ..Default::default() }).unwrap()
        } else {
            Policy::compiled()
        };
        let d = decide(&f, &p, &b, ts(T0));
        if !never_hits(&f).is_empty() {
            prop_assert!(d.outcome().is_none());
        }
        if let Some(o) = d.outcome() {
            prop_assert!(never_hits(&f).is_empty());
            if o.anchor_shadow() {
                prop_assert_eq!(b.mode(&p, ClosingClass::RepeatOfClosed), ClassMode::Shadow);
                prop_assert!(!o.is_closing());
            }
            prop_assert_eq!(o.rule_code(), f.rule.code());
        }
    }
}

/// Deferred decisions over arbitrary facts and boards, through the real ledger: nothing on
/// the never-list is ever recorded as would-close or closed.
#[test]
fn no_deferred_decision_records_a_never_list_case() {
    let s = std::cell::RefCell::new(store());
    let mut runner = TestRunner::new(Config { cases: 300, ..Config::default() });
    let n = std::cell::Cell::new(0_u64);
    runner
        .run(&(arb_facts(), arb_board(), any::<bool>()), |(mut f, b, reopened_in_between)| {
            n.set(n.get() + 1);
            let id = format!("case-p{}", n.get());
            f.case_id = CaseRef::parse(&id).unwrap();
            let mut store = s.borrow_mut();
            let tx = store.q.db.immediate().unwrap();
            let put = deferred::put_deferred(&tx, Loc::Attached, &f, &Policy::compiled(), ts(T0)).unwrap();
            let new = matches!(put, Put::New { .. });
            prop_assert!(new);
            if reopened_in_between {
                // A disputed earlier row of this very case.
                tx.execute(
                    "INSERT INTO closings.auto_outcomes(case_id,class,outcome,ending,decided_at,day,rule_id,rule_level,\
                     severity,asset_id,address_key,verdict_ids,models,evidence_digest,facts,facts_sha256,review) \
                     VALUES(?1,'site_binding','would_close','clean',?2,?3,1,3,'low','asset-z','k','[]','[]','d','{}',\
                     ?4,'disagree')",
                    rusqlite::params![id, T0, DAY, spud_proto::digest::sha256_hex(b"{}").as_str()],
                )
                .unwrap();
            }
            let row = deferred::deferred_row(&tx, Loc::Attached, &id).unwrap().unwrap();
            let at = ts(T0 + 2 * 86_400);
            let due = deferred::decide_due(&tx, &row, &Policy::compiled(), &b, at).unwrap();
            let mut refreshed = f.clone();
            refreshed.reopened_before = f.reopened_before || reopened_in_between;
            if let Due::Decided { decision, .. } = &due
                && let Some(o) = decision.outcome()
            {
                prop_assert!(never_hits(&refreshed).is_empty(), "{:?}", never_hits(&refreshed));
                prop_assert!(!reopened_in_between);
                if o.anchor_shadow() {
                    prop_assert_eq!(b.mode(&Policy::compiled(), ClosingClass::RepeatOfClosed), ClassMode::Shadow);
                }
            }
            if !never_hits(&refreshed).is_empty() {
                let recorded = ledger::rows_for_case(&tx, Loc::Attached, &id)
                    .unwrap()
                    .iter()
                    .filter(|r| r.review.is_none())
                    .count();
                prop_assert_eq!(recorded, 0);
            }
            tx.commit().unwrap();
            Ok(())
        })
        .unwrap();
}
