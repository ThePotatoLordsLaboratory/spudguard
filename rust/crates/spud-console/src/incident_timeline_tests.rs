//! Tests for the single-case incident timeline. Made-up ids, documentation addresses only.

use super::*;
use crate::answers::{StoredAnswer, Wrong};
use crate::case_detail::{ModelAnswer, ReviewAttempt};

const CASE: &str = "evt-case-a";
const T0: f64 = 1_700_000_000.0;

fn item(kind: EntryKind, received: Option<f64>, text: &str) -> TimelineItem {
    let mut i = TimelineItem::new(CASE, kind, text);
    i.received_at = received;
    i.receipt_clock = ReceiptClock::Manager;
    i
}

fn numbered(kind: EntryKind, seq: u64, received: Option<f64>, text: &str) -> TimelineItem {
    TimelineItem { sequence: Some(seq), ..item(kind, received, text) }
}

fn run(items: &[TimelineItem]) -> IncidentTimeline {
    build(CASE, items, false).unwrap()
}

fn texts(t: &IncidentTimeline) -> Vec<&str> {
    t.entries().iter().map(|e| e.text.as_str()).collect()
}

fn doubts<'a>(t: &'a IncidentTimeline, text: &str) -> &'a [Doubt] {
    &t.entries().iter().find(|e| e.text == text).unwrap().doubts
}

fn page(t: &IncidentTimeline) -> String {
    render_incident_timeline_html(t).into_string()
}

#[test]
fn every_kind_joins_one_timeline_in_order_of_clean_times() {
    let kinds = [
        EntryKind::CaseEvent,
        EntryKind::Finding,
        EntryKind::AiReview,
        EntryKind::Notification,
        EntryKind::OperatorDecision,
        EntryKind::ResponseReceipt,
        EntryKind::RecoveryReceipt,
    ];
    let mut items: Vec<_> = kinds.iter().zip(0u32..).map(|(k, n)| item(*k, Some(T0 + f64::from(n)), k.words())).collect();
    let forward = run(&items);
    items.reverse();
    let t = run(&items);
    assert_eq!(t, forward, "the order the items came in changes nothing");
    assert_eq!(t.entries().iter().map(|e| e.kind).collect::<Vec<_>>(), kinds);
    assert!(!t.clock_order_uncertain() && !t.truncated_at_bound());
    assert!(t.entries().iter().all(|e| !e.clock_order_uncertain && e.doubts.is_empty()));
    let html = page(&t);
    for k in kinds {
        assert!(html.contains(&format!("<strong>{}</strong>", k.words())), "{k:?}");
    }
    assert!(html.contains("Received 2023-11-14 22:13:20 UTC (manager's clock)"), "{html}");
    assert!(!html.contains("uncertain"), "{html}");
}

#[test]
fn sequence_and_both_times_are_kept() {
    let mut i = numbered(EntryKind::CaseEvent, 42, Some(T0 + 60.0), "seen");
    i.source_observed_at = Some(T0);
    i.reference = Some("receipt-7".into());
    let t = run(&[i]);
    let e = &t.entries()[0];
    assert_eq!((e.sequence, e.received_at, e.source_observed_at), (Some(42), Some(T0 + 60.0), Some(T0)));
    assert!(!e.clock_order_uncertain, "a late delivery is not a doubt");
    let html = page(&t);
    for want in ["#42", "Received 2023-11-14 22:14:20 UTC", "Source says 2023-11-14 22:13:20 UTC", "receipt-7"] {
        assert!(html.contains(want), "{want}: {html}");
    }
}

#[test]
fn a_skewed_clock_never_overrides_the_sequence_and_is_flagged() {
    let t = run(&[
        numbered(EntryKind::CaseEvent, 1, Some(T0), "one"),
        numbered(EntryKind::CaseEvent, 2, Some(T0 + 900.0), "two, ahead"),
        numbered(EntryKind::CaseEvent, 3, Some(T0 + 20.0), "three"),
        numbered(EntryKind::CaseEvent, 4, Some(T0 + 1000.0), "four"),
        item(EntryKind::Finding, Some(T0 + 10.0), "between"),
    ]);
    assert_eq!(texts(&t), ["one", "between", "two, ahead", "three", "four"]);
    assert!(t.clock_order_uncertain());
    assert_eq!(t.uncertain_entries(), 2);
    for both in ["two, ahead", "three"] {
        assert_eq!(doubts(&t, both), [Doubt::SequenceDisagrees]);
    }
    for sure in ["one", "between", "four"] {
        assert!(doubts(&t, sure).is_empty(), "{sure}");
    }
    // The times themselves are shown as recorded, not corrected.
    assert_eq!(t.entries()[3].received_at, Some(T0 + 20.0));
    let html = page(&t);
    assert!(html.contains("Clock order uncertain.") && html.contains("do not settle the order: 2 of 5."), "{html}");
    assert!(html.contains("numbering and the received times disagree"));
}

#[test]
fn sequences_of_different_streams_are_never_compared() {
    let mut other = numbered(EntryKind::CaseEvent, 1, Some(T0 + 50.0), "other stream");
    other.stream = "sensor_b".into();
    let t = run(&[numbered(EntryKind::CaseEvent, 9, Some(T0), "first"), other]);
    assert_eq!(texts(&t), ["first", "other stream"]);
    assert!(!t.clock_order_uncertain());
}

#[test]
fn missing_and_invalid_times_are_flagged_and_never_filled_in() {
    let t = run(&[
        numbered(EntryKind::CaseEvent, 1, None, "before any time"),
        numbered(EntryKind::CaseEvent, 2, Some(T0), "timed"),
        numbered(EntryKind::CaseEvent, 3, None, "after it"),
        item(EntryKind::Notification, None, "no time, no number"),
        item(EntryKind::Finding, Some(T0 + 5.0), "later"),
        item(EntryKind::Finding, Some(f64::NAN), "not a number"),
        item(EntryKind::Finding, Some(-1.0), "negative"),
        item(EntryKind::Finding, Some(0.0), "zero"),
        item(EntryKind::Finding, Some(9e12), "far off"),
    ]);
    assert_eq!(&texts(&t)[..4], ["before any time", "timed", "after it", "later"]);
    assert_eq!(doubts(&t, "before any time"), [Doubt::NoTime]);
    assert_eq!(doubts(&t, "no time, no number"), [Doubt::NoTime]);
    assert!(doubts(&t, "timed").is_empty());
    for bad in ["not a number", "negative", "zero", "far off"] {
        assert_eq!(doubts(&t, bad), [Doubt::InvalidTime], "{bad}");
    }
    assert_eq!(t.entries().iter().filter(|e| e.received_at.is_none()).count(), 7, "no time is made up");
    let html = page(&t);
    assert_eq!(html.matches("Received time unknown").count(), 7);
    assert!(!html.contains("NaN") && !html.contains("1970"), "{html}");
}

#[test]
fn equal_times_duplicate_numbers_and_doubtful_clocks_are_flagged() {
    // Equal times settle nothing between streams; one stream's own numbers do settle it.
    let t = run(&[item(EntryKind::CaseEvent, Some(T0), "a"), item(EntryKind::Finding, Some(T0), "b")]);
    assert!(t.entries().iter().all(|e| e.doubts == [Doubt::SameTime]));
    let t = run(&[numbered(EntryKind::CaseEvent, 1, Some(T0), "a"), numbered(EntryKind::CaseEvent, 2, Some(T0), "b")]);
    assert!(!t.clock_order_uncertain());
    let t = run(&[numbered(EntryKind::CaseEvent, 1, Some(T0), "a"), numbered(EntryKind::CaseEvent, 1, Some(T0 + 1.0), "b")]);
    assert!(t.entries().iter().all(|e| e.doubts == [Doubt::DuplicateSequence]));

    let mut ahead = item(EntryKind::CaseEvent, Some(T0), "ahead");
    ahead.source_observed_at = Some(T0 + CLOCK_AHEAD_SECONDS + 1.0);
    assert_eq!(doubts(&run(&[ahead.clone()]), "ahead"), [Doubt::SourceClockAhead]);
    ahead.source_observed_at = Some(T0 + CLOCK_AHEAD_SECONDS);
    assert!(!run(&[ahead.clone()]).clock_order_uncertain());
    ahead.source_clock_untrusted = true;
    assert_eq!(doubts(&run(&[ahead]), "ahead"), [Doubt::SourceClockUntrusted]);

    // A time nobody's clock vouches for, and times from two clocks.
    let mut unknown = item(EntryKind::CaseEvent, Some(T0), "unknown");
    unknown.receipt_clock = ReceiptClock::Unknown;
    assert_eq!(doubts(&run(&[unknown]), "unknown"), [Doubt::UnknownClock]);
    let mut console = item(EntryKind::OperatorDecision, Some(T0 + 60.0), "console");
    console.receipt_clock = ReceiptClock::Console;
    let t = run(&[item(EntryKind::CaseEvent, Some(T0), "manager"), console]);
    assert!(t.clocks_differ() && t.clock_order_uncertain() && t.uncertain_entries() == 0);
    assert!(page(&t).contains("more than one clock"));
}

#[test]
fn truncation_keeps_both_ends_and_says_so() {
    let at = |n: u32| item(EntryKind::CaseEvent, Some(T0 + f64::from(n)), &format!("entry {n}"));
    let t = run(&(0..256).map(at).collect::<Vec<_>>());
    assert!(!t.truncated_at_bound() && t.omitted() == 0 && t.entries().len() == MAX_TIMELINE_ENTRIES);

    let mut many: Vec<_> = (0..300).map(at).collect();
    many.push(item(EntryKind::Notification, Some(T0 + 150.0), "a doubtful one that is left out"));
    let t = run(&many);
    assert!(t.truncated_at_bound());
    assert_eq!((t.total(), t.omitted(), t.entries().len()), (301, 45, MAX_TIMELINE_ENTRIES));
    assert_eq!(t.entries()[FIRST_ENTRIES - 1].text, "entry 127");
    assert_eq!(t.entries()[FIRST_ENTRIES].text, "entry 172");
    assert_eq!(t.entries().last().unwrap().text, "entry 299");
    assert!(t.clock_order_uncertain(), "a doubt among those left out still counts");
    let html = page(&t);
    assert!(html.contains("and the last: 45 of 301.") && html.contains("Entries left out here: 45."), "{html}");
    let json = serde_json::to_value(&t).unwrap();
    assert_eq!((&json["truncated_at_bound"], &json["clock_order_uncertain"]), (&true.into(), &true.into()));

    let over = vec![at(0); MAX_TIMELINE_ITEMS + 1];
    assert_eq!(build(CASE, &over, false).unwrap_err().code(), "incident_timeline_input_bound");
}

#[test]
fn one_case_only_and_only_known_identifiers() {
    let mut other = item(EntryKind::CaseEvent, Some(T0), "x");
    other.case_id = "evt-case-b".into();
    assert_eq!(build(CASE, &[other], false).unwrap_err().code(), "incident_timeline_case_mismatch");
    for bad in ["", "<b>", "a b", "../x"] {
        assert_eq!(build(bad, &[], false).unwrap_err().code(), "incident_timeline_identifier", "{bad}");
        let mut i = item(EntryKind::CaseEvent, Some(T0), "x");
        i.reference = Some(bad.into());
        assert_eq!(build(CASE, &[i], false).unwrap_err().code(), "incident_timeline_identifier", "{bad}");
        let mut i = item(EntryKind::CaseEvent, Some(T0), "x");
        i.stream = bad.into();
        assert_eq!(build(CASE, &[i], false).unwrap_err().code(), "incident_timeline_identifier", "{bad}");
    }
}

#[test]
fn markup_in_a_record_is_inert() {
    let t = run(&[item(EntryKind::CaseEvent, Some(T0), "<script>alert(1)</script><img src=x onerror=alert(1)> \"' \u{202e}x")]);
    let html = page(&t);
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;&lt;img"), "{html}");
    for bad in ["<script", "<img", "javascript:", "style=", "<form", "href=", "\u{202e}"] {
        assert!(!html.contains(bad), "{bad}: {html}");
    }
}

#[test]
fn private_details_are_redacted_in_the_value_and_on_the_page() {
    let mut i = item(
        EntryKind::ResponseReceipt,
        Some(T0),
        "block 198.51.100.7 from box.lan, log /var/lib/app/q.db, password=hunter2, owner@example.org, aa:bb:cc:dd:ee:0f, v6 2001:db8::42",
    );
    i.reference = Some("203.0.113.9".into());
    let long = item(EntryKind::Finding, Some(T0 + 1.0), &format!("{} token=abc123secret", "x ".repeat(1200)));
    let t = run(&[i, long]);
    let all = format!("{t:?}{}{}", page(&t), serde_json::to_string(&t).unwrap());
    for leak in ["198.51.100.7", "box.lan", "/var/lib", "hunter2", "owner@", "aa:bb", "2001:db8", "203.0.113.9", "abc123secret"] {
        assert!(!all.contains(leak), "{leak}: {all}");
    }
    for marker in ["[redacted-ip]", "[redacted-host]", "[redacted-path]", "[redacted-secret]", "[redacted-email]", "[redacted-mac]"] {
        assert!(all.contains(marker), "{marker}");
    }
    assert_eq!(t.redactions().total(), 8);
    assert!(page(&t).contains("Private details replaced with a marker: 8."));
    assert_eq!(t.entries()[1].text, TEXT_TOO_LONG);
}

#[test]
fn an_empty_or_incomplete_timeline_claims_nothing() {
    let t = build(CASE, &[], true).unwrap();
    assert!(!t.clock_order_uncertain() && t.source_incomplete());
    let html = page(&t);
    assert!(html.contains("Missing entries do not mean nothing happened.") && html.contains("Some records could not be read."), "{html}");
}

#[test]
fn the_largest_timeline_stays_under_its_ceiling() {
    let long = "\"".repeat(MAX_TEXT_CHARS * 2);
    let items: Vec<_> = (0..u32::try_from(MAX_TIMELINE_ITEMS).unwrap())
        .map(|_| {
            let mut i = numbered(EntryKind::OperatorDecision, u64::MAX, Some(f64::NAN), &long);
            i.source_observed_at = Some(T0);
            i.source_clock_untrusted = true;
            i.receipt_clock = ReceiptClock::Unknown;
            i.reference = Some("r".repeat(MAX_REFERENCE_CHARS));
            i
        })
        .collect();
    let html = page(&run(&items));
    assert!(html.len() < MAX_INCIDENT_TIMELINE_HTML_BYTES, "{}", html.len());
}

#[test]
fn the_console_s_own_records_become_items_in_fixed_words() {
    let review = CaseReview::Asked(Box::new(ReviewAttempt {
        at: Some(T0),
        outcome: "verdict".into(),
        answer: Some(ModelAnswer { disposition: "suspicious".into(), summary: Some("model words".into()), ..ModelAnswer::default() }),
        ..ReviewAttempt::default()
    }));
    let rules = RulesConclusion { decided_at: Some(T0 + 1.0), closing: Closing::StaysOpen, first_appearance: None, never_close: vec![], reasons_kept: true };
    let trial = SystemStep { at: Some(1_700_000_002), kind: StepKind::Action("block_address".into()), for_real: false, until: None };
    let kept = SystemStep { at: Some(1_700_000_003), kind: StepKind::KeptOpen, for_real: true, until: None };
    let answer = StoredAnswer { seq: 7, at: 1_700_000_004, answer: "wrong".into(), wrong: Some(Wrong::NeededMe), note: Some("owner words".into()), actor: "operator".into(), about: crate::answers::About { rules: "stays_open".into(), front: "not_asked".into(), second: "waiting".into() } };
    let look = Look { who: Some("owner".into()), at: Some(T0 + 5.0), answer: Some("right".into()), code: None, reason: None };
    let line = TimelineEntry { source_seq: Some(3), received_at: Some(T0 + 6.0), event_at: Some(T0), kind: TimelineKind::Notified, text: "Sent".into() };

    assert!(TimelineItem::from_review(CASE, &CaseReview::Waiting).is_none());
    assert!(TimelineItem::from_look(CASE, &Look::default()).is_none());
    let unknown = TimelineItem::from_review(CASE, &CaseReview::NotAsked("<b>code</b>".into())).unwrap();
    assert!(unknown.received_at.is_none() && !unknown.text.contains('<'));

    let t = run(&[
        TimelineItem::from_review(CASE, &review).unwrap(),
        TimelineItem::from_rules(CASE, &rules),
        TimelineItem::from_step(CASE, &trial),
        TimelineItem::from_step(CASE, &kept),
        TimelineItem::from_answer(CASE, &answer),
        TimelineItem::from_look(CASE, &look).unwrap(),
        TimelineItem::from_case_file(CASE, "case_file", &line),
    ]);
    let kinds: Vec<_> = t.entries().iter().map(|e| e.kind).collect();
    use EntryKind::*;
    assert_eq!(kinds, [AiReview, Finding, ResponseReceipt, Finding, OperatorDecision, OperatorDecision, Notification]);
    assert_eq!(t.entries()[0].text, "The model's reading: Suspicious.");
    assert!(t.entries()[2].text.starts_with("In trial, nothing was changed."));
    assert_eq!(t.entries()[4].sequence, Some(7));
    assert!(t.clocks_differ(), "an answer is on the console's clock");
    let html = page(&t);
    assert!(!html.contains("model words") && !html.contains("owner words"), "{html}");
}
