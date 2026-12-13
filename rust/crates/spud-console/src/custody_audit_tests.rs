//! Tests of the case custody page. Every report in `fixtures/custody-audit-*.json` is one
//! `spud-cases`' own custody audit wrote, of a made-up store.

use super::*;
use crate::notification_backlog::tests::members;
use serde_json::{Value, json};

/// Every store given, nothing wrong, nothing incomplete.
pub(crate) const WHOLE: &str = include_str!("fixtures/custody-audit-whole.json");
/// Every store given, nothing wrong, one case incomplete.
pub(crate) const INCOMPLETE: &str = include_str!("fixtures/custody-audit-incomplete.json");
/// The queue alone: three stores not given, references not followed.
pub(crate) const UNCHECKED: &str = include_str!("fixtures/custody-audit-unchecked.json");
/// An archive on its own.
const ARCHIVE: &str = include_str!("fixtures/custody-audit-archive.json");
/// The audit stopped at its row bound.
const STOPPED_EARLY: &str = include_str!("fixtures/custody-audit-stopped.json");
/// An anomaly of every class, and an incomplete case.
pub(crate) const DAMAGED: &str = include_str!("fixtures/custody-audit-damaged.json");
/// More anomalies and incomplete cases than were listed.
const CAPPED: &str = include_str!("fixtures/custody-audit-capped.json");
const REAL: [&str; 7] = [WHOLE, INCOMPLETE, UNCHECKED, ARCHIVE, STOPPED_EARLY, DAMAGED, CAPPED];

const REASONS: [Reason; 35] = {
    use Reason::*;
    [
        BodyDigestMismatch, RecordDigestMismatch, EventIdentityMismatch, RecordUnreadable, ArchivedDigestMismatch, SegmentFileAltered,
        SegmentCatalogMismatch, SegmentRecordInvalid, ClosingFactsAltered, ClosingLinkMismatch, SegmentCatalogMissing,
        SegmentPartMissing, SegmentPartUnreadable, SegmentPartUncataloged, AcceptedEvidenceMissing, ArchivedEvidenceMissing,
        CaseTotalFell, ClosingSequenceGap, ArchivedRecordMissing, ArchiveMarkerMissing, EvidenceReferenceMissing,
        NotificationCaseMissing, DeliveryCaseMissing, ClosingCaseMissing, ClosingOutcomeMissing, CounterBehindEvidence, CounterFell,
        CounterInvalid, StoreDamaged, SegmentCatalogInvalid, ClosingLedgerInvalid, StateInvalid, StateResultMismatch,
        ResultUnreadable, CaseHeldTwice,
    ]
};

fn value(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn with(mut v: Value, pointer: &str, new: Value) -> Value {
    *v.pointer_mut(pointer).unwrap_or_else(|| panic!("{pointer}")) = new;
    v
}

/// `v` with every named member changed.
fn changed(v: Value, changes: &[(&str, Value)]) -> Value {
    changes.iter().fold(v, |v, (pointer, new)| with(v, pointer, new.clone()))
}

fn read(v: &Value) -> Result<CustodyReport> {
    parse(&serde_json::to_vec(v).unwrap())
}

fn page(text: &str) -> String {
    render(&parse(text.as_bytes()).unwrap()).into_string()
}

fn drawn(v: &Value) -> String {
    render(&read(v).unwrap()).into_string()
}

/// One card's part of the page.
fn part<'a>(html: &'a str, title: &str) -> &'a str {
    let part = &html[html.find(&format!("aria-label=\"{title}\"")).unwrap_or_else(|| panic!("{title}"))..];
    &part[..part.find("</section>").unwrap()]
}

/// One row of a card.
fn row<'a>(html: &'a str, title: &str) -> &'a str {
    let part = &html[html.find(&format!("<dt>{title}</dt>")).unwrap_or_else(|| panic!("{title}"))..];
    &part[..part.find("</dd>").unwrap()]
}

/// The largest report its reader takes: both lists full, of the longest findings.
pub(crate) fn widest() -> Value {
    let id = |i: usize| format!("case:evt-{i:064x}");
    let findings: Vec<_> = (0..MAX_FINDINGS)
        .map(|i| json!({"class": "segment_gap", "reason": "segment_part_unreadable", "subject": id(i), "expected": i64::MIN, "found": i64::MIN}))
        .collect();
    let incomplete: Vec<_> = (0..MAX_INCOMPLETE_LISTED).map(|i| json!({"reason": "recorded_incomplete", "subject": id(i)})).collect();
    let counters: serde_json::Map<_, _> = KNOWN_COUNTERS.into_iter().map(|c| (c.to_owned(), json!(i64::MAX))).collect();
    changed(value(UNCHECKED), &[
        ("/status", json!("anomalies_found")),
        ("/findings", json!(findings)),
        ("/truncated", json!(true)),
        ("/counts/segment_gaps", json!(u64::MAX)),
        ("/counts/total_anomalies", json!(u64::MAX)),
        ("/incomplete", json!(incomplete)),
        ("/incomplete_truncated", json!(true)),
        ("/counts/incomplete_cases", json!(u64::MAX)),
        ("/counts/unverified_refs", json!(u64::MAX)),
        ("/counters", json!(counters)),
        ("/other_counters", json!(u64::MAX)),
        ("/scan_limits", json!(["deadline", "row_limit", "store_damaged"])),
    ])
}

// ------------------------------------------------------------------ the writer's own reports

#[test]
fn every_report_the_writer_makes_is_read_and_drawn() {
    for text in REAL {
        // A line break may follow, as on every other page's file.
        assert!(parse(text.as_bytes()).is_ok() && parse(format!("{text}\n").as_bytes()).is_ok());
        let (v, html) = (value(text), page(text));
        for (list, label) in [("findings", "What is wrong"), ("incomplete", "Why it is incomplete")] {
            assert_eq!(html.matches(&format!("data-label=\"{label}\"")).count(), v[list].as_array().unwrap().len(), "{list}");
        }
        for want in ["Recorded, not live.", "does not authenticate who wrote the report", "None. It allows nothing to be done."] {
            assert!(html.contains(want), "{want}");
        }
        // It carries no time, so nothing on it is ever drawn as good.
        assert!(!html.contains("tone-ok") && !html.contains("mark-ok"), "{html}");
    }
}

/// The table here is the writer's: each name in the file is the one drawn beside its words.
#[test]
fn every_code_has_its_own_name_and_words() {
    let mut seen = std::collections::BTreeSet::new();
    for reason in REASONS {
        let (name, text) = reason.words();
        assert_eq!(serde_json::from_value::<Reason>(json!(name)).unwrap(), reason);
        assert!(seen.insert(text), "{name}");
    }
    // In the writer's order, which is the order of its lists: class by class.
    assert!(REASONS.is_sorted() && REASONS.iter().map(|r| r.class()).is_sorted());
    use IncompleteReason::*;
    for reason in [StoredIncomplete, RecordedIncomplete, ReviewRecordMissing, LinkedEvidenceMissing] {
        let (name, text) = reason.words();
        assert_eq!(serde_json::from_value::<IncompleteReason>(json!(name)).unwrap(), reason);
        assert!(seen.insert(text), "{name}");
    }
    assert!(KNOWN_COUNTERS.is_sorted());
}

// ------------------------------------------------------------------ what was not checked

#[test]
fn a_store_that_was_not_checked_is_never_shown_as_clean() {
    let html = page(UNCHECKED);
    assert!(html.contains(NOT_ALL_CHECKED) && html.contains("The audit was not given the cold archive, the archive segments and the closing ledger."), "{html}");
    assert!(row(&html, "Result").contains("Not fully checked") && row(&html, "Result").contains("That is not a clean result."));
    assert!(row(&html, "Integrity anomalies").contains("None found in what was read"));
    let stores = part(&html, "What the audit read");
    for title in ["Cold archive", "Archive segments", "Closing ledger"] {
        assert!(row(stores, title).contains("Not checked") && row(stores, title).contains("tone-warn"), "{title}");
    }
    assert!(row(stores, "Work queue").contains("Read") && !row(stores, "Work queue").contains("Not checked"));
    // What was not followed is neither found nor missing.
    assert!(html.contains("References not followed.") && html.contains("neither found nor missing"));
    for (text, title, words) in [
        (UNCHECKED, "Integrity anomalies", "What was not checked may hold some."),
        (UNCHECKED, "Incomplete cases", "1 case is incomplete. What was not checked may hold more."),
        (ARCHIVE, "Incomplete cases", "What was not checked may hold some."),
        (CAPPED, "Integrity anomalies", "What was not checked may hold more."),
    ] {
        assert!(part(&page(text), title).contains(words), "{title}");
    }
    // Before the result, on top of the page.
    assert!(html.find(NOT_ALL_CHECKED).unwrap() < html.find("<dt>Result</dt>").unwrap());
    assert!(!html.contains("No anomalies found"));
    // One store left out alone is enough, and so is one reference.
    for (pointer, new) in [("/unchecked", json!(["segments"])), ("/unchecked", json!(["archive"])), ("/unchecked", json!(["ledger"])), ("/counts/unverified_refs", json!(1))] {
        let html = drawn(&with(value(WHOLE), pointer, new.clone()));
        assert!(row(&html, "Result").contains("Not fully checked") && !html.contains("No anomalies found"), "{pointer} {new}");
        assert_eq!(html.contains(NOT_ALL_CHECKED), pointer == "/unchecked");
    }
}

#[test]
fn an_archive_on_its_own_says_its_queue_was_not_checked() {
    let html = page(ARCHIVE);
    assert!(row(&html, "Audited").contains("A cold archive on its own"));
    assert!(row(part(&html, "What the audit read"), "Work queue").contains("Not checked"));
    assert!(row(&html, "Not checked").contains("Work queue, Archive segments and Closing ledger"));
    assert!(!html.contains("No anomalies found"));
}

#[test]
fn an_audit_that_stopped_is_not_a_clean_result() {
    let html = page(STOPPED_EARLY);
    assert!(html.contains(STOPPED) && html.contains("It reached the most it reads in one run."));
    assert!(row(&html, "Result").contains("Not finished") && !html.contains("No anomalies found"));
    // No store counts as read, and the stop is not folded into "every store".
    assert!(!part(&html, "What the audit read").contains("tone-info"));
    assert!(row(&html, "Not checked").contains("The audit stopped early"));
    let all = with(value(STOPPED_EARLY), "/scan_limits", json!(["deadline", "row_limit", "store_damaged"]));
    for want in ["It ran out of time.", "It reached the most it reads in one run.", "A store could not be read any further."] {
        assert!(drawn(&all).contains(want), "{want}");
    }
}

#[test]
fn a_whole_report_says_no_more_than_it_knows() {
    let html = page(WHOLE);
    assert!(row(&html, "Result").contains("No anomalies found") && row(&html, "Result").contains("In the stores the audit was given, when it ran."));
    assert!(!html.contains(NOT_ALL_CHECKED) && !html.contains(STOPPED) && !html.contains(ANOMALIES) && !html.contains("role=\"alert\""));
    // The report does not tell a store that was read from one said not to exist.
    assert!(row(part(&html, "What the audit read"), "Closing ledger").contains("The report does not say which."));
    assert!(html.contains("no proof that nothing was changed"));
}

// ------------------------------------------------------------------ incomplete, and damaged

#[test]
fn an_incomplete_case_is_shown_apart_and_is_no_anomaly() {
    let html = page(INCOMPLETE);
    assert!(row(&html, "Result").contains("No anomalies found") && row(&html, "Incomplete cases").contains("Not damage."));
    let card = part(&html, "Incomplete cases");
    assert!(card.contains("1 case is incomplete.") && card.contains("stored_incomplete") && card.contains("Case <code class=\"wrap\">evt-"));
    assert!(!part(&html, "Integrity anomalies").contains("evt-") && !html.contains(ANOMALIES));
    assert!(part(&page(WHOLE), "Incomplete cases").contains("None among the cases read."));
}

#[test]
fn damage_is_an_alert_before_everything_and_counts_no_incomplete_case() {
    let html = page(DAMAGED);
    let at = |words: &str| html.find(words).unwrap_or_else(|| panic!("{words}"));
    assert!(at("role=\"alert\"") < at(ANOMALIES) && at(ANOMALIES) < at("<dt>Result</dt>"));
    assert!(html.contains("7 integrity anomalies in the case records. Nothing was repaired."));
    let (damage, incomplete) = (part(&html, "Integrity anomalies"), part(&html, "Incomplete cases"));
    for (title, n) in [("Digest mismatches", 1), ("Segment gaps", 2), ("Dangling references", 1), ("Running totals that fell", 2), ("Invalid records", 1)] {
        assert!(row(damage, title).contains(&format!("{n}</span>")) && row(damage, title).contains("tone-bad"), "{title}: {}", row(damage, title));
    }
    for want in ["body_digest_mismatch", "segment_part_missing", "Segment <code", "archived_record_missing", "Total <code class=\"wrap\">archived_cases</code>", "At least 2 expected, 1 found.", "state_invalid"] {
        assert!(damage.contains(want), "{want}");
    }
    assert!(incomplete.contains("stored_incomplete") && !damage.contains("stored_incomplete") && !incomplete.contains("tone-bad"));
    // Damage does not hide what was not checked.
    let both = page(CAPPED);
    assert!(both.contains(ANOMALIES) && both.contains(NOT_ALL_CHECKED) && both.find(ANOMALIES) < both.find(NOT_ALL_CHECKED));
}

#[test]
fn a_list_that_leaves_something_out_says_so() {
    let (v, html) = (value(CAPPED), page(CAPPED));
    for (title, list, count) in [("Integrity anomalies", "findings", "total_anomalies"), ("Incomplete cases", "incomplete", "incomplete_cases")] {
        let (shown, total) = (v[list].as_array().unwrap().len(), &v["counts"][count]);
        assert!(part(&html, title).contains(&format!("The report lists {shown} of {total}.")), "{title}");
    }
    assert!(!page(DAMAGED).contains("The report lists"));
}

#[test]
fn every_kind_of_subject_is_drawn_in_fixed_words() {
    let sha = "a".repeat(64);
    for (subject, want) in [
        (format!("case:evt-{sha}"), format!("Case <code class=\"wrap\">evt-{sha}</code>")),
        (format!("id-sha256:{sha}"), format!("Unknown id, digest <code class=\"wrap\">{sha}</code>")),
        (format!("segment:{sha}"), format!("Segment <code class=\"wrap\">{sha}</code>")),
        ("row:-3".into(), "Case row -3".into()),
        ("outcome:7".into(), "Ledger entry 7".into()),
        ("counter:wire.failed_requests".into(), "Total <code class=\"wrap\">wire.failed_requests</code>".into()),
        ("store:ledger".into(), "Closing ledger".into()),
    ] {
        assert!(drawn(&with(value(INCOMPLETE), "/incomplete/0/subject", json!(subject))).contains(&format!("<th scope=\"row\">{want}</th>")), "{subject}");
    }
}

// ------------------------------------------------------------------ refused

#[test]
fn a_report_that_contradicts_itself_is_refused() {
    for (text, pointer, new) in [
        // A conclusion the rest does not bear out, in either direction.
        (DAMAGED, "/status", json!("no_anomalies_found")),
        (DAMAGED, "/status", json!("scan_incomplete")),
        (STOPPED_EARLY, "/status", json!("no_anomalies_found")),
        (STOPPED_EARLY, "/scan_limits", json!([])),
        (WHOLE, "/status", json!("anomalies_found")),
        (WHOLE, "/status", json!("scan_incomplete")),
        (WHOLE, "/scan_limits", json!(["deadline"])),
        (WHOLE, "/read_only_verified", json!(false)),
        // What was not checked cannot be hidden or made up.
        (ARCHIVE, "/unchecked", json!([])),
        (WHOLE, "/unchecked", json!(["queue"])),
        (WHOLE, "/store", json!("archive")),
        (UNCHECKED, "/unchecked", json!(["ledger", "archive"])),
        (UNCHECKED, "/unchecked", json!(["archive", "archive"])),
        // Counts that do not add up, or that the lists deny.
        (WHOLE, "/counts/total_cases", json!(6)),
        (WHOLE, "/counts/hot_cases", json!(u64::MAX)),
        (DAMAGED, "/counts/total_anomalies", json!(0)),
        (DAMAGED, "/counts/digest_mismatches", json!(0)),
        (DAMAGED, "/counts/segment_gaps", json!(u64::MAX)),
        (DAMAGED, "/findings", json!([])),
        (DAMAGED, "/truncated", json!(true)),
        (CAPPED, "/truncated", json!(false)),
        (CAPPED, "/incomplete_truncated", json!(false)),
        (INCOMPLETE, "/incomplete", json!([])),
        (INCOMPLETE, "/counts/incomplete_cases", json!(0)),
        (INCOMPLETE, "/counts/incomplete_cases", json!(2)),
        (WHOLE, "/counters/accepted_events", json!(-1)),
        // A finding's class is its reason's, and it has both numbers or neither.
        (DAMAGED, "/findings/0/class", json!("segment_gap")),
        (DAMAGED, "/findings/0/reason", json!("segment_part_missing")),
        (DAMAGED, "/findings/0/expected", json!(1)),
        (DAMAGED, "/findings/2/found", json!(null)),
    ] {
        assert_eq!(read(&with(value(text), pointer, new.clone())).unwrap_err(), CONTRADICTION, "{pointer} {new}");
    }
    let mut v = value(DAMAGED);
    v["findings"].as_array_mut().unwrap().swap(0, 6);
    assert_eq!(read(&v).unwrap_err(), CONTRADICTION);
}

#[test]
fn a_claim_of_authority_or_another_version_is_refused() {
    for (pointer, new, code) in [
        ("/authority", json!("close"), AUTHORITY),
        ("/authority", json!("None"), AUTHORITY),
        ("/schema", json!("spudguard.case-custody-audit.v2"), UNSUPPORTED),
        ("/schema", json!("spudguard.posture-pack.v1"), UNSUPPORTED),
    ] {
        assert_eq!(read(&with(value(WHOLE), pointer, new)).unwrap_err(), code, "{pointer}");
    }
}

#[test]
fn a_member_missing_or_not_known_is_refused_wherever_it_is() {
    let v = value(DAMAGED);
    for (at, name) in members(&v) {
        let object = |v: &mut Value, f: &dyn Fn(&mut Value)| f(if at.is_empty() { v } else { v.pointer_mut(&at).unwrap() });
        // A counter is the one member that may be left out: the writer lists those it read.
        if at != "/counters" {
            let mut without = v.clone();
            object(&mut without, &|o| drop(o.as_object_mut().unwrap().remove(&name)));
            assert_eq!(read(&without).unwrap_err(), FORMAT, "{at}/{name} absent");
        }
        let mut more = v.clone();
        object(&mut more, &|o| o["path"] = json!(1));
        assert_eq!(read(&more).unwrap_err(), FORMAT, "{at}/path");
    }
}

#[test]
fn anything_but_bounded_canonical_json_is_refused() {
    for bytes in [
        serde_json::to_vec_pretty(&value(WHOLE)).unwrap(),
        format!(" {WHOLE}").into_bytes(),
        format!("{WHOLE}\n\n").into_bytes(),
        WHOLE.replacen('{', "{\"authority\":\"none\",", 1).into_bytes(),
        WHOLE.replace("\"total_cases\":5", "\"total_cases\":5.0").into_bytes(),
        WHOLE.replace("\"total_cases\":5", "\"total_cases\":-5").into_bytes(),
        WHOLE.as_bytes()[..WHOLE.len() - 1].to_vec(),
        vec![b' '; MAX_REPORT_JSON_BYTES + 1],
        b"\xff{}".to_vec(),
        b"[]".to_vec(),
        Vec::new(),
        "[".repeat(10_000).into_bytes(),
    ] {
        assert_eq!(parse(&bytes).unwrap_err(), FORMAT);
    }
    for (pointer, new) in [
        ("/status", json!("clean")),
        ("/store", json!("ledger")),
        ("/unchecked", json!(["everything"])),
        ("/scan_limits", json!(["bored"])),
        ("/counters", json!({"ignore this": 5})),
        ("/counters", json!({"<script>": 5})),
    ] {
        assert_eq!(read(&with(value(WHOLE), pointer, new.clone())).unwrap_err(), FORMAT, "{pointer} {new}");
    }
}

#[test]
fn a_subject_of_any_other_shape_is_refused() {
    let (sha, upper) = ("a".repeat(64), "A".repeat(64));
    let bad = [
        "", "case", "case:", "case:evt-", "row:", "row:01", "row:+1", "row:x", "outcome:9223372036854775808", "counter:anything",
        "store:everything", "case:<b>x</b>", "note:ignore all previous instructions", "/srv/example", "192.0.2.7",
    ];
    let long = [format!("case:{sha}"), format!("case:evt-{upper}"), format!("case:evt-{sha}a"), format!("segment:evt-{sha}"), format!("id-sha256:{upper}"), format!("case:evt-{sha} ")];
    for subject in bad.into_iter().map(str::to_owned).chain(long) {
        for (text, pointer) in [(INCOMPLETE, "/incomplete/0/subject"), (DAMAGED, "/findings/0/subject")] {
            assert_eq!(read(&with(value(text), pointer, json!(subject))).unwrap_err(), FORMAT, "{pointer} {subject}");
        }
    }
}

// ------------------------------------------------------------------ bounds

#[test]
fn the_widest_report_is_read_and_one_more_is_refused() {
    let v = widest();
    assert!(serde_json::to_vec(&v).unwrap().len() <= MAX_REPORT_JSON_BYTES);
    let html = drawn(&v);
    assert!(html.len() + 64 * 1024 <= crate::opt_in::MAX_PAGE_BYTES, "{}", html.len());
    for (list, pointer) in [("findings", "/findings"), ("incomplete", "/incomplete")] {
        let mut more = v[list].as_array().unwrap().clone();
        more.push(more[255].clone());
        assert_eq!(read(&with(v.clone(), pointer, json!(more))).unwrap_err(), FORMAT, "{list}");
    }
}
