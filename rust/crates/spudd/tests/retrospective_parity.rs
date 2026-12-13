//! Real `spud_cases::retrospective` reports, read by `spud_console::retrospective_view`.
//!
//! The console does not depend on `spud-cases`: it reads the report's JSON by its schema, and its
//! own tests make that JSON by hand. `spudd` depends on both, so here the producer makes the
//! report, its serialized bytes go to the console unchanged, and what the page says is compared
//! with the report. Reports read from a running manager's queue are in `console_live.rs`.
//!
//! Made-up ids, documentation addresses only.
#![forbid(unsafe_code)]
use spud_cases::retrospective::{
    BoundReason, CaseId, CaseSnapshot, EvidenceItem, IndicatorKind, LinkKind, MAX_INDICATORS_PER_CASE, MAX_LINKS, MAX_REFS_PER_LINK,
    OriginalVerdict, RawIndicator, RetrospectiveReport, RetrospectiveRequest, SCHEMA, STATEMENT, UnavailableKind, link_snapshots,
};
use spud_console::retrospective_view::{self as view, CaseLinks, LinkKind as Shown, RelatedCases, project, render_related_cases};
use std::collections::BTreeMap;

fn cid(n: usize) -> String {
    format!("evt-{n:064x}")
}

fn ind(kind: IndicatorKind, value: &str) -> RawIndicator {
    RawIndicator { kind, value: value.to_owned() }
}

fn item(r: &str, observed_at: Option<f64>, indicators: Vec<RawIndicator>) -> EvidenceItem {
    EvidenceItem { evidence_ref: r.to_owned(), observed_at, indicators }
}

fn snap(n: usize, evidence: Vec<EvidenceItem>) -> CaseSnapshot {
    CaseSnapshot {
        case_id: CaseId::parse(&cid(n)).unwrap(),
        state: "needs_review".into(),
        severity: Some("high".into()),
        original_verdict: Some(OriginalVerdict { status: Some(format!("status-{n}")), reason: None }),
        opened_at: Some(1_700_000_000.0),
        clock_uncertainty: false,
        source_clock_untrusted: false,
        evidence_available: true,
        record_digest: Some(spud_proto::digest::sha256_hex(cid(n).as_bytes())),
        unavailable_indicators: BTreeMap::new(),
        evidence,
    }
}

fn run(snapshots: &[CaseSnapshot], cases: &[usize], kinds: Option<Vec<LinkKind>>) -> RetrospectiveReport {
    let request = RetrospectiveRequest { case_ids: cases.iter().map(|n| cid(*n)).collect(), time_window_secs: None, link_kinds: kinds };
    link_snapshots(snapshots, &request).unwrap()
}

/// The report's JSON straight from the producer, as `serde_json` writes it and as the canonical
/// writer does: the console must read both alike.
fn read(report: &RetrospectiveReport, case: usize) -> Result<RelatedCases, &'static str> {
    let bytes = serde_json::to_vec(report).unwrap();
    let canonical = spud_proto::canonical::to_vec(&spud_proto::ser::to_value(report).unwrap());
    let read = project(&cid(case), &bytes).map_err(|e| e.code());
    assert_eq!(read, project(&cid(case), &canonical).map_err(|e| e.code()), "both writings read alike");
    read
}

fn page(related: &RelatedCases) -> String {
    render_related_cases(Some(related), CaseLinks::Page).into_string()
}

/// What the console says case `a` shares with case `b`.
fn shared(related: &RelatedCases, b: usize) -> Vec<Shown> {
    let case = related.cases().iter().find(|c| c.case_id().as_str() == cid(b)).unwrap();
    case.reasons().iter().map(|r| r.kind()).collect()
}

const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Case 1 and 2 share every kind of fact, 3 one rule with both, 4 nothing.
fn four() -> Vec<CaseSnapshot> {
    use IndicatorKind::*;
    let all = |ip: &str| {
        vec![ind(SourceIp, ip), ind(Asset, "asset-01"), ind(RuleId, "rule-5710"), ind(Principal, "example-user"), ind(ArtifactDigest, DIGEST)]
    };
    vec![
        snap(1, vec![item("e1", Some(1_700_000_000.25), all("192.0.2.10"))]),
        snap(2, vec![item("e2", Some(1_700_000_400.0), all("192.0.2.10"))]),
        snap(3, vec![item("e3", Some(1_700_090_000.0), vec![ind(RuleId, "rule-5710"), ind(SourceIp, "198.51.100.7")])]),
        snap(4, vec![item("e4", None, vec![])]),
    ]
}

#[test]
fn the_two_sides_name_the_same_schema_and_bounds() {
    assert_eq!((view::REPORT_SCHEMA, view::REPORT_STATEMENT), (SCHEMA, STATEMENT));
    assert_eq!(view::SELECTED_CASES, spud_cases::retrospective::MIN_SELECTED_CASES..=spud_cases::retrospective::MAX_SELECTED_CASES);
    assert_eq!((view::MAX_LINKS, view::MAX_CITATIONS), (MAX_LINKS, MAX_REFS_PER_LINK));
    assert_eq!(view::MAX_WINDOW_SECS, spud_cases::retrospective::MAX_TIME_WINDOW_SECS);
}

#[test]
fn a_real_report_of_every_link_kind_reads_as_it_was_written() {
    let report = run(&four(), &[1, 2, 3, 4, 2], None);
    assert!(!report.incomplete && report.links.len() == 6, "{report:?}");
    let related = read(&report, 1).unwrap();
    assert!(!related.incomplete_at_bound() && related.bounds().is_empty());
    assert_eq!(related.cases().iter().map(|c| c.case_id().as_str().to_owned()).collect::<Vec<_>>(), [cid(2), cid(3), cid(4)]);
    assert_eq!(
        shared(&related, 2),
        [Shown::SharedSourceIp, Shown::SharedAsset, Shown::SharedRuleId, Shown::SharedPrincipal, Shown::SharedArtifactDigest, Shown::OverlappingTimeWindow]
    );
    assert_eq!(shared(&related, 3), [Shown::SharedRuleId]);
    assert_eq!(shared(&related, 4), []);
    let html = page(&related);
    for want in [
        "share a recorded fact with this one: 2 of 3.",
        "<strong>Same source address</strong>: [redacted-ip]",
        "<strong>Same machine or device</strong>: asset-01",
        "<strong>Same rule</strong>: rule-5710",
        "<strong>Same account</strong>: example-user",
        "<strong>Same file digest</strong>",
        "<strong>Close in time</strong>: within 15 min of each other",
        "Selected cases with nothing shared (1)",
        "Repeated selections, counted once: 1.",
        "Its own verdict, unchanged: status-2 · reason: not recorded",
        "2023-11-14 22:13:20 UTC",
    ] {
        assert!(html.contains(want), "{want}: {html}");
    }
    assert!(html.contains(&format!("<a href=\"/cases/{}\">", cid(2))) && html.contains(report.cases[1].evidence_digest.as_str()));
    assert!(!html.contains("192.0.2.10") && !html.contains("incomplete_at_bound"), "{html}");
    // Every selected case can be asked about; one that is not selected cannot.
    for n in 1..=4 {
        assert!(read(&report, n).is_ok(), "{n}");
    }
    assert!(project(&cid(9), &serde_json::to_vec(&report).unwrap()).unwrap_err().is_not_selected());
    // The link between two other cases is counted, not shown.
    assert!(page(&read(&report, 4).unwrap()).contains("Links only between the other selected cases: 6."));
}

#[test]
fn a_real_incomplete_report_gives_every_reason_the_producer_gave() {
    use IndicatorKind::*;
    let mut snapshots = four();
    // Nothing recorded, odd but finite times, and each kind of "not available".
    snapshots[2].original_verdict = None;
    snapshots[2].severity = None;
    snapshots[2].record_digest = None;
    snapshots[2].opened_at = Some(4.5e18);
    snapshots[2].source_clock_untrusted = true;
    snapshots[2].unavailable_indicators = BTreeMap::from([
        (LinkKind::SharedPrincipal, UnavailableKind::StoreLacksPrincipalFields),
        (LinkKind::SharedArtifactDigest, UnavailableKind::StoreLacksArtifactDigestFields),
        (LinkKind::SharedAsset, UnavailableKind::StoreLacksNonWazuhAssetFields),
    ]);
    snapshots[3].opened_at = None;
    snapshots[3].clock_uncertainty = true;
    snapshots[3].evidence_available = false;
    snapshots[3].unavailable_indicators = BTreeMap::from([(LinkKind::SharedAsset, UnavailableKind::StoredAssetClaimIncomplete)]);
    // More evidence, details and citations than the bounds allow.
    for n in [0, 1] {
        snapshots[n].evidence = (0..70).map(|i| item(&format!("e{n}-{i:02}"), Some(1_700_000_000.0 + i as f64), vec![ind(SourceIp, "192.0.2.10"), ind(RuleId, &format!("rule-{i:02}")), ind(Principal, " refused ")])).collect();
    }
    // Case 5 is nowhere.
    let report = run(&snapshots, &[1, 2, 3, 4, 5], None);
    assert!(report.incomplete);
    let reasons: std::collections::BTreeSet<_> = report.bounds_hit.iter().map(std::mem::discriminant).map(|d| format!("{d:?}")).collect();
    assert_eq!(reasons.len(), 6, "{:?}", report.bounds_hit);
    let related = read(&report, 1).unwrap();
    assert!(related.incomplete_at_bound());
    let html = page(&related);
    for want in [
        "This report is incomplete (incomplete_at_bound).",
        "Selected cases not found: 1.",
        "Selected cases whose evidence is archived or not loaded: 1.",
        "Selected cases with more evidence than the report reads: 2.",
        "Selected cases with more details than the report compares: 2.",
        "cannot be checked for 1 of the selected cases: the stored record has no account name.",
        "cannot be checked for 1 of the selected cases: the stored record has no file digest.",
        "cannot be checked for 1 of the selected cases: the stored record names no machine.",
        "cannot be checked for 1 of the selected cases: the stored record names its machine only in part.",
        "links that list only some of their evidence",
        "more not listed",
        "Its own verdict, unchanged: none recorded · state needs_review · severity not recorded",
        "Its evidence could not be read here.",
    ] {
        assert!(html.contains(want), "{want}: {html}");
    }
    assert!(html.contains("Selected, not found:") && html.contains(&cid(5)));
    // The absent case can be asked about too, and shares nothing anyone can claim.
    assert!(page(&read(&report, 5).unwrap()).contains("That is not proof that there is none"));
    // Every reason the producer gave is one the console has words for.
    assert!(related.bounds().len() >= reasons.len());
    assert!(report.bounds_hit.iter().any(|b| matches!(b, BoundReason::RefBoundHit { .. })));
}

/// As many cases, links, details and citations as the producer's bounds allow, with the longest
/// plain references: still within what the console reads.
#[test]
fn the_largest_real_report_is_read_whole() {
    let evidence = |pair: usize, n: usize| -> Vec<EvidenceItem> {
        let rules: Vec<RawIndicator> = (0..MAX_INDICATORS_PER_CASE).map(|r| ind(IndicatorKind::RuleId, &format!("{:0>128}", format!("{pair}-{r:02}")))).collect();
        (0..64).map(|e| item(&format!("{:0>200}", format!("{n}-{e:02}")), Some(1_700_000_000.0), rules.clone())).collect()
    };
    let snapshots: Vec<CaseSnapshot> = (1..=16).map(|n| snap(n, evidence(n.div_ceil(2), n))).collect();
    let report = run(&snapshots, &(1..=16).collect::<Vec<_>>(), None);
    assert_eq!(report.links.len(), MAX_LINKS);
    assert!(report.bounds_hit.iter().any(|b| matches!(b, BoundReason::LinkBoundHit { kept: MAX_LINKS, .. })));
    let bytes = serde_json::to_vec(&report).unwrap();
    assert!(bytes.len() <= view::MAX_REPORT_BYTES, "{}", bytes.len());
    let related = read(&report, 1).unwrap();
    assert!(related.incomplete_at_bound() && related.cases().len() == 15);
    assert!(page(&related).contains(&format!("links were found and only {MAX_LINKS} are in the report.")));
}

#[test]
fn a_real_report_that_was_changed_is_refused() {
    let report = run(&four(), &[1, 2], Some(vec![LinkKind::SharedRuleId]));
    assert!(read(&report, 1).is_ok());
    let mut changed = serde_json::to_value(&report).unwrap();
    changed["cases"][1]["original_verdict"]["status"] = serde_json::json!("cleared");
    assert_eq!(project(&cid(1), &serde_json::to_vec(&changed).unwrap()).unwrap_err().code(), "retrospective_report_digest");
}
