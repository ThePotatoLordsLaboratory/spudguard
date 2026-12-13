//! Tests for operator-initiated retrospective links (all fixture values are documentation
//! addresses, example names and synthetic digests).
use super::*;
use crate::cases::CaseSource;
use crate::queue::ReadOnlyQueue;
use crate::testkit::{dir, queue};

fn cid(n: u32) -> String {
    format!("evt-{n:064x}")
}

fn id(n: u32) -> CaseId {
    CaseId::parse(&cid(n)).unwrap()
}

fn ind(kind: IndicatorKind, value: &str) -> RawIndicator {
    RawIndicator { kind, value: value.to_owned() }
}

fn item(r: &str, t: Option<f64>, indicators: Vec<RawIndicator>) -> EvidenceItem {
    EvidenceItem { evidence_ref: r.to_owned(), observed_at: t, indicators }
}

fn snap(n: u32, evidence: Vec<EvidenceItem>) -> CaseSnapshot {
    CaseSnapshot {
        case_id: id(n),
        state: "needs_review".into(),
        severity: Some("high".into()),
        original_verdict: Some(OriginalVerdict { status: Some("investigated".into()), reason: Some("fixture".into()) }),
        opened_at: Some(1_000.0 + f64::from(n)),
        clock_uncertainty: false,
        source_clock_untrusted: false,
        evidence_available: true,
        record_digest: None,
        unavailable_indicators: BTreeMap::new(),
        evidence,
    }
}

fn req(ns: &[u32]) -> RetrospectiveRequest {
    RetrospectiveRequest { case_ids: ns.iter().map(|n| cid(*n)).collect(), ..Default::default() }
}

const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Three cases covering every link kind.
fn three() -> Vec<CaseSnapshot> {
    use IndicatorKind::*;
    vec![
        snap(
            1,
            vec![
                item(
                    "e1a",
                    Some(10_000.0),
                    vec![ind(SourceIp, "192.0.2.10"), ind(Asset, "asset-01"), ind(RuleId, "5715")],
                ),
                item("e1b", Some(10_050.0), vec![ind(Principal, "alice"), ind(ArtifactDigest, DIGEST_A)]),
            ],
        ),
        snap(
            2,
            vec![item(
                "e2a",
                Some(10_500.0),
                vec![
                    ind(SourceIp, "192.0.2.10"),
                    ind(Asset, "asset-01"),
                    ind(RuleId, "5715"),
                    ind(Principal, "alice"),
                    ind(ArtifactDigest, &DIGEST_A.to_ascii_uppercase()),
                ],
            )],
        ),
        snap(3, vec![item("e3a", Some(90_000.0), vec![ind(SourceIp, "198.51.100.7"), ind(RuleId, "5715")])]),
    ]
}

fn kinds(report: &RetrospectiveReport) -> Vec<(LinkKind, String, Vec<CaseId>)> {
    report.links.iter().map(|l| (l.kind, l.value.clone(), l.case_ids.clone())).collect()
}

#[test]
fn links_every_kind_and_preserves_each_record() {
    let snapshots = three();
    let before = snapshots.clone();
    let report = link_snapshots(&snapshots, &req(&[1, 2, 3])).unwrap();
    assert_eq!(snapshots, before, "input snapshots unchanged");
    assert!(!report.incomplete, "{:?}", report.bounds_hit);
    assert!(report.bounds_hit.is_empty());
    assert_eq!(
        kinds(&report),
        vec![
            (LinkKind::SharedSourceIp, "192.0.2.10".into(), vec![id(1), id(2)]),
            (LinkKind::SharedAsset, "asset-01".into(), vec![id(1), id(2)]),
            (LinkKind::SharedRuleId, "5715".into(), vec![id(1), id(2), id(3)]),
            (LinkKind::SharedPrincipal, "alice".into(), vec![id(1), id(2)]),
            (LinkKind::SharedArtifactDigest, DIGEST_A.into(), vec![id(1), id(2)]),
            (LinkKind::OverlappingTimeWindow, "within_900s".into(), vec![id(1), id(2)]),
        ]
    );
    for link in &report.links {
        assert_eq!(link.clock_ordering_uncertain, link.kind == LinkKind::OverlappingTimeWindow);
        assert!(!link.refs_truncated);
        assert!(link.case_ids.windows(2).all(|w| w[0] < w[1]));
        assert!(link.supporting_evidence_refs.windows(2).all(|w| w[0] < w[1]));
        for r in &link.supporting_evidence_refs {
            assert!(link.case_ids.contains(&r.case_id), "citations stay inside the link's cases");
        }
    }
    let rule = report.links.iter().find(|l| l.kind == LinkKind::SharedRuleId).unwrap();
    assert_eq!(
        rule.supporting_evidence_refs.iter().map(|r| r.evidence_ref.as_str()).collect::<Vec<_>>(),
        ["e1a", "e2a", "e3a"]
    );
    // Each record is copied unchanged.
    assert_eq!(report.cases.len(), 3);
    for (case, snapshot) in report.cases.iter().zip(&before) {
        assert_eq!(case.case_id, snapshot.case_id);
        assert_eq!(case.state, snapshot.state);
        assert_eq!(case.severity, snapshot.severity);
        assert_eq!(case.original_verdict, snapshot.original_verdict);
        assert_eq!(case.opened_at, snapshot.opened_at);
        assert_eq!(case.clock_uncertainty, snapshot.clock_uncertainty);
        assert_eq!(case.evidence_count, snapshot.evidence.len());
        assert_eq!(case.evidence_considered, snapshot.evidence.len());
    }
    assert_eq!(report.execution, "none");
    assert_eq!(report.statement, STATEMENT);
    assert_eq!(report.report_digest, report_digest(&report).unwrap());
}

#[test]
fn time_links_claim_no_order_or_cause() {
    use IndicatorKind::*;
    // Case 9 is observed first but sorts after case 2: the link lists ids, never a sequence.
    let snapshots = vec![
        snap(9, vec![item("late-id-early-time", Some(5_000.0), vec![ind(RuleId, "r-1")])]),
        snap(2, vec![item("early-id-late-time", Some(5_600.0), vec![ind(RuleId, "r-2")])]),
        snap(4, vec![item("no-time", None, vec![])]),
        snap(5, vec![item("bad-time", Some(f64::NAN), vec![])]),
    ];
    let report = link_snapshots(&snapshots, &req(&[9, 2, 4, 5])).unwrap();
    assert_eq!(kinds(&report), vec![(LinkKind::OverlappingTimeWindow, "within_900s".into(), vec![id(2), id(9)])]);
    let link = &report.links[0];
    assert!(link.clock_ordering_uncertain);
    let text = sql::canonical(&spud_proto::ser::to_value(&report).unwrap());
    for word in ["caused", "\"before\"", "\"after\"", "guilt", "merged", "\"first\""] {
        assert!(!text.contains(word), "{word} in report");
    }
    let bad = report.cases.iter().find(|c| c.case_id == id(5)).unwrap();
    assert_eq!(bad.invalid_timestamps, 1);
    // A narrower window drops the link; an out-of-range window is refused.
    let mut narrow = req(&[9, 2]);
    narrow.time_window_secs = Some(599);
    assert!(link_snapshots(&snapshots, &narrow).unwrap().links.is_empty());
    narrow.time_window_secs = Some(600);
    assert_eq!(link_snapshots(&snapshots, &narrow).unwrap().links.len(), 1);
    for w in [0, MAX_TIME_WINDOW_SECS + 1] {
        narrow.time_window_secs = Some(w);
        assert_eq!(link_snapshots(&snapshots, &narrow).unwrap_err().code(), "invalid_time_window");
    }
}

#[test]
fn link_kind_filter_limits_output() {
    let mut r = req(&[1, 2, 3]);
    r.link_kinds = Some(vec![LinkKind::SharedPrincipal]);
    let report = link_snapshots(&three(), &r).unwrap();
    assert_eq!(kinds(&report), vec![(LinkKind::SharedPrincipal, "alice".into(), vec![id(1), id(2)])]);
    r.link_kinds = Some(vec![]);
    assert_eq!(link_snapshots(&three(), &r).unwrap_err().code(), "invalid_link_kinds");
}

#[test]
fn malformed_and_unspecified_indicators_never_link() {
    use IndicatorKind::*;
    let bad = || {
        vec![
            ind(SourceIp, "0.0.0.0"),
            ind(SourceIp, "::"),
            ind(SourceIp, ""),
            ind(SourceIp, "fe80::1%eth0"),
            ind(SourceIp, "192.0.2.010"),
            ind(ArtifactDigest, &"0".repeat(64)),
            ind(ArtifactDigest, "abc"),
            ind(Principal, ""),
            ind(Principal, " alice"),
            ind(Principal, "al\u{202e}ice"),
            ind(RuleId, &"r".repeat(MAX_VALUE_CHARS + 1)),
        ]
    };
    let snapshots = vec![snap(1, vec![item("x", None, bad())]), snap(2, vec![item("y", None, bad())])];
    let report = link_snapshots(&snapshots, &req(&[1, 2])).unwrap();
    assert!(report.links.is_empty());
    assert!(!report.incomplete);
    assert!(report.cases.iter().all(|c| c.indicators_rejected == 11 && c.indicators_considered == 0));
    // An IPv6 address is compared in its canonical form.
    let v6 = vec![
        snap(1, vec![item("x", None, vec![ind(SourceIp, "2001:DB8:0:0::1")])]),
        snap(2, vec![item("y", None, vec![ind(SourceIp, "2001:db8::1")])]),
    ];
    assert_eq!(link_snapshots(&v6, &req(&[1, 2])).unwrap().links[0].value, "2001:db8::1");
}

#[test]
fn request_bounds_refuse_fail_closed() {
    let s = three();
    let code = |r: RetrospectiveRequest| link_snapshots(&s, &r).unwrap_err().code();
    assert_eq!(code(req(&[])), "no_cases_selected");
    assert_eq!(code(req(&[1])), "too_few_cases_selected");
    assert_eq!(code(req(&[1, 1])), "too_few_cases_selected");
    let seventeen: Vec<u32> = (1..=17).collect();
    assert_eq!(code(req(&seventeen)), "too_many_cases_selected");
    for malformed in [
        cid(1).to_ascii_uppercase(),
        format!("evt-{}", "A".repeat(64)),
        format!("evt-{}", "a".repeat(63)),
        "a".repeat(68),
        format!(" {}", cid(1)),
        String::new(),
    ] {
        let r = RetrospectiveRequest { case_ids: vec![cid(2), malformed], ..Default::default() };
        assert_eq!(code(r), "invalid_case_id");
    }
    // Sixteen distinct ids are accepted; the absent ones are reported missing.
    let sixteen: Vec<u32> = (1..=16).collect();
    let report = link_snapshots(&s, &req(&sixteen)).unwrap();
    assert_eq!(report.selected_case_ids.len(), 16);
    assert_eq!(report.missing_case_ids.len(), 13);
    // Duplicates are removed and counted.
    let report = link_snapshots(&s, &req(&[2, 1, 2, 1, 3])).unwrap();
    assert_eq!(report.duplicates_removed, 2);
    assert_eq!(report.selected_case_ids, vec![id(1), id(2), id(3)]);
    assert!(!report.incomplete);
    // A snapshot set naming one case twice is refused.
    let mut twice = three();
    twice.push(snap(1, vec![]));
    assert_eq!(link_snapshots(&twice, &req(&[1, 2])).unwrap_err().code(), "duplicate_case_snapshot");
    // Malformed or repeated evidence references are refused.
    let r = vec![snap(1, vec![item("a b", None, vec![])]), snap(2, vec![])];
    assert_eq!(link_snapshots(&r, &req(&[1, 2])).unwrap_err().code(), "invalid_evidence_ref");
    let r = vec![snap(1, vec![item("a", None, vec![]), item("a", None, vec![])]), snap(2, vec![])];
    assert_eq!(link_snapshots(&r, &req(&[1, 2])).unwrap_err().code(), "duplicate_evidence_ref");
}

#[test]
fn input_order_never_changes_the_report() {
    let base = link_snapshots(&three(), &req(&[1, 2, 3])).unwrap();
    let mut shuffled = three();
    shuffled.reverse();
    for s in &mut shuffled {
        s.evidence.reverse();
        for e in &mut s.evidence {
            e.indicators.reverse();
        }
    }
    shuffled.rotate_left(1);
    let other = link_snapshots(&shuffled, &req(&[3, 1, 2])).unwrap();
    assert_eq!(base, other);
    assert_eq!(base.report_digest, other.report_digest);
    assert_eq!(
        sql::canonical(&spud_proto::ser::to_value(&base).unwrap()),
        sql::canonical(&spud_proto::ser::to_value(&other).unwrap())
    );
    // A different selection gives a different digest.
    assert_ne!(base.report_digest, link_snapshots(&three(), &req(&[1, 2])).unwrap().report_digest);
}

#[test]
fn unrequested_snapshots_are_never_read_or_linked() {
    let mut snapshots = three();
    // Case 7 shares everything with case 1 but is not selected.
    let mut seven = snapshots[0].clone();
    seven.case_id = id(7);
    snapshots.push(seven);
    let report = link_snapshots(&snapshots, &req(&[1, 3])).unwrap();
    assert!(report.cases.iter().all(|c| c.case_id == id(1) || c.case_id == id(3)));
    for link in &report.links {
        assert!(!link.case_ids.contains(&id(7)));
        assert!(link.supporting_evidence_refs.iter().all(|r| r.case_id != id(7)));
    }
    assert_eq!(kinds(&report), vec![(LinkKind::SharedRuleId, "5715".into(), vec![id(1), id(3)])]);
}

#[test]
fn missing_and_unavailable_cases_mark_the_report_incomplete() {
    let mut snapshots = three();
    snapshots[1].evidence_available = false;
    let report = link_snapshots(&snapshots, &req(&[1, 2, 3, 4])).unwrap();
    assert!(report.incomplete);
    assert_eq!(report.missing_case_ids, vec![id(4)]);
    assert_eq!(
        report.bounds_hit,
        vec![BoundReason::MissingCase { case_id: id(4) }, BoundReason::ArchivedEvidenceUnavailable { case_id: id(2) },]
    );
    assert!(!report.cases[1].evidence_available);
}

#[test]
fn evidence_bound_is_reported() {
    use IndicatorKind::*;
    let many: Vec<EvidenceItem> =
        (0..MAX_EVIDENCE_PER_CASE + 6).map(|i| item(&format!("e{i:03}"), None, vec![ind(RuleId, "shared")])).collect();
    let snapshots = vec![snap(1, many.clone()), snap(2, vec![item("only", None, vec![ind(RuleId, "shared")])])];
    let report = link_snapshots(&snapshots, &req(&[1, 2])).unwrap();
    assert!(report.incomplete);
    assert!(report.bounds_hit.contains(&BoundReason::EvidenceBoundHit {
        case_id: id(1),
        supplied: MAX_EVIDENCE_PER_CASE + 6,
        kept: MAX_EVIDENCE_PER_CASE,
    }));
    let case = &report.cases[0];
    assert_eq!((case.evidence_count, case.evidence_considered), (70, 64));
    assert_eq!(case.evidence_refs.last().map(String::as_str), Some("e063"));
    // The evidence digest covers every supplied item, not only those considered.
    let mut fewer = snapshots.clone();
    fewer[0].evidence.pop();
    let other = link_snapshots(&fewer, &req(&[1, 2])).unwrap();
    assert_ne!(other.cases[0].evidence_digest, case.evidence_digest);
    // 64 + 1 citations exceed the per-link cap.
    let link = &report.links[0];
    assert!(link.refs_truncated);
    assert_eq!(link.supporting_evidence_refs.len(), MAX_REFS_PER_LINK);
    assert!(report.bounds_hit.contains(&BoundReason::RefBoundHit {
        kind: LinkKind::SharedRuleId,
        value: "shared".into(),
        found: 65,
        kept: MAX_REFS_PER_LINK,
    }));
}

#[test]
fn indicator_bound_is_reported() {
    use IndicatorKind::*;
    let names: Vec<RawIndicator> =
        (0..MAX_INDICATORS_PER_CASE + 6).map(|i| ind(Principal, &format!("user{i:03}"))).collect();
    let snapshots = vec![snap(1, vec![item("e", None, names.clone())]), snap(2, vec![item("f", None, names)])];
    let report = link_snapshots(&snapshots, &req(&[1, 2])).unwrap();
    assert!(report.incomplete);
    for n in [1, 2] {
        assert!(report.bounds_hit.contains(&BoundReason::IndicatorBoundHit {
            case_id: id(n),
            found: 70,
            kept: MAX_INDICATORS_PER_CASE,
        }));
    }
    assert_eq!(report.links.len(), MAX_INDICATORS_PER_CASE);
    assert_eq!(report.links.last().unwrap().value, "user063");
}

#[test]
fn link_bound_is_reported() {
    use IndicatorKind::*;
    // Three pairs, each sharing 64 rule ids: 192 links.
    let mut snapshots = Vec::new();
    for pair in 0..3_u32 {
        let rules: Vec<RawIndicator> = (0..64).map(|i| ind(RuleId, &format!("p{pair}-r{i:02}"))).collect();
        snapshots.push(snap(pair * 2 + 1, vec![item("a", None, rules.clone())]));
        snapshots.push(snap(pair * 2 + 2, vec![item("b", None, rules)]));
    }
    let report = link_snapshots(&snapshots, &req(&[1, 2, 3, 4, 5, 6])).unwrap();
    assert!(report.incomplete);
    assert_eq!(report.links.len(), MAX_LINKS);
    assert_eq!(report.bounds_hit, vec![BoundReason::LinkBoundHit { found: 192, kept: MAX_LINKS }]);
    assert_eq!(report.links.last().unwrap().value, "p1-r63");
}

// ---- SQLite store, with real stored bodies ----
//
// Every body below is an exact normalized intake output (fixture oracle vectors already in this
// tree: documentation addresses and `.test` names only). Their field sets are the ones the store
// really holds; see the module notes.

/// Copied verbatim from `spud-proto/tests/vectors/alerts.json item 0` (a validated intake output).
const WAZUH_A: &str = r#"{"action":"observed","category":"sshd,authentication_failed","collector_id":"wazuh-local","detector_severity":"high","detector_severity_raw":10,"dst_ip":null,"dst_port":null,"event_id":"evt-f7600caa05565179090fc4db1d130a759b4e11011c7f6620ccf0d23b733785d9","identity_assurance":"unresolved","limitations":["Operator import; source and device identity are not authenticated.","Selected metadata only; original body and packet payload are not retained.","Wazuh level mapping is local policy; an agent ID alone is not an authorized response target."],"observed_at":1793426400.0,"provenance":"operator_import_unverified","schema_version":1,"signature":"Synthetic repeated authentication failures","signature_id":"5712","signature_revision":null,"source_digest":"9b0522c2516f4f535a0ae95c269b7721bcb43123afa8e7608e28e92fc3de44f9","source_format":"wazuh-alert","source_metadata":{"agent_id_claim":"001","manager_name_claim":"asset15.example.test","review_context_sha256":"eba676209b19a00637e8516f0b9ae8d1109fa60d4a1482714019a63391eaeb4c"},"src_ip":"192.0.2.20","src_port":null,"transport":"unknown"}"#;

/// Copied verbatim from `spud-proto/tests/vectors/alerts.json item 1` (a validated intake output).
const WAZUH_B: &str = r#"{"action":"observed","category":"sshd,authentication_failed","collector_id":"collector.example.test","detector_severity":"low","detector_severity_raw":3,"dst_ip":null,"dst_port":null,"event_id":"evt-711319f3acf7f8bb8271b1ed1276ac5f73e68d93ce7bebe58d7bcda8a487d795","identity_assurance":"unresolved","limitations":["Operator import; source and device identity are not authenticated.","Selected metadata only; original body and packet payload are not retained.","Wazuh level mapping is local policy; an agent ID alone is not an authorized response target."],"observed_at":1793426400.0,"provenance":"operator_import_unverified","schema_version":1,"signature":"Synthetic repeated authentication failures","signature_id":"5712","signature_revision":null,"source_digest":"2a5f4e5b5aac04b9ff98266e815748668b8660fe50d475e9b80840d41a355bf2","source_format":"wazuh-alert","source_metadata":{"agent_id_claim":"001","manager_name_claim":"asset15.example.test","review_context_sha256":"eba676209b19a00637e8516f0b9ae8d1109fa60d4a1482714019a63391eaeb4c"},"src_ip":"192.0.2.20","src_port":null,"transport":"unknown"}"#;

/// Copied verbatim from `spud-proto/tests/vectors/alerts.json item 3` (a validated intake output).
const WAZUH_C: &str = r#"{"action":"observed","category":"sshd","collector_id":"wazuh-local","detector_severity":"medium","detector_severity_raw":5,"dst_ip":null,"dst_port":null,"event_id":"evt-761542609255b203cde79e20cb94cb1147846f900972d6b5f3aed848a00fa95a","identity_assurance":"unresolved","limitations":["Operator import; source and device identity are not authenticated.","Selected metadata only; original body and packet payload are not retained.","Wazuh level mapping is local policy; an agent ID alone is not an authorized response target."],"observed_at":1793426400.0,"provenance":"operator_import_unverified","schema_version":1,"signature":"sshd: authentication success.","signature_id":"5715","signature_revision":null,"source_digest":"94d31b7beb50b44dea450c0423928c1522ea1109b82535137e3a8cb56befad64","source_format":"wazuh-alert","source_metadata":{"agent_id_claim":"001","manager_name_claim":"asset15.example.test","review_context_sha256":"1bc9abc15460ba712a1b3ad395db4750db260d7b5b32393f2ca036ba1f40a8aa"},"src_ip":"198.51.100.57","src_port":null,"transport":"unknown"}"#;

/// Copied verbatim from `spud-ingest/tests/native_vectors/vectors.json "time-1000"` (a validated intake output).
const UNIFI_A: &str = r#"{"action":"blocked","category":"firewall_policy","collector_id":"unifi-cef-receiver","detector_severity":"medium","detector_severity_raw":"5","dst_ip":"198.51.100.2","dst_port":443,"event_id":"evt-01a57d780277bf3e41e545e094d1827c95942dad386453983793479dda05873d","identity_assurance":"unresolved","limitations":["Source-filtered UDP is unauthenticated; source and device identity are unresolved.","Only selected metadata is retained; the source clock and arbitrary CEF text are not trusted.","Severity is local policy and does not mean an attack occurred."],"observed_at":1000,"provenance":"source_filtered_udp_unverified","schema_version":1,"signature":"Firewall traffic blocked","signature_id":"203","signature_revision":null,"source_digest":"c60f0983ba201b8fab13e15941bb170d564e811708719d2d241f90ae10fc879d","source_format":"unifi-cef-v1","source_occurrence":{"sequence":1,"stream":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"src_ip":"192.0.2.1","src_port":123,"transport":"tcp"}"#;

/// Copied verbatim from `spud-ingest/tests/native_vectors/vectors.json "time-1000.0"` (a validated intake output).
const UNIFI_B: &str = r#"{"action":"blocked","category":"firewall_policy","collector_id":"unifi-cef-receiver","detector_severity":"medium","detector_severity_raw":"5","dst_ip":"198.51.100.2","dst_port":443,"event_id":"evt-5faaed5b0ae824bcc2e56113e9f942a83e7b8fc648a346bf3d516f2ae667ed96","identity_assurance":"unresolved","limitations":["Source-filtered UDP is unauthenticated; source and device identity are unresolved.","Only selected metadata is retained; the source clock and arbitrary CEF text are not trusted.","Severity is local policy and does not mean an attack occurred."],"observed_at":1000.0,"provenance":"source_filtered_udp_unverified","schema_version":1,"signature":"Firewall traffic blocked","signature_id":"203","signature_revision":null,"source_digest":"c60f0983ba201b8fab13e15941bb170d564e811708719d2d241f90ae10fc879d","source_format":"unifi-cef-v1","source_occurrence":{"sequence":1,"stream":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"src_ip":"192.0.2.1","src_port":123,"transport":"tcp"}"#;

/// Copied verbatim from `spud-ingest/tests/native_vectors/vectors.json "SUDO-False-AUTHENTICATION"` (a validated intake output).
const NAS_A: &str = r#"{"action":"observed","category":"appliance_audit","collector_id":"truenas-audit-nas-a.example.test","detector_severity":"medium","detector_severity_raw":null,"dst_ip":null,"dst_port":null,"event_id":"evt-0c14c737b4c05ac3e093fc2534caabd82255b9ba1debbbcf973af56d06c297d0","identity_assurance":"unresolved","limitations":["Pinned TLS API metadata reported by the collector; not independently attested evidence.","SYSTEM and SUDO event/outcome metadata only; no usernames, commands, IPs or file contents.","Timestamp is database message time, not necessarily event time.","Failure or privilege escalation is not proof of an attack; severity is local policy.","No authenticated actor or client identity and no notification or response authority."],"observed_at":1000,"provenance":"collector_reported_pinned_tls_api","schema_version":1,"signature":"TrueNAS nas-a.example.test SUDO AUTHENTICATION failed","signature_id":"SUDO:AUTHENTICATION","signature_revision":null,"source_digest":"6077a76b9c3191827143f6abb685229e0b84e645e0767b0204cb2d80eb673830","source_format":"truenas-audit-v1","source_occurrence":{"endpoint":"nas-a.example.test","metadata":{"audit_id":null,"event":"AUTHENTICATION","message_timestamp":1000,"service":"SUDO","success":false},"occurrence":0},"src_ip":null,"src_port":null,"transport":"unknown"}"#;

/// Copied verbatim from `spud-ingest/tests/native_vectors/vectors.json "SUDO-True-AUTHENTICATION"` (a validated intake output).
const NAS_B: &str = r#"{"action":"observed","category":"appliance_audit","collector_id":"truenas-audit-nas-a.example.test","detector_severity":"low","detector_severity_raw":null,"dst_ip":null,"dst_port":null,"event_id":"evt-86419e3b2161edcad78ef4be61a7d95d9d792c126e59f691094ceac595bf5a37","identity_assurance":"unresolved","limitations":["Pinned TLS API metadata reported by the collector; not independently attested evidence.","SYSTEM and SUDO event/outcome metadata only; no usernames, commands, IPs or file contents.","Timestamp is database message time, not necessarily event time.","Failure or privilege escalation is not proof of an attack; severity is local policy.","No authenticated actor or client identity and no notification or response authority."],"observed_at":1000,"provenance":"collector_reported_pinned_tls_api","schema_version":1,"signature":"TrueNAS nas-a.example.test SUDO AUTHENTICATION succeeded","signature_id":"SUDO:AUTHENTICATION","signature_revision":null,"source_digest":"f48498389c66a3e9f9a2fb7b84eb97d25a87b78b2c19f4d345c0a324b76eaada","source_format":"truenas-audit-v1","source_occurrence":{"endpoint":"nas-a.example.test","metadata":{"audit_id":null,"event":"AUTHENTICATION","message_timestamp":1000,"service":"SUDO","success":true},"occurrence":0},"src_ip":null,"src_port":null,"transport":"unknown"}"#;

/// Top-level fields of a stored Wazuh alert (`intake::normalize`).
const WAZUH_FIELDS: [&str; 22] = [
    "schema_version",
    "observed_at",
    "collector_id",
    "source_format",
    "source_digest",
    "provenance",
    "identity_assurance",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "transport",
    "signature_id",
    "signature",
    "category",
    "detector_severity",
    "detector_severity_raw",
    "signature_revision",
    "action",
    "limitations",
    "source_metadata",
    "event_id",
];
/// Top-level fields of a stored UniFi or NAS native event (`native::KEYS`).
const NATIVE_FIELDS: [&str; 22] = [
    "schema_version",
    "observed_at",
    "collector_id",
    "source_format",
    "source_digest",
    "provenance",
    "identity_assurance",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "transport",
    "signature_id",
    "signature",
    "category",
    "detector_severity",
    "detector_severity_raw",
    "signature_revision",
    "action",
    "limitations",
    "source_occurrence",
    "event_id",
];

fn parse(text: &str) -> spud_proto::Value {
    spud_proto::strict::parse_str(text, &spud_proto::strict::Limits::EVENT).unwrap()
}

fn eid(body: &spud_proto::Value) -> String {
    body.as_object().and_then(|m| m.get("event_id")).and_then(spud_proto::Value::as_str).unwrap().to_owned()
}

fn cid_of(text: &str) -> CaseId {
    CaseId::parse(&eid(&parse(text))).unwrap()
}

fn sreq(texts: &[&str], kinds: Option<Vec<LinkKind>>) -> RetrospectiveRequest {
    RetrospectiveRequest {
        case_ids: texts.iter().map(|t| eid(&parse(t))).collect(),
        link_kinds: kinds,
        ..Default::default()
    }
}

/// A Wazuh body with one `source_metadata` claim replaced, its event id recomputed.
fn wazuh_with_claim(key: &str, value: &str) -> spud_proto::Value {
    let spud_proto::Value::Object(mut m) = parse(WAZUH_A) else { unreachable!() };
    if let Some(spud_proto::Value::Object(meta)) = m.get_mut("source_metadata") {
        meta.insert(key.into(), value.into());
    }
    let id = spud_proto::digest::event_id_for(&m);
    m.insert("event_id".into(), id.as_str().into());
    spud_proto::Value::Object(m)
}

fn insert_body(q: &crate::queue::QueueDb, body: &spud_proto::Value, result: Option<&str>) {
    q.db.execute(
        "INSERT INTO events(id,body,body_digest,priority,created,updated,state,result) VALUES(?1,?2,?3,75,1000.5,1000.5,'needs_review',?4)",
        rusqlite::params![
            eid(body),
            spud_proto::canonical::to_string(body),
            spud_proto::digest::digest_value(body).as_str(),
            result
        ],
    )
    .unwrap();
}

fn dump(conn: &Connection) -> String {
    let mut out = String::new();
    for table in ["events", "archived_events", "counters", "notifications", "notification_attempts"] {
        for row in sql::query_rows(conn, &format!("SELECT * FROM {table} ORDER BY 1"), [], 10_000, "too_many").unwrap()
        {
            out.push_str(&sql::canonical(&spud_proto::Value::Object(sql::row_to_map(&row).unwrap())));
            out.push('\n');
        }
    }
    out
}

const ALL_REAL: [&str; 7] = [WAZUH_A, WAZUH_B, WAZUH_C, UNIFI_A, UNIFI_B, NAS_A, NAS_B];
const NATIVE: [&str; 4] = [UNIFI_A, UNIFI_B, NAS_A, NAS_B];

/// A store holding every real body, and a read-only connection to it.
fn real_store() -> (tempfile::TempDir, crate::queue::QueueDb, ReadOnlyQueue) {
    let d = dir();
    let path = d.path().join("queue.sqlite");
    let q = queue(&path);
    for text in ALL_REAL {
        insert_body(&q, &parse(text), None);
    }
    let reader = ReadOnlyQueue::open(&path, false).unwrap();
    (d, q, reader)
}

fn sorted_ids(texts: &[&str]) -> Vec<CaseId> {
    let mut ids: Vec<CaseId> = texts.iter().map(|t| cid_of(t)).collect();
    ids.sort();
    ids
}

fn pairs(texts: &[&str]) -> Vec<Vec<CaseId>> {
    let ids = sorted_ids(texts);
    let mut out = Vec::new();
    for (i, a) in ids.iter().enumerate() {
        for b in &ids[i + 1..] {
            out.push(vec![a.clone(), b.clone()]);
        }
    }
    out
}

#[test]
fn real_stored_bodies_carry_only_the_documented_fields() {
    for text in ALL_REAL {
        let body = parse(text);
        let m = body.as_object().unwrap();
        assert_eq!(spud_proto::digest::event_id_for(m).as_str(), eid(&body), "fixture bytes are exact");
        assert_eq!(spud_proto::canonical::to_string(&body), text, "fixture is canonical");
        let fields = if m.contains_key("source_metadata") { WAZUH_FIELDS } else { NATIVE_FIELDS };
        let mut have: Vec<&str> = m.keys().map(String::as_str).collect();
        let mut want = fields.to_vec();
        have.sort_unstable();
        want.sort_unstable();
        assert_eq!(have, want);
        for absent in ["device_id", "principal", "user", "src_user", "dst_user", "file_sha256"] {
            assert!(!m.contains_key(absent), "{absent} is never stored in an event body");
        }
    }
}

#[test]
fn store_links_real_wazuh_unifi_nas_rows_on_stored_fields() {
    let (_d, q, reader) = real_store();
    let before = dump(&q.db);
    let observable = vec![LinkKind::SharedSourceIp, LinkKind::SharedRuleId, LinkKind::OverlappingTimeWindow];
    let report = link_from_store(reader.conn(), &sreq(&ALL_REAL, Some(observable))).unwrap();
    assert_eq!(dump(reader.conn()), before);
    assert!(!report.incomplete, "{:?}", report.bounds_hit);
    assert!(report.bounds_hit.is_empty());
    let mut want = vec![
        (LinkKind::SharedSourceIp, "192.0.2.1".to_owned(), sorted_ids(&[UNIFI_A, UNIFI_B])),
        (LinkKind::SharedSourceIp, "192.0.2.20".to_owned(), sorted_ids(&[WAZUH_A, WAZUH_B])),
        (LinkKind::SharedRuleId, "203".to_owned(), sorted_ids(&[UNIFI_A, UNIFI_B])),
        (LinkKind::SharedRuleId, "5712".to_owned(), sorted_ids(&[WAZUH_A, WAZUH_B])),
        (LinkKind::SharedRuleId, "SUDO:AUTHENTICATION".to_owned(), sorted_ids(&[NAS_A, NAS_B])),
    ];
    // Natives are all observed at 1000; the Wazuh alerts far later: no cross-group time link.
    for pair in pairs(&NATIVE).into_iter().chain(pairs(&[WAZUH_A, WAZUH_B, WAZUH_C])) {
        want.push((LinkKind::OverlappingTimeWindow, "within_900s".to_owned(), pair));
    }
    want.sort();
    let mut got = kinds(&report);
    got.sort();
    assert_eq!(got, want);
    assert!(report.links.iter().all(|l| l.clock_ordering_uncertain == (l.kind == LinkKind::OverlappingTimeWindow)));
    // Wazuh asset links from the stored manager/agent claim pair.
    let wazuh = [WAZUH_A, WAZUH_B, WAZUH_C];
    let report = link_from_store(reader.conn(), &sreq(&wazuh, Some(vec![LinkKind::SharedAsset]))).unwrap();
    assert!(!report.incomplete, "{:?}", report.bounds_hit);
    assert_eq!(
        kinds(&report),
        vec![(LinkKind::SharedAsset, "asset15.example.test/agent:001".into(), sorted_ids(&wazuh))]
    );
    assert_eq!(dump(&q.db), before, "nothing written");
}

#[test]
fn store_reports_unobservable_kinds_instead_of_empty_links() {
    let (_d, _q, reader) = real_store();
    // The default request asks for every kind.
    let report = link_from_store(reader.conn(), &sreq(&ALL_REAL, None)).unwrap();
    assert!(report.incomplete);
    let mut want = Vec::new();
    for text in ALL_REAL {
        let case_id = cid_of(text);
        want.push(BoundReason::IndicatorsUnavailable {
            case_id: case_id.clone(),
            kind: LinkKind::SharedPrincipal,
            unavailable: UnavailableKind::StoreLacksPrincipalFields,
        });
        want.push(BoundReason::IndicatorsUnavailable {
            case_id: case_id.clone(),
            kind: LinkKind::SharedArtifactDigest,
            unavailable: UnavailableKind::StoreLacksArtifactDigestFields,
        });
        if NATIVE.contains(&text) {
            want.push(BoundReason::IndicatorsUnavailable {
                case_id,
                kind: LinkKind::SharedAsset,
                unavailable: UnavailableKind::StoreLacksNonWazuhAssetFields,
            });
        }
    }
    want.sort();
    assert_eq!(report.bounds_hit, want);
    // What is observable still links; nothing is invented for what is not.
    assert!(
        report
            .links
            .iter()
            .any(|l| l.kind == LinkKind::SharedAsset && l.case_ids == sorted_ids(&[WAZUH_A, WAZUH_B, WAZUH_C]))
    );
    assert!(report.links.iter().all(|l| !matches!(l.kind, LinkKind::SharedPrincipal | LinkKind::SharedArtifactDigest)));
    let text = sql::canonical(&spud_proto::ser::to_value(&report).unwrap());
    for code in
        ["store_lacks_principal_fields", "store_lacks_artifact_digest_fields", "store_lacks_non_wazuh_asset_fields"]
    {
        assert!(text.contains(code), "{code} named in the report");
    }

    // One unobservable kind alone: no links, and the report says why rather than "none matched".
    for (kind, unavailable) in [
        (LinkKind::SharedPrincipal, UnavailableKind::StoreLacksPrincipalFields),
        (LinkKind::SharedArtifactDigest, UnavailableKind::StoreLacksArtifactDigestFields),
    ] {
        let report = link_from_store(reader.conn(), &sreq(&[WAZUH_A, WAZUH_B], Some(vec![kind]))).unwrap();
        assert!(report.links.is_empty());
        assert!(report.incomplete);
        assert_eq!(
            report.bounds_hit,
            sorted_ids(&[WAZUH_A, WAZUH_B])
                .into_iter()
                .map(|case_id| BoundReason::IndicatorsUnavailable { case_id, kind, unavailable })
                .collect::<Vec<_>>()
        );
    }
    // An asset request over a Wazuh and a UniFi case: the UniFi case cannot show one.
    let report = link_from_store(reader.conn(), &sreq(&[WAZUH_A, UNIFI_A], Some(vec![LinkKind::SharedAsset]))).unwrap();
    assert!(report.links.is_empty());
    assert_eq!(
        report.bounds_hit,
        vec![BoundReason::IndicatorsUnavailable {
            case_id: cid_of(UNIFI_A),
            kind: LinkKind::SharedAsset,
            unavailable: UnavailableKind::StoreLacksNonWazuhAssetFields,
        }]
    );
    // A Wazuh claim with an unspecified manager name is not an asset identity.
    let d = dir();
    let path = d.path().join("queue.sqlite");
    let q = queue(&path);
    let vague = wazuh_with_claim("manager_name_claim", "unspecified");
    insert_body(&q, &vague, None);
    insert_body(&q, &parse(WAZUH_B), None);
    let reader = ReadOnlyQueue::open(&path, false).unwrap();
    let r = RetrospectiveRequest {
        case_ids: vec![eid(&vague), eid(&parse(WAZUH_B))],
        link_kinds: Some(vec![LinkKind::SharedAsset]),
        ..Default::default()
    };
    let report = link_from_store(reader.conn(), &r).unwrap();
    assert!(report.links.is_empty());
    assert_eq!(
        report.bounds_hit,
        vec![BoundReason::IndicatorsUnavailable {
            case_id: CaseId::parse(&eid(&vague)).unwrap(),
            kind: LinkKind::SharedAsset,
            unavailable: UnavailableKind::StoredAssetClaimIncomplete,
        }]
    );
}

#[test]
fn pure_builder_links_unstored_kinds_from_complete_snapshots() {
    // A caller with richer evidence completes the stored snapshots; every kind then links.
    let case = |text: &str| Case {
        event: parse(text),
        state: "needs_review".into(),
        attempts: spud_proto::Value::from(0_i64),
        result: None,
        archived_at: None,
        archive_record: None,
    };
    let mut snapshots = Vec::new();
    for text in [WAZUH_A, UNIFI_A] {
        let mut s = snapshot_from_case(&cid_of(text), &case(text), None).unwrap();
        s.unavailable_indicators.clear();
        s.evidence.push(item(
            "review-evidence",
            None,
            vec![
                ind(IndicatorKind::Principal, "alice"),
                ind(IndicatorKind::ArtifactDigest, DIGEST_A),
                ind(IndicatorKind::Asset, "asset-01"),
            ],
        ));
        snapshots.push(s);
    }
    let ids = sorted_ids(&[WAZUH_A, UNIFI_A]);
    let r = sreq(
        &[WAZUH_A, UNIFI_A],
        Some(vec![LinkKind::SharedPrincipal, LinkKind::SharedArtifactDigest, LinkKind::SharedAsset]),
    );
    let report = link_snapshots(&snapshots, &r).unwrap();
    assert!(!report.incomplete, "{:?}", report.bounds_hit);
    assert_eq!(
        kinds(&report),
        vec![
            (LinkKind::SharedAsset, "asset-01".into(), ids.clone()),
            (LinkKind::SharedPrincipal, "alice".into(), ids.clone()),
            (LinkKind::SharedArtifactDigest, DIGEST_A.into(), ids),
        ]
    );
}

#[test]
fn store_reads_only_selected_cases_and_changes_nothing() {
    let d = dir();
    let path = d.path().join("queue.sqlite");
    let q = queue(&path);
    let verdict = r#"{"status":"investigated","reason":"benign_admin","evidence_ids":[]}"#;
    insert_body(&q, &parse(WAZUH_A), Some(verdict));
    insert_body(&q, &parse(WAZUH_B), None);
    // Not selected: shares the address, rule and asset with both.
    let twin = wazuh_with_claim("review_context_sha256", &"b".repeat(64));
    insert_body(&q, &twin, None);
    // Archived away: only its marker is in the hot store.
    q.db.execute("INSERT INTO archived_events VALUES(?1,'00',1.0)", [cid(4)]).unwrap();
    // Stored body does not match its digest.
    q.db.execute(
        "INSERT INTO events(id,body,body_digest,priority,created,updated,state) VALUES(?1,'{}','bad',75,1,1,'pending')",
        [cid(5)],
    )
    .unwrap();
    let before = dump(&q.db);

    let reader = ReadOnlyQueue::open(&path, false).unwrap();
    let conn = reader.conn();
    let mut r = sreq(
        &[WAZUH_A, WAZUH_B],
        Some(vec![
            LinkKind::SharedSourceIp,
            LinkKind::SharedAsset,
            LinkKind::SharedRuleId,
            LinkKind::OverlappingTimeWindow,
        ]),
    );
    r.case_ids.extend([cid(4), cid(5), cid(6)]);
    let report = link_from_store(conn, &r).unwrap();
    assert_eq!(dump(conn), before, "read-only connection sees identical rows");
    assert_eq!(dump(&q.db), before, "writer sees identical rows");
    assert!(conn.is_autocommit(), "read snapshot closed");

    assert_eq!(report.missing_case_ids, vec![id(6)]);
    assert_eq!(report.unavailable_case_ids, vec![id(4), id(5)]);
    assert!(report.incomplete);
    assert_eq!(
        report.bounds_hit,
        vec![
            BoundReason::MissingCase { case_id: id(6) },
            BoundReason::ArchivedEvidenceUnavailable { case_id: id(4) },
            BoundReason::EvidenceUnreadable { case_id: id(5) },
        ]
    );
    let pair = sorted_ids(&[WAZUH_A, WAZUH_B]);
    assert_eq!(
        kinds(&report),
        vec![
            (LinkKind::SharedSourceIp, "192.0.2.20".into(), pair.clone()),
            (LinkKind::SharedAsset, "asset15.example.test/agent:001".into(), pair.clone()),
            (LinkKind::SharedRuleId, "5712".into(), pair.clone()),
            (LinkKind::OverlappingTimeWindow, "within_900s".into(), pair),
        ]
    );
    let twin_id = CaseId::parse(&eid(&twin)).unwrap();
    for link in &report.links {
        assert!(!link.case_ids.contains(&twin_id), "unrequested case never linked");
    }
    // The stored record is copied as it is; opened_at is the admission time, not observed_at.
    let one = report.cases.iter().find(|c| c.case_id == cid_of(WAZUH_A)).unwrap();
    assert_eq!(one.state, "needs_review");
    assert_eq!(one.severity.as_deref(), Some("high"));
    assert_eq!(
        one.original_verdict,
        Some(OriginalVerdict { status: Some("investigated".into()), reason: Some("benign_admin".into()) })
    );
    assert_eq!(one.opened_at, Some(1000.5));
    assert!(!one.clock_uncertainty && !one.source_clock_untrusted);
    assert_eq!(
        one.record_digest.as_ref().map(Sha256Hex::as_str),
        Some(spud_proto::digest::digest_value(&parse(WAZUH_A)).as_str())
    );
    assert_eq!(one.evidence_refs, vec![eid(&parse(WAZUH_A))]);
    assert_eq!(report.cases.iter().find(|c| c.case_id == cid_of(WAZUH_B)).unwrap().original_verdict, None);

    // The same selection in another order gives the same bytes.
    r.case_ids.reverse();
    assert_eq!(link_from_store(conn, &r).unwrap(), report);
}

#[test]
fn store_refuses_a_writable_connection() {
    let d = dir();
    let path = d.path().join("queue.sqlite");
    let q = queue(&path);
    insert_body(&q, &parse(WAZUH_A), None);
    assert_eq!(link_from_store(&q.db, &sreq(&[WAZUH_A, WAZUH_B], None)).unwrap_err().code(), "store_not_read_only");
    // Request checks come first, before the store is touched.
    let reader = ReadOnlyQueue::open(&path, false).unwrap();
    assert_eq!(link_from_store(reader.conn(), &sreq(&[WAZUH_A], None)).unwrap_err().code(), "too_few_cases_selected");
}

#[test]
fn clock_uncertainty_is_only_a_missing_or_invalid_observation_time() {
    let case = |event: spud_proto::Value| Case {
        event,
        state: "pending".into(),
        attempts: spud_proto::Value::from(0_i64),
        result: None,
        archived_at: None,
        archive_record: None,
    };
    let flags = |text: &str, edit: &dyn Fn(&mut Map)| {
        let spud_proto::Value::Object(mut m) = parse(text) else { unreachable!() };
        edit(&mut m);
        let s = snapshot_from_case(&cid_of(text), &case(spud_proto::Value::Object(m)), None).unwrap();
        (s.clock_uncertainty, s.source_clock_untrusted)
    };
    let keep = |_: &mut Map| {};
    // Every UniFi native event disclaims its source clock: routine, not uncertainty.
    assert_eq!(flags(UNIFI_A, &keep), (false, true));
    assert_eq!(flags(NAS_A, &keep), (false, true));
    assert_eq!(flags(WAZUH_A, &keep), (false, false));
    // A missing or unusable observation time is uncertainty.
    assert_eq!(
        flags(UNIFI_A, &|m| {
            m.remove("observed_at");
        }),
        (true, true)
    );
    assert_eq!(
        flags(UNIFI_A, &|m| {
            m.insert("observed_at".into(), "soon".into());
        }),
        (true, true)
    );
    assert_eq!(
        flags(WAZUH_A, &|m| {
            m.insert("observed_at".into(), spud_proto::Value::from(-1_i64));
        }),
        (true, false)
    );
    assert_eq!(
        snapshot_from_case(&cid_of(WAZUH_B), &case(parse(WAZUH_A)), None).unwrap_err().code(),
        "case_id_mismatch"
    );
    // Through the store: both flags are copied, and the time link stays ordering-uncertain.
    let (_d, _q, reader) = real_store();
    let report =
        link_from_store(reader.conn(), &sreq(&[UNIFI_A, NAS_A], Some(vec![LinkKind::OverlappingTimeWindow]))).unwrap();
    assert!(!report.incomplete, "{:?}", report.bounds_hit);
    assert!(report.cases.iter().all(|c| !c.clock_uncertainty && c.source_clock_untrusted));
    assert_eq!(report.links.len(), 1);
    assert!(report.links[0].clock_ordering_uncertain);
}

/// A selected case whose stored text is not UTF-8 is reported unreadable; the rest are linked.
#[test]
fn store_reports_a_case_with_unreadable_text_and_still_links_the_rest() {
    let (_d, q, reader) = real_store();
    let texts = [WAZUH_A, WAZUH_B, UNIFI_A];
    let bad = cid_of(UNIFI_A);
    q.db.execute("UPDATE events SET result=CAST(x'ff' AS TEXT) WHERE id=?1", [bad.as_str()]).unwrap();
    let report = link_from_store(reader.db(), &sreq(&texts, None)).unwrap();
    assert!(report.incomplete);
    assert!(report.bounds_hit.contains(&BoundReason::EvidenceUnreadable { case_id: bad }), "{:?}", report.bounds_hit);
    assert!(!report.links.is_empty());
}
