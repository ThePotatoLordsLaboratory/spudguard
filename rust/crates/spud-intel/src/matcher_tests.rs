//! BN-08 acceptance: inventory matching, version handling, ranking, unknowns.

use crate::advisory::fixtures::{record, set};
use crate::context::{Authority, Freshness};
use crate::engine::IntelEngine;
use crate::engine_tests::{DAY, NOW0, engine, offer};
use crate::inventory::fixtures::{batch, header, inventory, listeners};
use crate::inventory::{CensusBuilder, Inventory};
use crate::kev::fixtures::catalog;
use crate::manifest::FeedSchema;
use crate::manifest::fixtures::{admission, manifest, manifest_bytes};
use crate::matcher::{AdvisoryData, ListenerData, Priority, Reachability, Reason, UnknownReason, VersionBasis};

fn env(adv: &str, kev: Option<&str>) -> IntelEngine {
    let mut e = engine(vec![admission("adv", FeedSchema::AdvisoryV1), admission("kev", FeedSchema::CisaKevV1)]);
    offer(&mut e, "adv", FeedSchema::AdvisoryV1, adv, count(adv), NOW0, NOW0).unwrap();
    if let Some(k) = kev {
        offer(&mut e, "kev", FeedSchema::CisaKevV1, k, k.matches("\"cveID\"").count() as u64, NOW0, NOW0).unwrap();
    }
    e
}

fn count(adv: &str) -> u64 {
    adv.matches("\"package\"").count() as u64
}

fn names(r: &crate::matcher::InventoryReport) -> Vec<&str> {
    r.findings.iter().map(|f| f.package.as_str()).collect()
}

/// BN-08 acceptance: distro epochs, revisions, backports.
#[test]
fn test_epochs_revisions_and_backports_decide_affected() {
    let adv = set("deb", "debian-12", &[record("DSA-1", &["CVE-2099-0001"], "foo", "fixed", Some("1:2.3-4+deb12u1"), Some("high"))]);
    let e = env(&adv, None);
    for (installed, affected) in [
        ("2.9-1", true),               // no epoch: epoch 0 < 1, whatever the upstream number
        ("1:2.3-4", true),             // before the security revision
        ("1:2.3-4~bpo12+1", true),     // a backport sorts before the revision it backports
        ("1:2.3-4+deb12u1", false),    // exactly the fix
        ("1:2.3-4+deb12u1+b1", false), // binNMU rebuild of the fixed version
        ("1:2.3-4+deb12u2", false),
        ("1:2.3-5", false),
        ("1:2.4-1", false),
        ("2:0.1-1", false), // higher epoch wins
        ("1:2.3-3+deb12u9", true),
    ] {
        let inv = inventory("deb", "debian-12", &[("foo", installed)]);
        let r = e.match_inventory(&inv, None, NOW0);
        assert_eq!(!r.findings.is_empty(), affected, "{installed}");
        if affected {
            let f = &r.findings[0];
            assert_eq!((f.fixed.as_deref(), f.basis), (Some("1:2.3-4+deb12u1"), VersionBasis::Bounded));
            assert!(f.reasons.contains(&Reason::BelowFixedVersion));
        }
    }
}

#[test]
fn test_introduced_bound_and_open_status() {
    let with_intro = r#"{"id":"A1","cves":["CVE-2099-0001"],"package":"foo","status":"fixed","fixed":"2.0-1","introduced":"1.5-1"}"#;
    let open = r#"{"id":"A2","cves":["CVE-2099-0002"],"package":"bar","status":"open"}"#;
    let open_bounded = r#"{"id":"A3","cves":["CVE-2099-0003"],"package":"baz","status":"open","introduced":"3.0-1"}"#;
    let not_aff = r#"{"id":"A4","cves":["CVE-2099-0004"],"package":"qux","status":"not_affected"}"#;
    let adv = set("deb", "debian-12", &[with_intro.into(), open.into(), open_bounded.into(), not_aff.into()]);
    let e = env(&adv, None);
    let inv = inventory(
        "deb",
        "debian-12",
        &[("foo", "1.4-1"), ("bar", "0.1-1"), ("baz", "2.9-1"), ("qux", "1.0-1")],
    );
    let r = e.match_inventory(&inv, None, NOW0);
    assert_eq!(names(&r), vec!["bar"], "foo predates 'introduced', baz predates its open range, qux not affected");
    assert_eq!(r.findings[0].basis, VersionBasis::OpenEnded);
    let inv = inventory("deb", "debian-12", &[("foo", "1.5-1"), ("baz", "3.0-1")]);
    let r = e.match_inventory(&inv, None, NOW0);
    assert_eq!(r.findings.len(), 2);
    assert!(r.findings.iter().all(|f| f.basis == VersionBasis::Bounded));
}

/// BN-08 acceptance: vendor unknown remains unknown; no "fully patched" assertion.
#[test]
fn test_unknowns_are_counted_and_never_reported_as_safe() {
    let adv = set("deb", "debian-12", &[record("DSA-1", &["CVE-2099-0001"], "foo", "fixed", Some("1.0-2"), None)]);
    let e = env(&adv, Some(&catalog(&[("CVE-2099-0001", "V", "P"), ("CVE-2099-7777", "V", "Q")])));
    let inv = inventory(
        "deb",
        "debian-12",
        &[("foo", "1.0-2"), ("no-record", "1.0-1"), ("garbled", "x!y"), ("other", "9:9-9")],
    );
    let r = e.match_inventory(&inv, None, NOW0);
    assert!(r.findings.is_empty());
    let c = &r.coverage;
    assert_eq!((c.rows_total, c.rows_compared, c.rows_without_record, c.rows_unparseable_version), (4, 1, 2, 1));
    assert_eq!(c.advisory_data, AdvisoryData::Used);
    assert_eq!(c.kev_cves_without_advisory, 1, "CVE-2099-7777 has no advisory: nothing can be said about it");
    assert_eq!(c.listener_data, ListenerData::NotProvided);
    let json = serde_json::to_string(&r).unwrap();
    assert!(!json.contains("patched") && !json.contains("safe") && !json.contains("vulnerable\":false"), "{json}");
    assert_eq!(r.authority, Authority::None);
}

/// BN-08 acceptance: identical version in different ecosystems / releases.
#[test]
fn test_different_ecosystem_or_release_is_unknown_not_compared() {
    let adv = set("deb", "debian-12", &[record("DSA-1", &["CVE-2099-0001"], "foo", "fixed", Some("2.0-1"), None)]);
    let e = env(&adv, None);
    let rpm = inventory("rpm", "debian-12", &[("foo", "1.0-1")]);
    let r = e.match_inventory(&rpm, None, NOW0);
    assert!(r.findings.is_empty() && r.advisory.is_none());
    assert_eq!(r.coverage.advisory_data, AdvisoryData::NoneAvailable);
    let other_release = inventory("deb", "debian-11", &[("foo", "1.0-1")]);
    let r = e.match_inventory(&other_release, None, NOW0);
    assert!(r.findings.is_empty() && r.advisory.is_none());
    let same = inventory("deb", "debian-12", &[("foo", "1.0-1")]);
    assert_eq!(e.match_inventory(&same, None, NOW0).findings.len(), 1);
}

#[test]
fn test_rpm_ecosystem_matches_with_rpm_ordering() {
    let adv = set("rpm", "rhel-9", &[record("RHSA-1", &["CVE-2099-0001"], "openssl", "fixed", Some("1:3.0.7-24.el9_2.1"), Some("critical"))]);
    let e = env(&adv, None);
    for (v, hit) in [("1:3.0.7-24.el9", true), ("1:3.0.7-24.el9_2", true), ("1:3.0.7-24.el9_2.1", false), ("1:3.0.7-25.el9", false), ("3.9.9-1.el9", true)] {
        let r = e.match_inventory(&inventory("rpm", "rhel-9", &[("openssl", v)]), None, NOW0);
        assert_eq!(!r.findings.is_empty(), hit, "{v}");
    }
}

#[test]
fn test_source_package_and_source_version_are_used() {
    let adv = set("deb", "debian-12", &[record("DSA-1", &["CVE-2099-0001"], "foo", "fixed", Some("1.0-2"), None)]);
    let e = env(&adv, None);
    let mut b = CensusBuilder::begin(&header("deb", "debian-12")).unwrap();
    let rows = r#"[
        {"name":"libfoo1","version":"1.0-1+b2","source":"foo","source_version":"1.0-1"},
        {"name":"libfoo-dev","version":"1.0-2+b1","source":"foo","source_version":"1.0-2"}]"#;
    let doc = format!("{{\"schema\":\"spudguard.inventory.batch.v1\",\"census_id\":\"c1\",\"seq\":0,\"last\":true,\"rows\":{rows}}}");
    b.push_batch(doc.as_bytes()).unwrap();
    let r = e.match_inventory(&b.finish().unwrap(), None, NOW0);
    assert_eq!(names(&r), vec!["libfoo1"]);
    assert_eq!((r.findings[0].source_package.as_str(), r.findings[0].installed.as_str()), ("foo", "1.0-1"));
}

/// BN-08: KEV + exact affected version + reachable service raises priority; BN-09: none authorises action.
#[test]
fn test_priority_ranking_rule() {
    let rec = |id: &str, cve: &str, pkg: &str, status: &str, fixed: Option<&str>| record(id, &[cve], pkg, status, fixed, Some("medium"));
    let adv = set(
        "deb",
        "debian-12",
        &[
            rec("A-urgent", "CVE-2099-0001", "pkga", "fixed", Some("2.0-1")),
            rec("A-kev-noreach", "CVE-2099-0002", "pkgb", "fixed", Some("2.0-1")),
            rec("A-reach", "CVE-2099-0003", "pkgc", "fixed", Some("2.0-1")),
            rec("A-plain", "CVE-2099-0004", "pkgd", "fixed", Some("2.0-1")),
            rec("A-kev-open", "CVE-2099-0005", "pkge", "open", None),
            rec("A-kev-local", "CVE-2099-0006", "pkgf", "fixed", Some("2.0-1")),
        ],
    );
    let kev = catalog(&[("CVE-2099-0001", "V", "P"), ("CVE-2099-0002", "V", "P"), ("CVE-2099-0005", "V", "P"), ("CVE-2099-0006", "V", "P")]);
    let e = env(&adv, Some(&kev));
    let inv = inventory("deb", "debian-12", &[("pkga", "1.0-1"), ("pkgb", "1.0-1"), ("pkgc", "1.0-1"), ("pkgd", "1.0-1"), ("pkge", "1.0-1"), ("pkgf", "1.0-1")]);
    let l = listeners(
        true,
        &[
            ("tcp", 443, "wildcard", Some("pkga")),
            ("tcp", 80, "public", Some("pkgc")),
            ("tcp", 8000, "wildcard", Some("pkge")),
            ("tcp", 9000, "loopback", Some("pkgf")),
            ("tcp", 9001, "wildcard", None),
        ],
    );
    let r = e.match_inventory(&inv, Some(&l), NOW0);
    let got: Vec<(&str, Priority, Reachability)> = r.findings.iter().map(|f| (f.package.as_str(), f.priority, f.reachability)).collect();
    assert_eq!(
        got,
        vec![
            ("pkga", Priority::Urgent, Reachability::Reachable),
            ("pkge", Priority::High, Reachability::Reachable),
            ("pkgf", Priority::High, Reachability::LocalOnly),
            ("pkgb", Priority::High, Reachability::NoAttributedListener),
            ("pkgc", Priority::Medium, Reachability::Reachable),
            ("pkgd", Priority::Low, Reachability::NoAttributedListener),
        ]
    );
    let a = &r.findings[0];
    assert_eq!(a.kev.len(), 1);
    assert_eq!(a.reasons, vec![Reason::BelowFixedVersion, Reason::KevListed, Reason::ReachableService]);
    // Open-ended vendor range with KEV and a listener is High, not Urgent: no exact version bound.
    assert_eq!(r.findings[1].basis, VersionBasis::OpenEnded);
    assert_eq!(r.coverage.listener_data, ListenerData::Complete);
    assert_eq!(r.authority, Authority::None);
}

#[test]
fn test_each_signal_raises_priority_on_its_own() {
    let adv = set("deb", "debian-12", &[record("A1", &["CVE-2099-0001"], "foo", "fixed", Some("2.0-1"), None)]);
    let inv = inventory("deb", "debian-12", &[("foo", "1.0-1")]);
    let l = listeners(true, &[("tcp", 22, "wildcard", Some("foo"))]);
    let kev = catalog(&[("CVE-2099-0001", "V", "P")]);
    let level = |kev: Option<&str>, l: Option<&crate::inventory::ListenerSnapshot>| {
        env(&adv, kev).match_inventory(&inv, l, NOW0).findings[0].priority
    };
    let base = level(None, None);
    let reach = level(None, Some(&l));
    let kev_only = level(Some(&kev), None);
    let both = level(Some(&kev), Some(&l));
    assert_eq!((base, reach, kev_only, both), (Priority::Low, Priority::Medium, Priority::High, Priority::Urgent));
}

#[test]
fn test_listener_attribution_and_completeness_do_not_overclaim() {
    let adv = set("deb", "debian-12", &[record("A1", &["CVE-2099-0001"], "foo", "fixed", Some("2.0-1"), None)]);
    let e = env(&adv, None);
    let inv = inventory("deb", "debian-12", &[("foo", "1.0-1")]);
    // An unattributed wildcard listener says nothing about foo.
    let incomplete = listeners(false, &[("tcp", 22, "wildcard", None)]);
    let r = e.match_inventory(&inv, Some(&incomplete), NOW0);
    assert_eq!(r.findings[0].reachability, Reachability::Unknown);
    assert_eq!(r.coverage.listener_data, ListenerData::Incomplete);
    let complete = listeners(true, &[("tcp", 22, "wildcard", None)]);
    assert_eq!(e.match_inventory(&inv, Some(&complete), NOW0).findings[0].reachability, Reachability::NoAttributedListener);
    // A reachable attributed listener counts even when the snapshot is incomplete.
    let partial = listeners(false, &[("tcp", 22, "private", Some("foo"))]);
    assert_eq!(e.match_inventory(&inv, Some(&partial), NOW0).findings[0].reachability, Reachability::Reachable);
}

/// BN-09: stale data is flagged; expired data is not used; disabled is empty.
#[test]
fn test_stale_and_expired_advisory_data() {
    let adv = set("deb", "debian-12", &[record("A1", &["CVE-2099-0001"], "foo", "fixed", Some("2.0-1"), None)]);
    let e = env(&adv, None);
    let inv = inventory("deb", "debian-12", &[("foo", "1.0-1")]);
    let r = e.match_inventory(&inv, None, NOW0 + DAY + 1);
    assert_eq!(r.findings[0].data_freshness, Freshness::Stale);
    assert!(r.findings[0].reasons.contains(&Reason::StaleData));
    let r = e.match_inventory(&inv, None, NOW0 + 2 * DAY + 1);
    assert!(r.findings.is_empty());
    assert_eq!(r.coverage.advisory_data, AdvisoryData::NoneAvailable);
    let disabled = IntelEngine::new(&crate::manifest::IntelConfig::default()).unwrap();
    let r = disabled.match_inventory(&inv, None, NOW0);
    assert!(r.findings.is_empty() && r.advisory.is_none());
}

/// BN-08: a flood of affected rows is capped and counted, not unbounded.
#[test]
fn test_report_findings_are_capped_and_counted() {
    let n = 5_000usize;
    let recs: Vec<String> = (0..n).map(|i| record(&format!("A{i}"), &["CVE-2099-0001"], &format!("pkg{i}"), "open", None, None)).collect();
    let adv = set("deb", "debian-12", &recs);
    let mut a = admission("adv", FeedSchema::AdvisoryV1);
    a.max_bytes = 4 << 20;
    a.max_records = 50_000;
    let mut e = engine(vec![a]);
    let mut m = manifest("adv", FeedSchema::AdvisoryV1, adv.as_bytes(), n as u64, NOW0);
    m.max_bytes = 4 << 20;
    m.max_records = 50_000;
    e.offer("adv", &manifest_bytes(&m), adv.as_bytes(), NOW0).unwrap();
    let mut b = CensusBuilder::begin(&header("deb", "debian-12")).unwrap();
    let all: Vec<String> = (0..n).map(|i| format!("pkg{i}")).collect();
    let chunks: Vec<&[String]> = all.chunks(300).collect();
    for (seq, chunk) in chunks.iter().enumerate() {
        let rows: Vec<(&str, &str)> = chunk.iter().map(|s| (s.as_str(), "1.0-1")).collect();
        let bytes = batch(u32::try_from(seq).unwrap(), seq + 1 == chunks.len(), &rows);
        b.push_batch(&bytes).unwrap();
    }
    let inv: Inventory = b.finish().unwrap();
    assert_eq!(inv.rows.len(), n);
    let r = e.match_inventory(&inv, None, NOW0);
    assert_eq!(r.findings.len(), crate::limits::MAX_FINDINGS);
    assert_eq!(r.coverage.findings_truncated, (n - crate::limits::MAX_FINDINGS) as u64);
    assert_eq!(r.coverage.rows_total, n as u64);
}

#[test]
fn review_binary_advisory_uses_binary_version() {
    let adv = set("deb", "debian-12", &[record("A", &[], "bin", "fixed", Some("2-1"), None)]);
    let e = env(&adv, None);
    for (binary, source, hit) in [("1-1", "3-1", true), ("3-1", "1-1", false)] {
        let mut inv = inventory("deb", "debian-12", &[("bin", binary)]);
        inv.rows[0].source = Some("src".into());
        inv.rows[0].source_version = Some(source.into());
        let r = e.match_inventory(&inv, None, NOW0);
        assert_eq!(!r.findings.is_empty(), hit);
        if hit { assert_eq!(r.findings[0].installed, binary); }
    }
}

#[test]
fn review_foreign_listeners_cannot_raise_priority() {
    let adv = set("deb", "debian-12", &[record("A", &["CVE-2099-0001"], "foo", "fixed", Some("2-1"), None)]);
    let e = env(&adv, Some(&catalog(&[("CVE-2099-0001", "V", "P")])));
    let inv = inventory("deb", "debian-12", &[("foo", "1-1")]);
    let mut l = listeners(true, &[("tcp", 22, "public", Some("foo"))]);
    l.device_id = "another-device".into();
    let r = e.match_inventory(&inv, Some(&l), NOW0);
    assert_eq!(r.findings[0].priority, Priority::High);
    assert_eq!(r.findings[0].reachability, Reachability::Unknown);
    assert_eq!(r.coverage.listener_data, ListenerData::NotProvided);
}

#[test]
fn review_rpm_missing_release_does_not_hide_affected_version() {
    let adv = set("rpm", "rhel-9", &[record("A", &[], "foo", "fixed", Some("1.0-1"), None)]);
    let r = env(&adv, None).match_inventory(&inventory("rpm", "rhel-9", &[("foo", "1.0")]), None, NOW0);
    assert_eq!(r.findings.len(), 1);
}

/// Review IN1: reachability was recomputed by scanning every listener for every affected
/// advisory record, so one device's census and listener snapshot cost rows x records x
/// listeners. Self-calibrating: the same report with the listener snapshot must cost about
/// what it costs without one (before the fix it cost the listener count times more).
#[test]
fn review_in1_listener_snapshot_does_not_multiply_matcher_work() {
    use crate::inventory::{Attribution, Bind, Listener, ListenerSnapshot, PackageRow, Proto};
    use crate::limits::{MAX_LISTENERS, MAX_RECORDS_PER_PACKAGE};
    let recs: Vec<String> = (0..MAX_RECORDS_PER_PACKAGE)
        .map(|i| record(&format!("A{i}"), &["CVE-2099-0001"], "foo", "fixed", Some("9.0-1"), None))
        .collect();
    let adv = set("deb", "debian-12", &recs);
    let e = env(&adv, None);
    let mut inv = inventory("deb", "debian-12", &[("foo", "1.0-1")]);
    inv.rows = (0..256)
        .map(|i| PackageRow { name: "foo".into(), version: format!("1.{i}-1"), arch: None, source: None, source_version: None })
        .collect();
    let listener = |port: u16, bind: Bind, pkg: String| Listener {
        proto: Proto::Tcp,
        port,
        bind,
        attribution: Attribution::Attributed,
        package: Some(pkg),
    };
    let mut ls: Vec<Listener> =
        (1..MAX_LISTENERS as u16).map(|p| listener(p, Bind::Wildcard, format!("other{p}"))).collect();
    ls.push(listener(9, Bind::Loopback, "foo".into()));
    let snap = ListenerSnapshot { device_id: "dev-1".into(), collected_at: 1_000, complete: true, listeners: ls };

    let t0 = std::time::Instant::now();
    let without = e.match_inventory(&inv, None, NOW0);
    let reference = t0.elapsed();
    let t1 = std::time::Instant::now();
    let with = e.match_inventory(&inv, Some(&snap), NOW0);
    let measured = t1.elapsed();

    assert_eq!(with.findings.len(), without.findings.len());
    assert!(with.findings.iter().all(|f| f.reachability == Reachability::LocalOnly));
    assert!(without.findings.iter().all(|f| f.reachability == Reachability::Unknown));
    assert_eq!(with.coverage.findings_truncated, 256 * MAX_RECORDS_PER_PACKAGE as u64 - with.findings.len() as u64);
    let bound = reference * 4 + std::time::Duration::from_millis(250);
    assert!(measured <= bound, "with listeners {measured:?}, without {reference:?}");
}

/// Review IN1: the indexed reachability gives the same answer as a scan, listener order aside.
#[test]
fn review_in1_reachability_index_keeps_scan_semantics() {
    let adv = set("deb", "debian-12", &[record("A1", &["CVE-2099-0001"], "src", "open", None, None)]);
    let e = env(&adv, None);
    let mut inv = inventory("deb", "debian-12", &[("bin", "1.0-1")]);
    inv.rows[0].source = Some("src".into());
    let reach = |complete, rows: &[(&str, u16, &str, Option<&str>)]| {
        e.match_inventory(&inv, Some(&listeners(complete, rows)), NOW0).findings[0].reachability
    };
    // Loopback first, remote later: still reachable.
    assert_eq!(reach(true, &[("tcp", 1, "loopback", Some("bin")), ("tcp", 2, "public", Some("src"))]), Reachability::Reachable);
    assert_eq!(reach(true, &[("tcp", 1, "loopback", Some("src"))]), Reachability::LocalOnly);
    assert_eq!(reach(true, &[("tcp", 1, "wildcard", Some("other"))]), Reachability::NoAttributedListener);
    assert_eq!(reach(false, &[("tcp", 1, "wildcard", Some("other"))]), Reachability::Unknown);
    assert_eq!(reach(false, &[("tcp", 1, "private", Some("bin"))]), Reachability::Reachable);
}

/// Every row is in exactly one coverage class.
fn assert_rows_add_up(r: &crate::matcher::InventoryReport) {
    let c = &r.coverage;
    let sum = c.rows_compared + c.rows_without_record + c.rows_unparseable_version + c.rows_undetermined + c.rows_without_advisory_data;
    assert_eq!(sum, c.rows_total, "{c:?}");
}

/// One fixed record against one installed version: `Ok(affected)` or the reason it is unknown.
fn decide(release: &str, installed: &str, record_json: &str) -> Result<bool, UnknownReason> {
    let e = env(&set("deb", release, &[record_json.to_owned()]), None);
    let r = e.match_inventory(&inventory("deb", release, &[("foo", installed)]), None, NOW0);
    assert_rows_add_up(&r);
    assert_eq!(r.authority, Authority::None);
    match r.unknowns.first() {
        None => {
            assert_eq!((r.coverage.rows_compared, r.coverage.rows_undetermined), (1, 0));
            Ok(!r.findings.is_empty())
        }
        Some(u) => {
            assert!(r.findings.is_empty(), "an undecided pair is never also a finding");
            assert_eq!((r.coverage.rows_compared, r.coverage.rows_undetermined), (0, 1), "nor counted as compared");
            Err(u.reason)
        }
    }
}

fn fixed_in(v: &str) -> String {
    record("ADV-1", &["CVE-2099-0001"], "foo", "fixed", Some(v), Some("high"))
}

const UNMAPPED: Result<bool, UnknownReason> = Err(UnknownReason::DistroBackportUnmapped);
const OTHER_RELEASE: Result<bool, UnknownReason> = Err(UnknownReason::ReleaseMismatch);

/// The upstream trap. `1:9.6p1-3ubuntu13.5` has an epoch, so every bare upstream number sorts
/// below it: the comparison used to answer "not affected" whatever the number was.
#[test]
fn test_upstream_fixed_version_never_decides_a_distro_package() {
    for installed in ["1:9.6p1-3ubuntu13.5", "9.6p1-3ubuntu13.5", "9.9-1", "1:9.9-1", "9.8.0-1"] {
        for bound in ["9.8.0", "9.8-p1", "9.8.0-rc.1", "0", "99.0"] {
            assert_eq!(decide("ubuntu-24.04", installed, &fixed_in(bound)), UNMAPPED, "{installed} / {bound}");
        }
        // Said outright, the numbers are not even kept in a comparable form.
        for bound in ["9.8.0", "1:9.6p1-3ubuntu13.4", "1:9.6p1-3ubuntu13.6"] {
            let rec = fixed_in(bound).replacen('{', "{\"range\":\"upstream\",", 1);
            assert_eq!(decide("ubuntu-24.04", installed, &rec), UNMAPPED, "{installed} / {bound}");
        }
    }
    // A bound without the package's epoch, even in distro form.
    assert_eq!(decide("ubuntu-24.04", "1:9.6p1-3ubuntu13.5", &fixed_in("9.8-1")), UNMAPPED);
    // The distro's own statement decides both ways.
    assert_eq!(decide("ubuntu-24.04", "1:9.6p1-3ubuntu13.5", &fixed_in("1:9.6p1-3ubuntu13.6")), Ok(true));
    assert_eq!(decide("ubuntu-24.04", "1:9.6p1-3ubuntu13.5", &fixed_in("1:9.6p1-3ubuntu13.5")), Ok(false));
    // A native package has no revision on either side.
    assert_eq!(decide("debian-12", "2.6.0", &fixed_in("2.6.1")), Ok(true));
    assert_eq!(decide("debian-12", "2.6.1", &fixed_in("2.6.1")), Ok(false));
    assert_eq!(decide("debian-12", "12.4+deb12u4", &fixed_in("12.4+deb12u5")), Ok(true));
}

/// Wave 15I: an upstream project's "not affected" says nothing about a distro's patched build either.
/// It used to count as a decision, so the row read as compared and clear.
#[test]
fn wave15i_upstream_not_affected_never_clears_a_distro_package() {
    let distro = record("ADV-1", &["CVE-2099-0001"], "foo", "not_affected", None, None);
    let upstream = distro.replacen('{', "{\"range\":\"upstream\",", 1);
    assert_eq!(decide("debian-12", "2.0-1", &upstream), UNMAPPED);
    assert_eq!(decide("debian-12", "2.0-1", &distro), Ok(false), "the distro's own statement still decides");
}

#[test]
fn test_upstream_lower_bound_is_undecided_only_where_it_matters() {
    let rec = r#"{"id":"A","cves":[],"package":"foo","status":"fixed","fixed":"2.0-1+deb12u3","introduced":"1.5"}"#;
    assert_eq!(decide("debian-12", "2.0-1+deb12u2", rec), UNMAPPED);
    assert_eq!(decide("debian-12", "2.0-1+deb12u3", rec), Ok(false), "fixed either way");
    let zero = rec.replace("\"1.5\"", "\"0\"");
    assert_eq!(decide("debian-12", "1:2.0-1", &zero.replace("2.0-1+deb12u3", "1:2.0-1+deb12u3")), Ok(true));
}

/// `"introduced":"0"` is no lower bound, so it must not count as an exact range (and reach Urgent).
#[test]
fn test_introduced_zero_is_open_ended() {
    let rec = r#"{"id":"A","cves":["CVE-2099-0001"],"package":"foo","status":"open","introduced":"0"}"#;
    let e = env(&set("deb", "debian-12", &[rec.into()]), Some(&catalog(&[("CVE-2099-0001", "V", "P")])));
    let l = listeners(true, &[("tcp", 22, "wildcard", Some("foo"))]);
    let r = e.match_inventory(&inventory("deb", "debian-12", &[("foo", "1:1.0-1")]), Some(&l), NOW0);
    assert_eq!((r.findings[0].basis, r.findings[0].priority), (VersionBasis::OpenEnded, Priority::High));
}

/// A backport sorts above the release's fix and may still lack it.
#[test]
fn test_backports_are_not_cleared_by_the_stable_fix() {
    assert_eq!(decide("debian-12", "2.3-1~bpo12+1", &fixed_in("2.0-1+deb12u3")), UNMAPPED);
    assert_eq!(decide("debian-12", "2.3-1~bpo12+1", &fixed_in("2.3-1+deb12u1")), Ok(true));
    let not_affected = record("ADV-1", &[], "foo", "not_affected", None, None);
    let open = record("ADV-1", &[], "foo", "open", None, None);
    assert_eq!(decide("debian-12", "2.3-1~bpo12+1", &not_affected), UNMAPPED, "said of the release's own, older version");
    assert_eq!(decide("debian-12", "2.3-1~bpo12+1", &open), UNMAPPED);
    assert_eq!(decide("debian-12", "2.0-1", &not_affected), Ok(false));
    assert_eq!(decide("debian-12", "2.0-1", &open), Ok(true));
    // A statement about the backport itself decides.
    assert_eq!(decide("debian-12", "2.3-1~bpo12+1", &fixed_in("2.3-1~bpo12+1")), Ok(false));
}

#[test]
fn test_extended_maintenance_builds_are_not_called_affected() {
    assert_eq!(decide("ubuntu-22.04", "1.2-3ubuntu0.1~esm1", &fixed_in("1.2-3ubuntu0.1")), UNMAPPED);
    assert_eq!(decide("ubuntu-22.04", "1.2-3ubuntu0.1~esm1", &fixed_in("1.2-3ubuntu0.1~esm1")), Ok(false));
    assert_eq!(decide("ubuntu-22.04", "1.2-3ubuntu0.1", &fixed_in("1.2-3ubuntu0.1~esm1")), Ok(false));
    assert_eq!(decide("ubuntu-22.04", "1.2-3ubuntu0.1+esm1", &fixed_in("1.2-3ubuntu0.1")), Ok(false));
}

#[test]
fn test_package_or_bound_from_another_release_is_unknown() {
    for (release, installed, bound) in [
        ("debian-12", "2.0-1+deb13u1", "2.0-1+deb12u3"), // sorts after the fix of another release
        ("debian-13", "2.0-1+deb12u9", "2.0-1+deb13u1"), // may already carry it
        ("debian-12", "2.0-1ubuntu5", "2.0-1+deb12u3"),
        ("debian-12", "2.0-1+deb12u1", "2.0-1+deb13u1"), // the bound is the wrong one
        ("debian-12", "2.0-1", "2.0-1ubuntu5"),
        ("ubuntu-24.04", "2.0-0ubuntu0.22.04.9", "2.0-0ubuntu0.24.04.1"),
        ("ubuntu-22.04", "2.0-0ubuntu0.22.04.1", "2.0-0ubuntu0.24.04.1"),
    ] {
        assert_eq!(decide(release, installed, &fixed_in(bound)), OTHER_RELEASE, "{release} {installed} {bound}");
    }
    assert_eq!(decide("debian-13", "2.0-1+deb13u3", &fixed_in("2.0-1+deb13u4")), Ok(true));
    assert_eq!(decide("debian-13", "2.0-1+deb13u4", &fixed_in("2.0-1+deb13u4")), Ok(false));
    assert_eq!(decide("debian-13", "2.0-1", &fixed_in("2.0-1+deb12u1")), Ok(true), "a fix carried forward");
    assert_eq!(decide("ubuntu-24.04", "2.0-1+deb12u1", &fixed_in("2.0-1+deb12u2")), Ok(true), "a synced package");
    // An unrecognised label cannot contradict a marker.
    assert_eq!(decide("site-os", "2.0-1+deb13u1", &fixed_in("2.0-1+deb13u2")), Ok(true));
}

#[test]
fn test_release_spellings_match_and_the_gap_says_why_not() {
    let e = env(&set("deb", "Debian:13", &[fixed_in("2.0-1+deb13u4")]), None);
    for label in ["Debian:13", "debian-13", "trixie"] {
        let r = e.match_inventory(&inventory("deb", label, &[("foo", "2.0-1+deb13u3")]), None, NOW0);
        assert_eq!((r.findings.len(), r.coverage.advisory_gap), (1, None), "{label}");
    }
    let gap = |e: &IntelEngine, eco: &str, label: &str| {
        let r = e.match_inventory(&inventory(eco, label, &[("foo", "2.0-1"), ("bar", "1")]), None, NOW0);
        assert_rows_add_up(&r);
        assert!(r.findings.is_empty() && r.unknowns.is_empty());
        assert_eq!(r.coverage.rows_without_advisory_data, 2);
        r.coverage.advisory_gap
    };
    for label in ["debian-12", "ubuntu-24.04", "Ubuntu:Pro:24.04:LTS", "debian-sid"] {
        assert_eq!(gap(&e, "deb", label), Some(UnknownReason::ReleaseMismatch), "{label}");
    }
    assert_eq!(gap(&e, "rpm", "Debian:13"), Some(UnknownReason::EcosystemMismatch));
    assert_eq!(gap(&engine(vec![]), "deb", "debian-13"), Some(UnknownReason::NoAdvisoryData));
}

/// A binary name with its own record and an unreadable binary version was skipped without a trace,
/// and the row counted as compared or as having no record.
#[test]
fn test_unparseable_version_with_a_record_is_listed() {
    let adv = set("deb", "debian-12", &[fixed_in("2.0-1"), record("ADV-2", &["CVE-2099-0002"], "src", "open", None, None)]);
    let e = env(&adv, Some(&catalog(&[("CVE-2099-0001", "V", "P")])));
    let mut inv = inventory("deb", "debian-12", &[("foo", "1:bad-version"), ("foo", "2147483648:1"), ("quiet", "x!y")]);
    inv.rows[0].source = Some("src".into());
    inv.rows[0].source_version = Some("1.0-1".into());
    let r = e.match_inventory(&inv, None, NOW0);
    assert_rows_add_up(&r);
    assert_eq!(names(&r), vec!["foo"], "the source record still decides");
    assert_eq!(r.findings[0].advisory_id, "ADV-2");
    assert_eq!(r.coverage.rows_unparseable_version, 3);
    assert_eq!(r.unknowns.len(), 2);
    assert!(r.unknowns.iter().all(|u| u.reason == UnknownReason::UnparseableVersion && u.advisory_id == "ADV-1" && u.kev_listed));
}

/// A flood of undecided pairs is capped and counted, and a KEV-listed one is not the one dropped.
#[test]
fn test_unknowns_are_capped_and_counted() {
    use crate::limits::{MAX_RECORDS_PER_PACKAGE, MAX_UNKNOWNS};
    let mut recs: Vec<String> = (1..MAX_RECORDS_PER_PACKAGE)
        .map(|i| record(&format!("A{i:03}"), &["CVE-2099-0002"], "foo", "fixed", Some("9.8.0"), Some("critical")))
        .collect();
    recs.push(record("Z", &["CVE-2099-0001"], "foo", "fixed", Some("9.8.0"), None));
    let e = env(&set("deb", "debian-12", &recs), Some(&catalog(&[("CVE-2099-0001", "V", "P")])));
    let mut inv = inventory("deb", "debian-12", &[("foo", "1.0-1")]);
    let row = inv.rows[0].clone();
    inv.rows = (0..20).map(|i| crate::inventory::PackageRow { version: format!("1.{i}-1"), ..row.clone() }).collect();
    let r = e.match_inventory(&inv, None, NOW0);
    assert_eq!(r.unknowns.len(), MAX_UNKNOWNS);
    assert_eq!(r.coverage.unknowns_truncated, (20 * MAX_RECORDS_PER_PACKAGE - MAX_UNKNOWNS) as u64);
    assert_eq!(r.unknowns.iter().filter(|u| u.kev_listed).count(), 20);
    assert!(r.unknowns[0].kev_listed);
    assert_eq!(r.coverage.rows_undetermined, 20);
}

#[test]
fn test_rpm_upstream_bound_is_undecided() {
    let adv = set("rpm", "rhel-9", &[record("A", &[], "foo", "fixed", Some("3.0.8"), None)]);
    let e = env(&adv, None);
    for v in ["1:3.0.7-24.el9", "3.0.7-24.el9", "3.0.9-1.el9"] {
        let r = e.match_inventory(&inventory("rpm", "rhel-9", &[("foo", v)]), None, NOW0);
        assert_eq!(r.unknowns[0].reason, UnknownReason::DistroBackportUnmapped, "{v}");
        assert!(r.findings.is_empty());
    }
}

#[test]
fn test_unknown_serialises_as_a_reason() {
    let s = crate::advisory::AdvisorySet::parse(set("deb", "ubuntu-24.04", &[fixed_in("9.8.0")]).as_bytes(), 1 << 20, 10).unwrap();
    let v = crate::version::Version::parse(crate::version::Ecosystem::Deb, "1:9.6p1-3ubuntu13.5").unwrap();
    let verdict = crate::matcher::assess(&s, &s.for_package("foo")[0], &v);
    assert_eq!(serde_json::to_string(&verdict).unwrap(), r#"{"verdict":"unknown","reason":"distro_backport_unmapped"}"#);
    let rpm = crate::version::Version::parse(crate::version::Ecosystem::Rpm, "9.6-1").unwrap();
    let verdict = crate::matcher::assess(&s, &s.for_package("foo")[0], &rpm);
    assert_eq!(verdict, crate::matcher::Verdict::Unknown { reason: UnknownReason::EcosystemMismatch });
}

#[test]
fn invalid_or_future_listener_evidence_cannot_raise_priority() {
    use crate::inventory::{Attribution, ListenerSnapshot};
    use crate::limits::{MAX_FUTURE_SKEW_SECS, MAX_LISTENERS};
    let adv = set("deb", "debian-12", &[record("A", &["CVE-2099-0001"], "foo", "fixed", Some("2-1"), None)]);
    let e = env(&adv, Some(&catalog(&[("CVE-2099-0001", "V", "P")])));
    let inv = inventory("deb", "debian-12", &[("foo", "1-1")]);
    let mut l = listeners(true, &[("tcp", 443, "public", Some("foo"))]);
    let check = |l: &ListenerSnapshot| e.match_inventory(&inv, Some(l), NOW0).findings.remove(0);
    let unknown = |l: &ListenerSnapshot| {
        let f = check(l);
        assert_eq!((f.reachability, f.priority), (Reachability::Unknown, Priority::High));
    };
    l.collected_at = NOW0 + MAX_FUTURE_SKEW_SECS;
    assert_eq!(check(&l).priority, Priority::Urgent);
    l.collected_at += 1;
    unknown(&l);
    l.collected_at = NOW0;
    l.listeners[0].attribution = Attribution::Unattributed;
    unknown(&l);
    l.listeners[0].attribution = Attribution::Attributed;
    l.listeners[0].port = 0;
    unknown(&l);
    l.listeners[0].port = 443;
    l.listeners.resize(MAX_LISTENERS + 1, l.listeners[0].clone());
    unknown(&l);
}

#[test]
fn kev_ranking_stays_per_package_and_counts_distinct_unlisted_cves() {
    let adv = set(
        "deb",
        "debian-12",
        &[
            record("SAME", &["CVE-2099-0001"], "alpha", "open", None, Some("low")),
            record("SAME", &["CVE-2099-0002"], "beta", "open", None, Some("high")),
        ],
    );
    let mut e = engine(vec![
        admission("adv", FeedSchema::AdvisoryV1),
        admission("kev1", FeedSchema::CisaKevV1),
        admission("kev2", FeedSchema::CisaKevV1),
    ]);
    offer(&mut e, "adv", FeedSchema::AdvisoryV1, &adv, 2, NOW0, NOW0).unwrap();
    let body = catalog(&[("CVE-2099-0001", "V", "P"), ("CVE-2099-0003", "V", "Q")]);
    for id in ["kev1", "kev2"] {
        offer(&mut e, id, FeedSchema::CisaKevV1, &body, 2, NOW0, NOW0).unwrap();
    }
    let inv = inventory("deb", "debian-12", &[("beta", "1-1"), ("alpha", "1-1"), ("alpha", "2-1")]);
    let r = e.match_inventory(&inv, None, NOW0);
    assert_eq!(names(&r), ["alpha", "alpha", "beta"]);
    assert_eq!(r.coverage.kev_cves_without_advisory, 1);
    for f in &r.findings[..2] {
        assert_eq!(f.priority, Priority::High);
        assert_eq!(f.kev.iter().map(|k| k.feed_id.as_str()).collect::<Vec<_>>(), ["kev1", "kev2"]);
    }
    assert_eq!(r.findings[2].priority, Priority::Medium);
    assert!(r.findings[2].kev.is_empty());
    assert!(e.offer("adv", b"{}", b"", NOW0 + 1).is_err());
    let old = e.match_inventory(&inv, None, NOW0 + 1);
    assert!(
        old.findings.iter().all(|f| f.data_freshness == Freshness::Stale && f.reasons.contains(&Reason::StaleData))
    );
}
