//! Bundle writer: what reaches disk, what is refused before it, and custody of the targets.

use crate::advisory::Severity;
use crate::bundle_writer::*;
use crate::context::{Authority, IntelLookup};
use crate::engine::{IntelEngine, OfferOutcome};
use crate::engine_tests::{DAY, NOW0, engine};
use crate::limits::*;
use crate::manifest::fixtures::admission;
use crate::manifest::{FeedManifest, FeedSchema, Provenance, Redistribution, RetrievalMethod};
use crate::threat_brief::{AdvisoryClass, AlertContext, PortClass};
use std::io::Read;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

const BRIEF: FeedSchema = FeedSchema::ThreatBriefV1;
const EARLY: FeedSchema = FeedSchema::EarlySignalV1;

pub(crate) fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

/// A bundle of feed `brief`, as the fixture admission expects it, published at `at`.
pub(crate) fn metadata(schema: FeedSchema, at: i64) -> BundleMetadata {
    BundleMetadata {
        feed_id: "brief".into(),
        source: "synthetic-source".into(),
        version: format!("v{at}"),
        licence: "CC0-1.0".into(),
        terms_revision: "rev1".into(),
        attribution: None,
        redistribution: Redistribution::InternalOnly,
        refresh_secs: 3_600,
        data_schema: schema,
        published_at: at,
        max_age_secs: DAY as u64,
        provenance: Provenance {
            retrieved_at: at,
            method: RetrievalMethod::Fixture,
            origin: "fixture/synthetic".into(),
            retrieved_by: "test-suite".into(),
        },
    }
}

/// A record about one product.
pub(crate) fn record(id: &str, class: AdvisoryClass, product: &str) -> BundleRecord {
    BundleRecord {
        id: id.into(),
        class,
        source: "synthetic-source".into(),
        cves: vec!["CVE-2099-0001".into()],
        products: vec![product.into()],
        services: Vec::new(),
        port_classes: Vec::new(),
        severity: None,
        summary: "Request parsing flaw.".into(),
    }
}

fn kev(id: &str) -> BundleRecord {
    record(id, AdvisoryClass::OfficialKev, "examplehttpd")
}

fn early(id: &str) -> BundleRecord {
    record(id, AdvisoryClass::EarlySignalUnverified, "examplehttpd")
}

fn encode(records: &[BundleRecord]) -> crate::Result<EncodedBundle> {
    encode_threat_brief_bundle(&metadata(BRIEF, NOW0), records, NOW0)
}

fn code(records: &[BundleRecord]) -> &'static str {
    encode(records).unwrap_err().code()
}

fn files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> =
        std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    v.sort();
    v
}

fn product(name: &str) -> AlertContext {
    AlertContext::default().with_product_family(name).unwrap()
}

fn load(schema: FeedSchema, w: &WrittenBundle, now: i64) -> IntelEngine {
    let mut e = engine(vec![admission("brief", schema)]);
    let (m, d) = (std::fs::read(&w.manifest_path).unwrap(), std::fs::read(&w.data_path).unwrap());
    assert!(matches!(e.offer("brief", &m, &d, now).unwrap(), OfferOutcome::Installed { generation: 1, .. }));
    e
}

// ----- what is written -----

#[test]
fn test_written_bundle_loads_and_matches_without_authority() {
    let dir = private_dir();
    let mut adv = record("ADV-1", AdvisoryClass::OfficialAdvisory, "exampledb");
    adv.severity = Some(Severity::High);
    adv.port_classes = vec![PortClass::Database];
    let w = write_threat_brief_bundle(dir.path(), "threat-brief", &metadata(BRIEF, NOW0), &[kev("KEV-1"), adv], NOW0)
        .unwrap();

    assert_eq!(files(dir.path()), ["threat-brief.data", "threat-brief.manifest"], "and no temporary file");
    for p in [&w.manifest_path, &w.data_path] {
        assert_eq!(std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777, 0o600);
    }
    let body = std::fs::read(&w.data_path).unwrap();
    let m = FeedManifest::parse(&std::fs::read(&w.manifest_path).unwrap()).unwrap();
    assert_eq!((m.bytes, m.max_bytes), (body.len() as u64, body.len() as u64));
    assert_eq!((m.records, m.max_records, w.records), (2, 2, 2));
    assert_eq!(m.sha256, w.data_sha256);
    assert_eq!(w.authority, Authority::None);

    let e = load(BRIEF, &w, NOW0);
    assert_eq!(e.current("brief").unwrap().manifest_sha256, w.manifest_sha256);
    let l = e.advisories(&product("examplehttpd"), NOW0);
    assert_eq!((l.hits.len(), l.hits[0].record_id.as_str()), (1, "KEV-1"));
    assert!(l.hits[0].known_exploited && !l.grants_authority() && !l.hits[0].grants_authority());
    assert_eq!((l.authority, l.hits[0].authority), (Authority::None, Authority::None));
    let l = e.advisories(&AlertContext::default().with_port_class(PortClass::Database), NOW0);
    assert_eq!((l.hits[0].record_id.as_str(), l.hits[0].severity), ("ADV-1", Some(Severity::High)));
}

#[test]
fn test_early_signal_bundle_stays_unverified() {
    let dir = private_dir();
    let w = write_threat_brief_bundle(dir.path(), "early-signal", &metadata(EARLY, NOW0), &[early("E-1")], NOW0).unwrap();
    let l = load(EARLY, &w, NOW0).advisories(&product("examplehttpd"), NOW0);
    assert!(l.hits[0].unverified && !l.hits[0].known_exploited);
    assert!(l.hits[0].untrusted_summary.starts_with("unverified: "));
}

#[test]
fn test_bytes_do_not_depend_on_order_letter_case_repeats_or_clock() {
    let mut a = kev("A");
    a.cves = vec!["CVE-2099-0002".into(), "CVE-2099-0001".into()];
    a.products = vec!["example-db".into(), "examplehttpd".into()];
    a.port_classes = vec![PortClass::Database, PortClass::Web];
    let mut a2 = a.clone();
    a2.cves = vec!["cve-2099-0001".into(), "CVE-2099-0002".into(), "CVE-2099-0001".into()];
    a2.products = vec!["ExampleHTTPd".into(), "Example_DB".into()];
    a2.port_classes = vec![PortClass::Web, PortClass::Database, PortClass::Web];
    let one = encode(&[a.clone(), kev("B")]).unwrap();
    let two =
        encode_threat_brief_bundle(&metadata(BRIEF, NOW0), &[kev("B"), a2.clone(), a, a2], NOW0 + 3_600).unwrap();
    assert_eq!(one, two);
    assert_eq!(one.manifest().records, 2);
    assert_eq!(FeedManifest::parse(one.manifest_bytes()).unwrap(), *one.manifest());
    assert!(one.data().starts_with(br#"{"expires_at":"#), "canonical: keys sorted, no spaces");
}

#[test]
fn test_body_expiry_follows_the_maximum_age() {
    let dir = private_dir();
    let w = write_threat_brief_bundle(dir.path(), "b", &metadata(BRIEF, NOW0), &[kev("A")], NOW0).unwrap();
    let e = load(BRIEF, &w, NOW0);
    let hits = |now| e.advisories(&product("examplehttpd"), now).hits;
    assert!(!hits(NOW0 + DAY)[0].stale);
    assert!(hits(NOW0 + DAY + 1)[0].stale);
    assert_eq!(hits(NOW0 + 2 * DAY).len(), 1);
    assert!(hits(NOW0 + 2 * DAY + 1).is_empty());
}

#[test]
fn test_an_empty_bundle_withdraws_every_record() {
    let dir = private_dir();
    let w = write_threat_brief_bundle(dir.path(), "b", &metadata(BRIEF, NOW0), &[], NOW0).unwrap();
    assert_eq!((w.records, load(BRIEF, &w, NOW0).advisories(&product("examplehttpd"), NOW0).hits.len()), (0, 0));
}

// ----- refused before disk -----

#[test]
fn test_official_record_in_early_signal_bundle_writes_nothing() {
    let dir = private_dir();
    for class in [AdvisoryClass::OfficialKev, AdvisoryClass::OfficialAdvisory] {
        let records = [early("E-1"), record("X", class, "examplehttpd")];
        let e = write_threat_brief_bundle(dir.path(), "early-signal", &metadata(EARLY, NOW0), &records, NOW0).unwrap_err();
        assert_eq!(e.code(), "unverified_claim");
        assert!(files(dir.path()).is_empty());
    }
    // Nor does it touch a good bundle that is already there.
    let good = write_threat_brief_bundle(dir.path(), "early-signal", &metadata(EARLY, NOW0), &[early("E-1")], NOW0).unwrap();
    let before = (std::fs::read(&good.manifest_path).unwrap(), std::fs::read(&good.data_path).unwrap());
    write_threat_brief_bundle(dir.path(), "early-signal", &metadata(EARLY, NOW0 + 9), &[kev("K")], NOW0 + 9).unwrap_err();
    assert_eq!(before, (std::fs::read(&good.manifest_path).unwrap(), std::fs::read(&good.data_path).unwrap()));
    assert_eq!(files(dir.path()).len(), 2);
}

#[test]
fn test_bad_records_refuse_the_whole_bundle() {
    let edit = |f: &dyn Fn(&mut BundleRecord)| {
        let mut r = kev("BAD");
        f(&mut r);
        code(&[kev("GOOD"), r])
    };
    assert_eq!(edit(&|r| r.summary = "See https://example.test/x".into()), "unsafe_summary");
    assert_eq!(edit(&|r| r.summary = "Run $(id)".into()), "unsafe_summary");
    assert_eq!(edit(&|r| r.cves = vec!["CVE-99-1".into()]), "bad_cve_id");
    assert_eq!(edit(&|r| r.cves.clear()), "bad_entry");
    assert_eq!(edit(&|r| r.products = vec!["host.example.test".into()]), "bad_entry");
    assert_eq!(edit(&|r| r.source = "not a label".into()), "bad_entry");
    assert_eq!(edit(&|r| r.id = "no spaces".into()), "bad_entry");
    assert_eq!(edit(&|r| r.products = (0..=MAX_BRIEF_KEYS).map(|i| format!("p{i}")).collect()), "bad_entry");
    assert_eq!(edit(&|r| r.cves = (0..=MAX_CVES_PER_RECORD).map(|i| format!("CVE-2099-{i:04}")).collect()), "bad_entry");
    assert!(encode(&[kev("GOOD")]).is_ok());

    let mut rated = early("E");
    rated.severity = Some(Severity::Low);
    assert_eq!(code(&[rated]), "unverified_claim");
    let mut other = kev("GOOD");
    other.summary = "Another flaw.".into();
    assert_eq!(code(&[kev("GOOD"), other, kev("GOOD")]), "conflicting_duplicate");
    let too_many: Vec<_> = (0..=MAX_BRIEF_RECORDS).map(|i| kev(&format!("K{i}"))).collect();
    assert_eq!(code(&too_many), "too_many_records");
    assert!(encode(&too_many[1..]).is_ok(), "the cap itself is accepted");
    let wide = |i: usize| {
        let mut r = kev(&format!("K{i}"));
        r.products = (0..MAX_BRIEF_KEYS).map(|k| format!("p{k}{}", "x".repeat(62))).collect();
        r
    };
    assert_eq!(code(&(0..MAX_BRIEF_RECORDS).map(wide).collect::<Vec<_>>()), "body_too_large");
}

#[test]
fn bundle_limits_apply_before_deduplication() {
    let mut r = kev("A");
    r.products = vec!["example".into(); MAX_BRIEF_KEYS];
    r.services = vec!["http".into(); MAX_BRIEF_KEYS];
    r.port_classes = vec![PortClass::Web; MAX_BRIEF_KEYS];
    r.cves = vec!["CVE-2099-0001".into(); MAX_CVES_PER_RECORD];
    assert!(encode(&[r.clone()]).is_ok());
    let edit = |change: fn(&mut BundleRecord)| {
        let mut item = r.clone();
        change(&mut item);
        assert_eq!(code(&[item]), "bad_entry");
    };
    edit(|item| item.products.push("Example".into()));
    edit(|item| item.services.push("HTTP".into()));
    edit(|item| item.port_classes.push(PortClass::Web));
    edit(|item| item.cves.push("cve-2099-0001".into()));
    r.summary = "x".repeat(crate::limits::MAX_SUMMARY_BYTES + 1);
    assert_eq!(code(&[r]), "unsafe_summary");
}

#[test]
fn test_bad_metadata_is_refused() {
    let edit = |f: &dyn Fn(&mut BundleMetadata)| {
        let mut m = metadata(BRIEF, NOW0);
        f(&mut m);
        encode_threat_brief_bundle(&m, &[kev("A")], NOW0).unwrap_err().code()
    };
    for schema in [FeedSchema::IpListV1, FeedSchema::CisaKevV1, FeedSchema::AdvisoryV1] {
        assert_eq!(edit(&|m| m.data_schema = schema), "feed_schema_mismatch");
    }
    assert_eq!(edit(&|m| m.feed_id = "../brief".into()), "bad_manifest");
    assert_eq!(edit(&|m| m.licence = String::new()), "bad_manifest");
    assert_eq!(edit(&|m| m.attribution = Some("a\u{202e}b".into())), "bad_manifest");
    assert_eq!(edit(&|m| m.provenance.origin = "https://u:p@example.test/?k=v".into()), "bad_manifest");
    assert_eq!(edit(&|m| m.max_age_secs = 0), "bad_manifest");
    assert_eq!(edit(&|m| m.max_age_secs = MAX_AGE_CEILING_SECS + 1), "bad_manifest");
    assert_eq!(edit(&|m| m.max_age_secs = u64::MAX), "bad_expiry");
    assert_eq!(edit(&|m| m.provenance.retrieved_at = i64::MAX), "bad_expiry");
    assert_eq!(edit(&|m| m.published_at = NOW0 + 301), "timestamp_inconsistent");
    let at = |at: i64| encode_threat_brief_bundle(&metadata(BRIEF, at), &[kev("A")], NOW0).unwrap_err().code();
    assert_eq!(at(NOW0 - DAY - 1), "stale_feed");
    assert_eq!(at(NOW0 + 301), "timestamp_future");
}

// ----- custody of the targets -----

fn write(dir: &Path, stem: &str, at: i64) -> crate::Result<WrittenBundle> {
    write_threat_brief_bundle(dir, stem, &metadata(BRIEF, at), &[kev("A")], at)
}

#[test]
fn test_unsafe_directories_and_names_are_refused() {
    let root = private_dir();
    let dir = root.path().join("out");
    std::fs::create_dir(&dir).unwrap();
    let code = |d: &Path| write(d, "b", NOW0).unwrap_err().code();
    for mode in [0o755, 0o750, 0o701] {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(code(&dir), "directory_permissions", "{mode:o}");
    }
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(code(Path::new("out")), "bad_bundle_path");
    assert_eq!(code(&dir.join("..").join("out")), "bad_bundle_path");
    assert_eq!(code(&root.path().join("absent")), "db_missing");
    let link = root.path().join("link");
    symlink(&dir, &link).unwrap();
    // A trailing slash makes the kernel follow the link; it must not get past the check.
    for spelled in [link.clone(), PathBuf::from(format!("{}/", link.display())), link.join(".")] {
        assert_eq!(code(&spelled), "symbolic_path_refused", "{}", spelled.display());
    }
    for stem in ["", "../b", "a/b", "a.b", ".hidden", "-b", &"x".repeat(65)] {
        assert_eq!(write(&dir, stem, NOW0).unwrap_err().code(), "bad_bundle_path", "{stem}");
    }
    assert!(files(&dir).is_empty());
    assert!(write(&dir, "b", NOW0).is_ok());
}

#[test]
fn test_unsafe_targets_are_refused_before_either_file_is_written() {
    for target in ["b.data", "b.manifest"] {
        let root = private_dir();
        let dir = root.path().join("out");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let victim = root.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
        let path = dir.join(target);
        let refused = |why: &str| {
            assert_eq!(write(&dir, "b", NOW0).unwrap_err().code(), why, "{target}");
            assert_eq!(files(&dir), [target], "nothing beside it, no temporary file");
        };

        symlink(&victim, &path).unwrap();
        refused("symbolic_path_refused");
        std::fs::remove_file(&path).unwrap();
        symlink(root.path().join("absent"), &path).unwrap();
        refused("symbolic_path_refused");
        std::fs::remove_file(&path).unwrap();
        std::fs::hard_link(&victim, &path).unwrap();
        refused("file_hard_linked");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        refused("not_regular_file");
        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&path, "x").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        refused("file_permissions");

        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    }
}

/// A reader that has seen a new manifest always finds a body at least as new. The body is large
/// so that writing it takes many of the reader's turns.
#[test]
fn test_body_is_in_place_before_its_manifest() {
    let dir = private_dir();
    let records: Vec<_> = (0..1_500).map(|i| kev(&format!("K{i}"))).collect();
    let write = |at| write_threat_brief_bundle(dir.path(), "b", &metadata(BRIEF, at), &records, at);
    let first = write(NOW0).unwrap();
    // The body starts `{"expires_at":<publication time + one day>,`.
    let body_at = || {
        let mut head = [0u8; 64];
        let n = std::fs::File::open(&first.data_path).unwrap().read(&mut head).unwrap();
        let text = std::str::from_utf8(&head[..n]).unwrap().strip_prefix("{\"expires_at\":").unwrap();
        text.split(',').next().unwrap().parse::<i64>().unwrap() - DAY
    };
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let reader = s.spawn(|| {
            let mut reads = 0u32;
            while !done.load(Ordering::Relaxed) {
                let m = FeedManifest::parse(&std::fs::read(&first.manifest_path).unwrap()).unwrap();
                if body_at() < m.published_at {
                    return Err(m.published_at);
                }
                reads += 1;
            }
            Ok(reads)
        });
        let written = (1..=10).try_for_each(|i| write(NOW0 + i).map(|_| ()));
        done.store(true, Ordering::Relaxed);
        written.unwrap();
        assert!(reader.join().unwrap().expect("a new manifest beside an old body") > 0);
    });
}

#[test]
fn bundle_metadata_accepts_the_exact_field_caps() {
    let mut m = metadata(BRIEF, NOW0);
    m.version = "v".repeat(MAX_TOKEN_BYTES);
    m.provenance.origin = "o".repeat(200);
    m.attribution = Some("a".repeat(256));
    assert!(encode_threat_brief_bundle(&m, &[kev("A")], NOW0).is_ok());
    m.version.push('v');
    assert_eq!(encode_threat_brief_bundle(&m, &[kev("A")], NOW0).unwrap_err().code(), "bad_manifest");
}
