//! Container images: matched by digest, never by tag.

use crate::advisory::fixtures::{record, set};
use crate::context::Authority;
use crate::engine::IntelEngine;
use crate::engine_tests::{DAY, NOW0, engine, offer};
use crate::image::{IMAGE_DOC_SCHEMA, ImageCatalog, ImageRef, ImageSnapshot, ImageState, is_image_digest};
use crate::inventory::fixtures::{batch, header, inventory, listeners};
use crate::inventory::{CensusBuilder, Inventory};
use crate::limits::{MAX_IMAGE_CENSUSES, MAX_IMAGES, MAX_INVENTORY_ROWS};
use crate::manifest::FeedSchema;
use crate::manifest::fixtures::admission;
use crate::matcher::{Reachability, UnknownReason};
use proptest::prelude::*;

fn digest(n: usize) -> String {
    format!("sha256:{n:064x}")
}

fn env() -> IntelEngine {
    let mut e = engine(vec![admission("adv", FeedSchema::AdvisoryV1)]);
    let adv = set("deb", "debian-12", &[record("A1", &["CVE-2099-0001"], "foo", "fixed", Some("2.0-1+deb12u1"), None)]);
    offer(&mut e, "adv", FeedSchema::AdvisoryV1, &adv, 1, NOW0, NOW0).unwrap();
    e
}

fn census(digest: &str, release: &str, rows: &[(&str, &str)]) -> Inventory {
    let h = String::from_utf8(header("deb", release)).unwrap();
    let h = h.replacen('{', &format!("{{\"image_digest\":\"{digest}\","), 1);
    let mut b = CensusBuilder::begin(h.as_bytes()).unwrap();
    b.push_batch(&batch(0, true, rows)).unwrap();
    b.finish().unwrap()
}

fn doc(rows: &[String]) -> String {
    format!(
        "{{\"schema\":\"{IMAGE_DOC_SCHEMA}\",\"device_id\":\"dev-1\",\"collected_at\":1000,\"complete\":true,\"images\":[{}]}}",
        rows.join(",")
    )
}

fn row(image: &str, digest: Option<&str>) -> String {
    let d = digest.map_or(String::new(), |d| format!(",\"digest\":\"{d}\""));
    format!("{{\"image\":\"{image}\"{d}}}")
}

fn snapshot(rows: &[String]) -> ImageSnapshot {
    ImageSnapshot::parse(doc(rows).as_bytes()).unwrap()
}

#[test]
fn test_a_tag_alone_is_unknown_even_when_the_same_tag_is_known_by_digest() {
    let (old, new) = (digest(1), digest(2));
    let mut c = ImageCatalog::default();
    c.insert(census(&old, "debian-12", &[("foo", "2.0-1")])).unwrap();
    c.insert(census(&new, "debian-12", &[("foo", "2.0-1+deb12u1")])).unwrap();
    let s = snapshot(&[
        row("example.test/app:latest", None),
        row("example.test/app:latest", Some(&old)),
        row(&format!("example.test/app:latest@{new}"), None),
        row("example.test/app:v1", Some(&digest(3))),
        row("example.test/app:latest", None),
    ]);
    let r = env().match_images(&s, &c, NOW0);
    let state = |tag: &str, d: Option<&str>| {
        r.images.iter().find(|i| i.image.image == tag && i.image.digest.as_deref() == d).unwrap().state
    };
    let unknown = |reason| ImageState::Unknown { reason };
    assert_eq!(r.images.len(), 4, "the repeated row is one image");
    assert_eq!(state("example.test/app:latest", None), unknown(UnknownReason::MutableImageTag));
    assert_eq!(state("example.test/app:latest", Some(&old)), ImageState::Compared);
    assert_eq!(state("example.test/app:latest", Some(&new)), ImageState::Compared);
    assert_eq!(state("example.test/app:v1", Some(&digest(3))), unknown(UnknownReason::ImageNotInventoried));
    assert_eq!(r.images_unknown, 2);
    // One tag, two contents: one affected, one not.
    let found: Vec<_> = r.reports.iter().map(|x| (x.image_digest.clone().unwrap(), x.findings.len())).collect();
    assert_eq!(found, vec![(old, 1), (new, 0)]);
    assert_eq!(r.authority, Authority::None);
    let json = serde_json::to_string(&r).unwrap();
    assert!(json.contains(r#""digest":null,"state":"unknown","reason":"mutable_image_tag""#), "{json}");
    assert!(!json.contains("safe") && !json.contains("patched"), "{json}");
}

#[test]
fn test_image_without_advisory_data_is_unknown() {
    let d = digest(1);
    let mut c = ImageCatalog::default();
    c.insert(census(&d, "debian-13", &[("foo", "2.0-1")])).unwrap();
    let s = snapshot(&[row("app", Some(&d))]);
    let state = |now, e: &IntelEngine| e.match_images(&s, &c, now).images[0].state;
    assert_eq!(state(NOW0, &env()), ImageState::Unknown { reason: UnknownReason::ReleaseMismatch });
    assert_eq!(state(NOW0 + 3 * DAY, &env()), ImageState::Unknown { reason: UnknownReason::NoAdvisoryData });
    assert_eq!(state(NOW0, &engine(vec![])), ImageState::Unknown { reason: UnknownReason::NoAdvisoryData });
}

/// The host's own listeners and packages say nothing about a package of the same name in an image.
#[test]
fn test_image_census_is_kept_apart_from_the_host() {
    let inv = census(&digest(1), "debian-12", &[("foo", "2.0-1")]);
    let l = listeners(true, &[("tcp", 22, "wildcard", Some("foo"))]);
    let r = env().match_inventory(&inv, Some(&l), NOW0);
    assert_eq!(r.findings[0].reachability, Reachability::Unknown);
    assert_eq!(r.image_digest, Some(digest(1)));
    let host = inventory("deb", "debian-12", &[("foo", "2.0-1")]);
    let r = env().match_inventory(&host, Some(&l), NOW0);
    assert_eq!((r.image_digest, r.findings[0].reachability), (None, Reachability::Reachable));
    let mut c = ImageCatalog::default();
    assert_eq!(c.insert(host).unwrap_err().code(), "image_digest_required");
}

#[test]
fn test_catalog_bounds_and_conflicts() {
    let mut c = ImageCatalog::default();
    c.insert(census(&digest(0), "debian-12", &[("a", "1"), ("b", "1")])).unwrap();
    c.insert(census(&digest(0), "debian-12", &[("b", "1"), ("a", "1")])).unwrap();
    for other in [census(&digest(0), "debian-12", &[("a", "2"), ("b", "1")]), census(&digest(0), "debian-13", &[("a", "1"), ("b", "1")])] {
        assert_eq!(c.insert(other).unwrap_err().code(), "conflicting_duplicate");
    }
    assert_eq!(c.get(&digest(0)).unwrap().rows.len(), 2);
    for i in 1..MAX_IMAGE_CENSUSES {
        c.insert(census(&digest(i), "debian-12", &[])).unwrap();
    }
    assert_eq!(c.insert(census(&digest(MAX_IMAGE_CENSUSES), "debian-12", &[])).unwrap_err().code(), "too_many_images");
    let mut c = ImageCatalog::default();
    let mut big = census(&digest(0), "debian-12", &[("a", "1")]);
    big.rows = vec![big.rows[0].clone(); MAX_INVENTORY_ROWS];
    c.insert(big).unwrap();
    assert_eq!(c.insert(census(&digest(1), "debian-12", &[("a", "1")])).unwrap_err().code(), "too_many_inventory_rows");
}

#[test]
fn test_references_and_digests() {
    let d = digest(7);
    let ok = |i: &str, f: Option<&str>| ImageRef::parse(i, f).unwrap();
    assert_eq!(ok("example.test:5000/team/app:1.0", None).digest, None);
    assert_eq!(ok(&format!("app@{d}"), Some(&d)), ImageRef { image: "app".into(), digest: Some(d.clone()) });
    // An untagged image shown by its id: the id is not a manifest digest, so it selects nothing.
    assert_eq!(ok(&d, None).digest, None);
    let upper = d.replace('7', "A");
    for (image, field) in [
        ("", None),
        ("app@", None),
        ("app@latest", None),
        ("user:secret@example.test/app", None),
        ("https://example.test/app", None),
        ("app:1 0", None),
        ("app\u{202e}", None),
        ("-app", None),
        (&format!("app@{d}@{d}"), None),
        (&format!("app@{}", digest(8)), Some(d.as_str())),
        ("app", Some("latest")),
        ("app", Some("")),
        ("app", Some(d.trim_start_matches("sha256:"))),
        ("app", Some(&upper)),
        ("app", Some("sha512:00")),
        (&"a".repeat(257), None),
    ] {
        assert_eq!(ImageRef::parse(image, field).unwrap_err().code(), "bad_image", "{image:?} {field:?}");
    }
    assert!(is_image_digest(&d) && !is_image_digest(&d[..d.len() - 1]) && !is_image_digest(&format!("{d}0")));
}

#[test]
fn test_snapshot_document_rules() {
    let good = doc(&[row("app:1", Some(&digest(1)))]);
    assert!(ImageSnapshot::parse(good.as_bytes()).is_ok());
    for (from, to, code) in [
        ("images.v1", "images.v2", "image_schema"),
        ("dev-1", "dev 1", "image_schema"),
        ("\"collected_at\":1000", "\"collected_at\":-1", "image_schema"),
        ("\"image\":\"app:1\"", "\"image\":\"app:1\",\"env\":\"TOKEN=x\"", "invalid_schema"),
        ("sha256:", "sha1:", "bad_image"),
    ] {
        assert_eq!(ImageSnapshot::parse(good.replace(from, to).as_bytes()).unwrap_err().code(), code, "{to}");
    }
    let rows: Vec<String> = (0..=MAX_IMAGES).map(|i| row("app", Some(&digest(i)))).collect();
    assert_eq!(ImageSnapshot::parse(doc(&rows).as_bytes()).unwrap_err().code(), "too_many_images");
    assert_eq!(snapshot(&rows[..MAX_IMAGES]).images.len(), MAX_IMAGES);
    let h = String::from_utf8(header("deb", "debian-12")).unwrap();
    for bad in ["latest", "sha256:00", ""] {
        let h = h.replacen('{', &format!("{{\"image_digest\":\"{bad}\","), 1);
        assert_eq!(CensusBuilder::begin(h.as_bytes()).unwrap_err().code(), "inventory_schema");
    }
}

/// Two images of 4,096 findings each still make one bounded report.
#[test]
fn test_findings_are_capped_across_images() {
    use crate::limits::{MAX_FINDINGS, MAX_RECORDS_PER_PACKAGE};
    let recs: Vec<String> =
        (0..MAX_RECORDS_PER_PACKAGE).map(|i| record(&format!("A{i}"), &[], "foo", "open", None, None)).collect();
    let mut e = engine(vec![admission("adv", FeedSchema::AdvisoryV1)]);
    let adv = set("deb", "debian-12", &recs);
    offer(&mut e, "adv", FeedSchema::AdvisoryV1, &adv, recs.len() as u64, NOW0, NOW0).unwrap();
    let mut c = ImageCatalog::default();
    let versions: Vec<String> = (0..10).map(|i| format!("1.{i}-1")).collect();
    let rows: Vec<(&str, &str)> = versions.iter().map(|v| ("foo", v.as_str())).collect();
    for i in 0..2 {
        c.insert(census(&digest(i), "debian-12", &rows)).unwrap();
    }
    let r = e.match_images(&snapshot(&[row("a", Some(&digest(0))), row("b", Some(&digest(1)))]), &c, NOW0);
    let kept: usize = r.reports.iter().map(|x| x.findings.len()).sum();
    let dropped: u64 = r.reports.iter().map(|x| x.coverage.findings_truncated).sum();
    assert_eq!(kept, MAX_FINDINGS);
    assert_eq!(kept as u64 + dropped, 2 * 10 * MAX_RECORDS_PER_PACKAGE as u64);
}

proptest! {
    #[test]
    fn prop_never_panics(data in proptest::collection::vec(any::<u8>(), 0..1024), text in "\\PC{0,100}") {
        let _ = ImageSnapshot::parse(&data);
        let _ = ImageRef::parse(&text, Some(&text));
    }
}
