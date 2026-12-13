//! Threat briefs end to end: parsing, admission, freshness, last-known-good, matching.

use crate::context::{Authority, Band, Freshness, IntelLookup, NoIntel};
use crate::engine::{FeedState, IntelEngine, OfferOutcome};
use crate::engine_tests::{DAY, NOW0, engine};
use crate::limits::*;
use crate::manifest::fixtures::{admission, manifest, manifest_bytes};
use crate::manifest::{FeedManifest, FeedSchema, IntelConfig};
use crate::store::SnapshotStore;
use crate::threat_brief::*;
use proptest::prelude::*;
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;

const KEV: &str = "official_kev";
const ADVISORY: &str = "official_advisory";
const EARLY: &str = "early_signal_unverified";

/// A record about `examplehttpd` / `http` / web with one CVE.
fn rec(id: &str, class: &str) -> Value {
    json!({"id": id, "class": class, "source": "synthetic-source", "cves": ["CVE-2099-0001"],
           "products": ["examplehttpd"], "services": ["http"], "port_classes": ["web"],
           "summary": "Request parsing flaw in version 2.4.1."})
}

fn with(mut r: Value, key: &str, value: Value) -> Value {
    r[key] = value;
    r
}

fn body(records: &[Value], retrieved_at: i64, expires_at: i64) -> String {
    json!({"schema": THREAT_BRIEF_SCHEMA, "retrieved_at": retrieved_at, "expires_at": expires_at, "records": records})
        .to_string()
}

fn parse(records: &[Value]) -> crate::Result<ThreatBrief> {
    ThreatBrief::parse(body(records, NOW0, NOW0 + DAY).as_bytes(), 1 << 22, 50_000, BriefTrust::Reviewed)
}

fn code(records: &[Value]) -> &'static str {
    parse(records).unwrap_err().code()
}

fn brief_engine(schema: FeedSchema) -> IntelEngine {
    engine(vec![admission("brief", schema)])
}

fn brief_manifest(schema: FeedSchema, text: &str, records: u64, at: i64) -> FeedManifest {
    manifest("brief", schema, text.as_bytes(), records, at)
}

/// Offer a bundle retrieved at `at` that is valid for one day.
fn offer(e: &mut IntelEngine, schema: FeedSchema, records: &[Value], at: i64, now: i64) -> crate::Result<OfferOutcome> {
    let text = body(records, at, at + DAY);
    let m = brief_manifest(schema, &text, records.len() as u64, at);
    e.offer("brief", &manifest_bytes(&m), text.as_bytes(), now)
}

fn loaded(records: &[Value]) -> IntelEngine {
    let mut e = brief_engine(FeedSchema::ThreatBriefV1);
    offer(&mut e, FeedSchema::ThreatBriefV1, records, NOW0, NOW0).unwrap();
    e
}

fn product(name: &str) -> AlertContext {
    AlertContext::default().with_product_family(name).unwrap()
}

fn ids(l: &AdvisoryLookup) -> Vec<&str> {
    l.hits.iter().map(|h| h.record_id.as_str()).collect()
}

// ----- matching and honesty -----

#[test]
fn test_official_kev_and_early_signal_stay_apart() {
    let e = loaded(&[
        rec("EARLY-1", EARLY),
        with(rec("KEV-1", KEV), "severity", json!("critical")),
        rec("ADV-1", ADVISORY),
    ]);
    let l = e.advisories(&product("ExampleHTTPd").with_cve_id("cve-2099-0001").unwrap(), NOW0);
    assert_eq!(ids(&l), ["KEV-1", "ADV-1", "EARLY-1"], "same CVE, never merged, unverified last");
    let [kev, adv, early] = l.hits.as_slice() else { panic!("three hits") };

    assert_eq!((kev.class, kev.unverified, kev.known_exploited), (AdvisoryClass::OfficialKev, false, true));
    assert_eq!(kev.severity, Some(crate::advisory::Severity::Critical));
    assert_eq!((kev.confidence.value(), kev.band), (80, Band::High));
    assert_eq!(kev.basis, [MatchBasis::CveId, MatchBasis::ProductFamily]);
    assert!(!adv.known_exploited, "an advisory says nothing about exploitation");

    assert!(early.unverified && !early.known_exploited);
    assert_eq!((early.severity, early.band), (None, Band::Low));
    assert!(early.untrusted_summary.starts_with("unverified: "));
    assert!(!kev.untrusted_summary.contains("unverified"));

    assert!(!l.stale_snapshot && !l.expired_snapshot && l.omitted == 0);
    assert!(!l.grants_authority() && l.authority == Authority::None);
    assert!(l.hits.iter().all(|h| !h.grants_authority() && h.authority == Authority::None));
    let v: Value = serde_json::from_str(&spud_proto::canonical(&l.to_value().unwrap()).unwrap()).unwrap();
    assert_eq!(v["schema"], ADVISORY_CONTEXT_SCHEMA);
    assert_eq!(v["authority"], "none");
    assert_eq!(v["hits"][2]["class"], EARLY);
    assert_eq!(v["hits"][2]["unverified"], true);
    assert_eq!(v["hits"][2]["severity"], Value::Null);
}

#[test]
fn test_early_signal_may_not_claim_severity_or_official_standing() {
    assert_eq!(code(&[with(rec("E", EARLY), "severity", json!("low"))]), "unverified_claim");
    // Exploitation is not a field a bundle can set at all.
    assert_eq!(code(&[with(rec("E", EARLY), "known_exploited", json!(true))]), "invalid_schema");

    // A feed admitted for early signals cannot promote itself, and the manifest cannot either.
    let early = FeedSchema::EarlySignalV1;
    for class in [KEV, ADVISORY] {
        let mut e = brief_engine(early);
        assert_eq!(offer(&mut e, early, &[rec("X", class)], NOW0, NOW0).unwrap_err().code(), "unverified_claim");
        let err = offer(&mut e, FeedSchema::ThreatBriefV1, &[rec("X", class)], NOW0, NOW0).unwrap_err();
        assert_eq!(err.code(), "feed_schema_mismatch");
        assert!(e.advisories(&product("examplehttpd"), NOW0).hits.is_empty());
    }
    let mut e = brief_engine(early);
    offer(&mut e, early, &[rec("X", EARLY)], NOW0, NOW0).unwrap();
    assert_eq!(ids(&e.advisories(&product("examplehttpd"), NOW0)), ["X"]);
}

#[test]
fn test_each_key_matches_exactly_and_weak_matches_stay_low() {
    let e = loaded(&[rec("A", ADVISORY)]);
    let of = |a: AlertContext| e.advisories(&a, NOW0).hits.into_iter().next();
    let none = AlertContext::default;
    let cve = of(none().with_cve_id("CVE-2099-0001").unwrap()).unwrap();
    let prod = of(product("examplehttpd")).unwrap();
    let svc = of(none().with_service_name("HTTP").unwrap()).unwrap();
    let port = of(none().with_port_class(PortClass::from_port(8443).unwrap())).unwrap();
    assert!(cve.confidence > prod.confidence && prod.confidence > svc.confidence && svc.confidence > port.confidence);
    assert_eq!(port.band, Band::Low);
    // Exact families only: no prefix, substring or near match, and an empty alert matches nothing.
    for miss in ["example", "httpd", "examplehttpd2"] {
        assert!(of(product(miss)).is_none(), "{miss}");
    }
    assert!(of(none().with_cve_id("CVE-2099-00010").unwrap()).is_none());
    assert!(of(none().with_port_class(PortClass::Mail)).is_none());
    assert!(of(none()).is_none());
    assert_eq!(PortClass::from_port(40_000), None);
    // Same spelling rules on both sides.
    let e = loaded(&[with(rec("A", ADVISORY), "products", json!(["Example_Server"]))]);
    assert_eq!(e.advisories(&product("example-server"), NOW0).hits.len(), 1);
}

#[test]
fn family_keys_are_bounded_and_are_not_patterns_or_structured_product_names() {
    let key = "D".repeat(MAX_TOKEN_BYTES);
    let mut r = rec("A", ADVISORY);
    r["products"] = json!([key.to_lowercase()]);
    let e = loaded(&[r]);
    assert_eq!(e.advisories(&product(&key), NOW0).hits.len(), 1);
    for name in [&format!("{key}d"), &"x".repeat(MAX_BRIEF_BYTES), "cpe:2.3:a:example:app", "app*", "app.v1"] {
        assert!(AlertContext::default().with_product_family(name).is_err());
        assert!(AlertContext::default().with_service_name(name).is_err());
    }
}

#[test]
fn test_alert_context_is_validated_and_never_echoed() {
    for bad in ["", "a b", "host.example", "192.0.2.1", "2001:db8::1", "a/b", "-x", "123", "caf\u{e9}", &"a".repeat(65)]
    {
        assert_eq!(AlertContext::default().with_product_family(bad).unwrap_err().code(), "bad_observation", "{bad}");
        assert!(AlertContext::default().with_service_name(bad).is_err(), "{bad}");
    }
    assert!(AlertContext::default().with_cve_id("CVE-1").is_err());
    // A key that did not match leaves no trace in what a consumer may forward.
    let e = loaded(&[rec("A", ADVISORY)]);
    let l = e.advisories(&product("examplehttpd").with_service_name("private-local-name").unwrap(), NOW0);
    assert_eq!(l.hits.len(), 1);
    assert!(!spud_proto::canonical(&l.to_value().unwrap()).unwrap().contains("private-local-name"));
}

#[test]
fn test_hits_are_capped_deterministic_and_official_survives_a_flood() {
    let mut records: Vec<Value> = (0..40).map(|i| rec(&format!("E{i:02}"), EARLY)).collect();
    // The official record matches only by port class; every early signal matches by exact CVE.
    let mut official = rec("Z-OFFICIAL", ADVISORY);
    official["cves"] = json!([]);
    official["products"] = json!([]);
    official["services"] = json!([]);
    records.push(official);
    let alert = AlertContext::default().with_cve_id("CVE-2099-0001").unwrap().with_port_class(PortClass::Web);
    let first = loaded(&records).advisories(&alert, NOW0);
    assert_eq!((first.hits.len(), first.omitted), (MAX_ADVISORY_HITS, 33));
    assert_eq!(ids(&first), ["Z-OFFICIAL", "E00", "E01", "E02", "E03", "E04", "E05", "E06"]);
    assert!(first.hits.iter().skip(1).all(|h| h.unverified && h.severity.is_none()));
    // Input order does not change the answer (the body digest is the only difference).
    records.reverse();
    let second = loaded(&records).advisories(&alert, NOW0);
    assert_eq!(ids(&first), ids(&second));
    assert_eq!(loaded(&records).advisories(&alert, NOW0), second);
}

#[test]
fn test_two_feeds_are_matched_together() {
    let mut e =
        engine(vec![admission("brief", FeedSchema::EarlySignalV1), admission("vendor", FeedSchema::ThreatBriefV1)]);
    offer(&mut e, FeedSchema::EarlySignalV1, &[rec("SAME", EARLY)], NOW0, NOW0).unwrap();
    let text = body(&[rec("SAME", ADVISORY)], NOW0, NOW0 + DAY);
    let m = manifest("vendor", FeedSchema::ThreatBriefV1, text.as_bytes(), 1, NOW0);
    e.offer("vendor", &manifest_bytes(&m), text.as_bytes(), NOW0).unwrap();
    let l = e.advisories(&product("examplehttpd"), NOW0);
    let got: Vec<_> = l.hits.iter().map(|h| (h.feed.feed_id.as_str(), h.unverified)).collect();
    assert_eq!(got, [("vendor", false), ("brief", true)]);
    assert_eq!(l.snapshots.len(), 2);
}

// ----- off by default, missing -----

#[test]
fn test_disabled_missing_and_no_intel_say_so() {
    let cfg = IntelConfig { enabled: false, feeds: vec![admission("brief", FeedSchema::ThreatBriefV1)] };
    let mut e = IntelEngine::new(&cfg).unwrap();
    let err = offer(&mut e, FeedSchema::ThreatBriefV1, &[rec("A", KEV)], NOW0, NOW0).unwrap_err();
    assert_eq!(err.code(), "intel_disabled");
    assert_eq!(e.advisories(&product("examplehttpd"), NOW0), AdvisoryLookup::default());
    assert_eq!(NoIntel.advisories(&product("examplehttpd"), NOW0), AdvisoryLookup::default());

    let l = brief_engine(FeedSchema::ThreatBriefV1).advisories(&product("examplehttpd"), NOW0);
    assert!(l.hits.is_empty());
    assert_eq!(l.snapshots.len(), 1);
    assert_eq!(
        (l.snapshots[0].state, l.snapshots[0].expires_at),
        (FeedState::Missing, None),
        "configured but empty is visible"
    );
}

// ----- freshness and last-known-good -----

#[test]
fn test_past_expiry_hits_are_stale_then_stop() {
    let e = loaded(&[rec("A", KEV)]);
    let alert = AlertContext::default().with_cve_id("CVE-2099-0001").unwrap();
    let at = |t| e.advisories(&alert, t);

    let l = at(NOW0 + DAY);
    assert!(!l.stale_snapshot && !l.hits[0].stale);

    let l = at(NOW0 + DAY + 1);
    assert!(l.stale_snapshot && !l.expired_snapshot);
    assert_eq!((l.hits[0].stale, l.hits[0].freshness), (true, Freshness::Stale));
    assert_eq!((l.hits[0].confidence.value(), l.hits[0].band), (30, Band::Low), "80 when fresh");
    assert_eq!(l.hits[0].expires_at, NOW0 + DAY);

    let l = at(NOW0 + 2 * DAY + 1);
    assert!(l.hits.is_empty(), "expired intelligence is never matched");
    assert!(l.stale_snapshot && l.expired_snapshot);
    assert_eq!(l.snapshots[0].state, FeedState::Expired);
    assert_eq!(e.status(NOW0 + 2 * DAY + 1)[0].state, FeedState::Expired);
}

/// The body's own expiry can be shorter than the manifest's maximum age; the worse one holds.
#[test]
fn test_shorter_body_expiry_wins_everywhere() {
    let mut e = brief_engine(FeedSchema::ThreatBriefV1);
    let text = body(&[rec("A", KEV)], NOW0, NOW0 + 3_600);
    let m = brief_manifest(FeedSchema::ThreatBriefV1, &text, 1, NOW0);
    e.offer("brief", &manifest_bytes(&m), text.as_bytes(), NOW0).unwrap();
    assert_eq!(e.status(NOW0 + 3_601)[0].state, FeedState::Stale);
    assert!(e.advisories(&product("examplehttpd"), NOW0 + 3_601).hits[0].stale);
    assert_eq!(e.status(NOW0 + 7_201)[0].state, FeedState::Expired);
    assert!(e.advisories(&product("examplehttpd"), NOW0 + 7_201).hits.is_empty());
}

#[test]
fn test_bad_bundles_are_refused_whole_and_last_known_good_is_flagged() {
    let tb = FeedSchema::ThreatBriefV1;
    let good = [rec("GOOD", KEV)];
    let now = NOW0 + 100;
    type Edit = fn(&mut String, &mut FeedManifest);
    let cases: [(&str, i64, Edit); 10] = [
        ("digest_mismatch", now, |t, _| *t = t.replace("CVE-2099-0001", "CVE-2099-0002")),
        ("size_mismatch", now, |t, _| t.push(' ')),
        ("timestamp_rollback", NOW0 - 10, |_, _| {}),
        ("timestamp_future", now + 301, |_, _| {}),
        ("record_count_mismatch", now, |_, m| m.records = 2),
        ("terms_changed", now, |_, m| m.terms_revision = "rev2".into()),
        // The body says it was retrieved later than its manifest admits.
        ("timestamp_inconsistent", now, |_, m| m.provenance.retrieved_at -= 1),
        // The body grants itself longer than the manifest allows.
        ("bad_expiry", now, |_, m| m.max_age_secs = 3_600),
        ("json_budget", now, |_, m| m.max_records = 1),
        ("invalid_json", now, |t, m| {
            t.truncate(t.len() - 1);
            *m = brief_manifest(FeedSchema::ThreatBriefV1, t, 1, m.published_at);
        }),
    ];
    for (want, at, edit) in cases {
        let mut e = loaded(&good);
        assert!(!e.advisories(&product("examplehttpd"), now).hits[0].stale);
        // `json_budget` needs more records than the parser's smallest budget of 64.
        let n = if want == "json_budget" { 65 } else { 1 };
        let records: Vec<Value> = (0..n).map(|i| rec(&format!("NEW{i}"), KEV)).collect();
        let mut text = body(&records, at, at + DAY);
        let mut m = brief_manifest(tb, &text, 1, at);
        edit(&mut text, &mut m);
        let err = e.offer("brief", &manifest_bytes(&m), text.as_bytes(), now).unwrap_err();
        assert_eq!(err.code(), want);

        let l = e.advisories(&product("examplehttpd"), now);
        assert_eq!(ids(&l), ["GOOD"], "{want}: last known good is kept");
        assert!(l.hits[0].stale && l.stale_snapshot && l.snapshots[0].last_known_good, "{want}: and flagged");
        assert_eq!(l.hits[0].freshness, Freshness::Fresh, "{want}: its age is reported as it is");
        assert!(l.hits[0].confidence.value() <= 30);
        // A good refresh clears the flag.
        offer(&mut e, tb, &[rec("NEWER", KEV)], now + 1, now + 1).unwrap();
        let l = e.advisories(&product("examplehttpd"), now + 1);
        assert_eq!(ids(&l), ["NEWER"]);
        assert!(!l.stale_snapshot && !l.snapshots[0].last_known_good);
    }
}

#[test]
fn test_expired_or_future_bundle_is_refused_on_an_empty_engine() {
    let tb = FeedSchema::ThreatBriefV1;
    let mut e = brief_engine(tb);
    assert_eq!(offer(&mut e, tb, &[rec("A", KEV)], NOW0 - DAY - 1, NOW0).unwrap_err().code(), "stale_feed");
    assert_eq!(offer(&mut e, tb, &[rec("A", KEV)], NOW0 + 301, NOW0).unwrap_err().code(), "timestamp_future");
    // Manifest still fresh, body already past its own expiry.
    let text = body(&[rec("A", KEV)], NOW0, NOW0 + 60);
    let m = brief_manifest(tb, &text, 1, NOW0);
    assert_eq!(e.offer("brief", &manifest_bytes(&m), text.as_bytes(), NOW0 + 61).unwrap_err().code(), "stale_feed");
    let l = e.advisories(&product("examplehttpd"), NOW0);
    assert!(l.hits.is_empty());
    assert_eq!(
        (l.snapshots[0].state, l.snapshots[0].last_known_good),
        (FeedState::Missing, false),
        "nothing to fall back to"
    );
}

#[test]
fn test_operator_rollback_and_reoffer_set_and_clear_the_flag() {
    let tb = FeedSchema::ThreatBriefV1;
    let mut e = loaded(&[rec("OLD", KEV)]);
    offer(&mut e, tb, &[rec("NEW", KEV)], NOW0 + 1, NOW0 + 1).unwrap();
    e.select_previous("brief").unwrap();
    let l = e.advisories(&product("examplehttpd"), NOW0 + 2);
    assert_eq!(ids(&l), ["OLD"]);
    assert!(l.hits[0].stale && l.snapshots[0].last_known_good);
    assert_eq!(offer(&mut e, tb, &[rec("OLD", KEV)], NOW0, NOW0 + 2).unwrap(), OfferOutcome::Unchanged);
    assert!(!e.advisories(&product("examplehttpd"), NOW0 + 2).stale_snapshot);
}

/// After a restart: an old bundle is kept but flagged, and a damaged current falls back, flagged.
#[test]
fn test_restart_restores_last_known_good_honestly() {
    let tb = FeedSchema::ThreatBriefV1;
    let tmp = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    let mut e = brief_engine(tb);
    for (id, at) in [("ONE", NOW0), ("TWO", NOW0 + 10)] {
        let text = body(&[rec(id, KEV)], at, at + DAY);
        let m = brief_manifest(tb, &text, 1, at);
        store.offer_and_persist(&mut e, "brief", &manifest_bytes(&m), text.as_bytes(), at).unwrap();
    }
    let restarted = |now| {
        let mut e = brief_engine(tb);
        store.restore_all(&mut e, now);
        e.advisories(&product("examplehttpd"), now)
    };
    let l = restarted(NOW0 + 20);
    assert_eq!((ids(&l), l.stale_snapshot), (vec!["TWO"], false));
    let l = restarted(NOW0 + 10 + DAY + 1);
    assert_eq!((ids(&l), l.stale_snapshot, l.expired_snapshot), (vec!["TWO"], true, false));
    let l = restarted(NOW0 + 10 + 2 * DAY + 1);
    assert_eq!((l.hits.len(), l.stale_snapshot, l.expired_snapshot), (0, true, true));

    // Tampered, then missing altogether: both fall back to ONE and both say so.
    let data = tmp.path().join("store/brief/gen-0000000002.data");
    let text = std::fs::read_to_string(&data).unwrap().replace("TWO", "BAD");
    std::fs::write(&data, text).unwrap();
    for _ in 0..2 {
        let l = restarted(NOW0 + 20);
        assert_eq!(ids(&l), ["ONE"]);
        assert!(l.hits[0].stale && l.snapshots[0].last_known_good);
        let _ = std::fs::remove_file(&data);
    }
}

// ----- untrusted bodies -----

#[test]
fn test_hostile_summary_text_is_refused() {
    for bad in [
        "",
        "   ",
        "See https://example.invalid/x",
        "see hxxp://example",
        "www.example.invalid",
        "evil.example",
        "mailto:someone",
        "javascript:alert",
        "contact a@example",
        "[link](x)",
        "<script>x</script>",
        "a &amp; b",
        "$(reboot)",
        "`reboot`",
        "a; reboot",
        "a | sh",
        "a && b",
        "a > b",
        "x=1",
        "rm -rf everything",
        "run (--force)",
        "fetch payload.sh now",
        "C:\\temp",
        "etc/passwd",
        "..\\x",
        "%TEMP%",
        "{{template}}",
        "#!bin",
        "say \"hi\"",
        "listens on 192.0.2.7",
        "host 192.0.2.7.",
        "host:8080",
        "2001:db8::1",
        "~root",
        "a\u{202e}b",
        "a\u{061c}b",
        "a\u{200b}b",
        "caf\u{e9}",
        "a\nb",
        "a\tb",
        "a\u{1b}[31m",
        "a\u{0}b",
        "a\u{7f}b",
    ] {
        assert_eq!(code(&[with(rec("A", ADVISORY), "summary", json!(bad))]), "unsafe_summary", "{bad:?}");
    }
    for ok in [
        "Flaw in version 2.4.1, fixed in 10.0.19041.1.",
        "Vendor's note: high impact (remote) - update soon.",
        "Build 1.2+3_a",
    ] {
        assert!(parse(&[with(rec("A", ADVISORY), "summary", json!(ok))]).is_ok(), "{ok}");
    }
    assert!(parse(&[with(rec("A", ADVISORY), "summary", json!("a".repeat(MAX_SUMMARY_BYTES)))]).is_ok());
    assert_eq!(code(&[with(rec("A", ADVISORY), "summary", json!("a".repeat(MAX_SUMMARY_BYTES + 1)))]), "json_budget");
    // One bad record refuses the good ones with it.
    assert_eq!(code(&[rec("A", KEV), with(rec("B", KEV), "summary", json!("a; b"))]), "unsafe_summary");
}

#[test]
fn test_hostile_or_malformed_fields_are_refused() {
    for (key, value, want) in [
        ("id", json!(""), "bad_entry"),
        ("id", json!("evil.example"), "bad_entry"),
        ("id", json!("a\u{202e}b"), "bad_entry"),
        ("id", json!("a".repeat(65)), "bad_entry"),
        ("source", json!("https://example.invalid"), "bad_entry"),
        ("source", json!("a b"), "bad_entry"),
        ("products", json!(["evil.example"]), "bad_entry"),
        ("products", json!(["192.0.2.1"]), "bad_entry"),
        ("products", json!(["a;b"]), "bad_entry"),
        ("services", json!([""]), "bad_entry"),
        ("products", json!(vec!["x"; MAX_BRIEF_KEYS + 1]), "bad_entry"),
        ("services", json!(vec!["x"; MAX_BRIEF_KEYS + 1]), "bad_entry"),
        ("port_classes", json!(vec!["web"; MAX_BRIEF_KEYS + 1]), "bad_entry"),
        ("cves", json!(vec!["CVE-2099-0001"; MAX_CVES_PER_RECORD + 1]), "bad_entry"),
        ("cves", json!(["CVE-1"]), "bad_cve_id"),
        ("cves", json!([]), "bad_entry"), // a KEV entry without a CVE
        ("class", json!("confirmed"), "invalid_schema"),
        ("severity", json!("apocalyptic"), "invalid_schema"),
        ("port_classes", json!(["all"]), "invalid_schema"),
        ("rule", json!("alert tcp any any"), "invalid_schema"),
        ("url", json!("x"), "invalid_schema"),
    ] {
        assert_eq!(code(&[with(rec("A", KEV), key, value.clone())]), want, "{key} {value}");
    }
    let mut empty = rec("A", ADVISORY);
    for key in ["cves", "products", "services", "port_classes"] {
        empty[key] = json!([]);
    }
    assert_eq!(code(&[empty]), "bad_entry", "nothing to match");
}

#[test]
fn test_document_shape_size_and_count_are_bounded() {
    let p = |s: &str| ThreatBrief::parse(s.as_bytes(), 1 << 22, 50_000, BriefTrust::Reviewed);
    let good = body(&[rec("A", KEV)], NOW0, NOW0 + DAY);
    assert!(p(&good).is_ok());
    let err = |s: &str| p(s).unwrap_err().code();
    assert_eq!(err(&good.replace("brief.v1", "brief.v2")), "threat_brief_schema");
    assert_eq!(err(&good.replacen('{', "{\"script\":\"x\",", 1)), "invalid_schema");
    assert_eq!(err(&good.replacen('{', "{\"expires_at\":1,", 1)), "duplicate_json_key");
    assert_eq!(err(&body(&[], NOW0, NOW0)), "bad_expiry");
    assert_eq!(err(&body(&[], -1, NOW0)), "bad_expiry");
    assert!(p(&good.replace(&NOW0.to_string(), "1.5")).is_err());
    for cut in [0, 1, good.len() / 2, good.len() - 1] {
        assert!(p(good.get(..cut).unwrap()).is_err());
    }
    // Size is the crate's cap even when a manifest asks for more.
    assert_eq!(err(&format!("{good}{}", " ".repeat(MAX_BRIEF_BYTES))), "json_too_large");
    // So is the record count.
    let many = |n: usize| -> Vec<Value> { (0..n).map(|i| rec(&format!("A{i}"), KEV)).collect() };
    assert_eq!(parse(&many(MAX_BRIEF_RECORDS)).unwrap().records, MAX_BRIEF_RECORDS as u64);
    assert_eq!(code(&many(MAX_BRIEF_RECORDS + 1)), "json_budget");
    let text = body(&many(5), NOW0, NOW0 + DAY);
    let e = ThreatBrief::parse(text.as_bytes(), 1 << 20, 4, BriefTrust::Reviewed).unwrap_err();
    assert_eq!(e.code(), "too_many_records");
    // Repeats are counted; contradictions are refused.
    let b = parse(&[rec("A", KEV), rec("A", KEV)]).unwrap();
    assert_eq!((b.records, b.duplicates), (2, 1));
    assert_eq!(code(&[rec("A", KEV), rec("A", ADVISORY)]), "conflicting_duplicate");
}

proptest! {
    #[test]
    fn prop_parse_never_panics(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = ThreatBrief::parse(&data, 1 << 20, 100, BriefTrust::Reviewed);
    }

    /// Whatever summary is accepted is bounded ASCII with no link, markup or shell syntax in it.
    #[test]
    fn prop_accepted_summaries_are_inert(s in "[ -~]{1,60}") {
        if parse(&[with(rec("A", ADVISORY), "summary", json!(s.clone()))]).is_ok() {
            prop_assert!(!s.chars().any(|c| "/\\$`|&;<>{}[]\"*~!#@=^?%".contains(c)), "{}", s);
        }
    }
}
