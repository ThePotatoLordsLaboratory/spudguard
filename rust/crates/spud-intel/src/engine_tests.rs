//! Engine behaviour: admission, last-known-good, freshness, lookups.

use crate::context::{AddrRole, Band, Exception, Freshness, IntelLookup, Observation};
use crate::engine::{FeedState, IntelEngine, OfferOutcome};
use crate::kev::fixtures::catalog;
use crate::manifest::fixtures::{admission, manifest, manifest_bytes};
use crate::manifest::{FeedAdmission, FeedSchema, IntelConfig};
use crate::text::parse_date;

pub(crate) const NOW0: i64 = 1_793_000_000; // 2026-10-26
pub(crate) const DAY: i64 = 86_400;

pub(crate) fn engine(feeds: Vec<FeedAdmission>) -> IntelEngine {
    IntelEngine::new(&IntelConfig { enabled: true, feeds }).unwrap()
}

pub(crate) fn offer(
    e: &mut IntelEngine,
    id: &str,
    schema: FeedSchema,
    body: &str,
    records: u64,
    published_at: i64,
    now: i64,
) -> crate::Result<OfferOutcome> {
    let m = manifest(id, schema, body.as_bytes(), records, published_at);
    e.offer(id, &manifest_bytes(&m), body.as_bytes(), now)
}

fn obs(addr: &str, t: i64) -> Observation {
    Observation::new(AddrRole::Destination, addr.parse().unwrap(), t, t, "flow", None).unwrap()
}

pub(crate) const LIST: &str = "8.8.4.0/24 ; ref-a\n9.9.9.9 ; ref-b ; 2026-10-27\n2606:4700::/32 ; v6\n";

fn ip_engine() -> IntelEngine {
    let mut e = engine(vec![admission("ips", FeedSchema::IpListV1)]);
    assert!(matches!(offer(&mut e, "ips", FeedSchema::IpListV1, LIST, 3, NOW0, NOW0), Ok(OfferOutcome::Installed { generation: 1, records: 3 })));
    e
}

/// BN-09: off by default.
#[test]
fn test_disabled_engine_refuses_and_matches_nothing() {
    let mut e = IntelEngine::new(&IntelConfig { enabled: false, feeds: vec![admission("ips", FeedSchema::IpListV1)] }).unwrap();
    assert!(!e.is_enabled());
    let err = offer(&mut e, "ips", FeedSchema::IpListV1, LIST, 3, NOW0, NOW0).unwrap_err();
    assert_eq!(err.code(), "intel_disabled");
    assert!(e.match_ip(&obs("8.8.4.4", NOW0), NOW0).is_empty());
    assert!(e.status(NOW0).iter().all(|s| s.state == FeedState::Missing));
    let default = IntelEngine::new(&IntelConfig::default()).unwrap();
    assert!(!default.is_enabled() && default.status(NOW0).is_empty());
}

#[test]
fn test_match_carries_feed_hash_entry_scope_times_and_tuple() {
    let e = ip_engine();
    let o = Observation::new(
        AddrRole::Source,
        "8.8.4.77".parse().unwrap(),
        NOW0 - 50,
        NOW0 - 10,
        "zeek-conn",
        Some(crate::context::FlowTuple { protocol: 6, src_port: Some(443), dst_port: Some(51_000) }),
    )
    .unwrap();
    let m = e.match_ip(&o, NOW0);
    assert_eq!(m.len(), 1);
    let m = &m[0];
    assert_eq!(m.feed.feed_id, "ips");
    assert_eq!(m.feed.sha256.len(), 64);
    assert_eq!((m.entry_id.as_str(), m.network.as_str(), m.prefix_len), ("ref-a", "8.8.4.0/24", 24));
    assert_eq!((m.observed.first_seen, m.observed.last_seen), (NOW0 - 50, NOW0 - 10));
    assert_eq!(m.observed.source, "zeek-conn");
    assert_eq!(m.freshness, Freshness::Fresh);
    assert_eq!(m.band, Band::High);
    assert!(!m.grants_authority());
    let v = m.to_value().unwrap();
    assert_eq!(v.get("schema").and_then(|s| s.as_str()), Some("spudguard.intel.match.v1"));
    assert_eq!(v.get("authority").and_then(|s| s.as_str()), Some("none"));
    assert_eq!(v.get("confidence").and_then(|s| s.as_u64()), Some(70));
}

#[test]
fn test_ipv6_and_mapped_lookup() {
    let e = ip_engine();
    assert_eq!(e.match_ip(&obs("2606:4700:1::5", NOW0), NOW0).len(), 1);
    assert!(e.match_ip(&obs("2606:4701::1", NOW0), NOW0).is_empty());
    assert_eq!(e.match_ip(&obs("::ffff:8.8.4.4", NOW0), NOW0).len(), 1);
    // IPv6 /32 is broad: lower confidence than the IPv4 /24.
    let v6 = &e.match_ip(&obs("2606:4700:1::5", NOW0), NOW0)[0];
    assert!(v6.confidence.value() < 70, "{:?}", v6.confidence);
}

/// BN-09 acceptance: expired / withdrawn / reassigned IOC.
#[test]
fn test_entry_expiry_withdrawal_and_reassignment() {
    let mut e = ip_engine();
    let exp = parse_date("2026-10-27").unwrap();
    assert_eq!(e.match_ip(&obs("9.9.9.9", NOW0), exp - 1).len(), 1);
    assert!(e.match_ip(&obs("9.9.9.9", NOW0), exp).is_empty(), "expired entry never matches");
    // A newer generation that drops the entry withdraws it.
    offer(&mut e, "ips", FeedSchema::IpListV1, "8.8.4.0/24 ; ref-a\n", 1, NOW0 + 10, NOW0 + 10).unwrap();
    assert!(e.match_ip(&obs("9.9.9.9", NOW0), NOW0 + 10).is_empty());
    assert_eq!(e.match_ip(&obs("8.8.4.4", NOW0), NOW0 + 10).len(), 1);
    // The same address reassigned to a different reference is reported under the new reference only.
    offer(&mut e, "ips", FeedSchema::IpListV1, "8.8.4.0/24 ; ref-z\n", 1, NOW0 + 20, NOW0 + 20).unwrap();
    assert_eq!(e.match_ip(&obs("8.8.4.4", NOW0), NOW0 + 20)[0].entry_id, "ref-z");
}

/// BN-09: stale or bad feed keeps last good and is reported.
#[test]
fn test_stale_candidate_is_refused_and_reported() {
    let mut e = engine(vec![admission("ips", FeedSchema::IpListV1)]);
    let old = NOW0 - 2 * DAY;
    // No last-good yet: a stale first candidate is not installed, and the feed reports why.
    let err = offer(&mut e, "ips", FeedSchema::IpListV1, "1.1.1.1\n", 1, old, NOW0).unwrap_err();
    assert_eq!(err.code(), "stale_feed");
    let st = &e.status(NOW0)[0];
    assert_eq!((st.state, st.generation, st.rejections_total), (FeedState::Missing, None, 1));
    assert_eq!(st.last_rejection.as_ref().map(|r| r.code.as_str()), Some("stale_feed"));
    // With a last-good installed, a stale (and older) candidate leaves it serving.
    offer(&mut e, "ips", FeedSchema::IpListV1, LIST, 3, NOW0, NOW0).unwrap();
    assert!(offer(&mut e, "ips", FeedSchema::IpListV1, "1.1.1.1\n", 1, old, NOW0).is_err());
    let st = &e.status(NOW0)[0];
    assert_eq!((st.state, st.generation, st.rejections_total), (FeedState::Fresh, Some(1), 2));
    assert_eq!(e.match_ip(&obs("8.8.4.4", NOW0), NOW0).len(), 1, "last good still serves");
    assert!(e.match_ip(&obs("1.1.1.1", NOW0), NOW0).is_empty());
}

#[test]
fn test_installed_snapshot_ages_to_stale_then_expired_without_silent_trust() {
    let e = ip_engine();
    let stale_at = NOW0 + DAY + 1;
    let st = &e.status(stale_at)[0];
    assert_eq!(st.state, FeedState::Stale);
    let m = &e.match_ip(&obs("8.8.4.4", NOW0), stale_at)[0];
    assert_eq!(m.freshness, Freshness::Stale);
    assert!(m.confidence.value() <= 30 && m.band == Band::Low);
    let expired_at = NOW0 + 2 * DAY + 1;
    assert_eq!(e.status(expired_at)[0].state, FeedState::Expired);
    assert!(e.match_ip(&obs("8.8.4.4", NOW0), expired_at).is_empty(), "expired feed never matches");
    assert!(e.current("ips").is_some(), "but the generation is retained for provenance");
}

#[test]
fn test_candidate_refusals_keep_last_good() {
    let mut e = ip_engine();
    let good = "8.8.4.0/24 ; ref-a\n";
    let m = manifest("ips", FeedSchema::IpListV1, good.as_bytes(), 1, NOW0 + 5);

    // Digest mismatch.
    let mut bad = m.clone();
    bad.sha256 = "0".repeat(64);
    assert_eq!(e.offer("ips", &manifest_bytes(&bad), good.as_bytes(), NOW0 + 5).unwrap_err().code(), "digest_mismatch");
    // Declared size mismatch.
    let mut bad = m.clone();
    bad.bytes += 1;
    assert_eq!(e.offer("ips", &manifest_bytes(&bad), good.as_bytes(), NOW0 + 5).unwrap_err().code(), "size_mismatch");
    // Body larger than the manifest's own cap (huge body).
    let mut bad = m.clone();
    bad.max_bytes = 4;
    bad.bytes = 4;
    assert_eq!(e.offer("ips", &manifest_bytes(&bad), good.as_bytes(), NOW0 + 5).unwrap_err().code(), "body_too_large");
    // Terms changed / unknown terms.
    let mut bad = m.clone();
    bad.terms_revision = "rev2".into();
    assert_eq!(e.offer("ips", &manifest_bytes(&bad), good.as_bytes(), NOW0 + 5).unwrap_err().code(), "terms_changed");
    let mut bad = m.clone();
    bad.licence = "Proprietary".into();
    assert_eq!(e.offer("ips", &manifest_bytes(&bad), good.as_bytes(), NOW0 + 5).unwrap_err().code(), "terms_changed");
    // Record count disagrees with the manifest.
    let bad = manifest("ips", FeedSchema::IpListV1, good.as_bytes(), 2, NOW0 + 5);
    assert_eq!(e.offer("ips", &manifest_bytes(&bad), good.as_bytes(), NOW0 + 5).unwrap_err().code(), "record_count_mismatch");
    // Malformed / truncated body (digest and size are consistent, content is not).
    let trunc = "8.8.4.0/24 ; ref-a\n9.9.9";
    let bad = manifest("ips", FeedSchema::IpListV1, trunc.as_bytes(), 2, NOW0 + 5);
    assert_eq!(e.offer("ips", &manifest_bytes(&bad), trunc.as_bytes(), NOW0 + 5).unwrap_err().code(), "truncated_feed");
    let junk = "not an ip\n";
    let bad = manifest("ips", FeedSchema::IpListV1, junk.as_bytes(), 1, NOW0 + 5);
    assert_eq!(e.offer("ips", &manifest_bytes(&bad), junk.as_bytes(), NOW0 + 5).unwrap_err().code(), "bad_address");
    // Unknown feed id, mismatched manifest id, garbage manifest.
    assert_eq!(e.offer("nope", &manifest_bytes(&m), good.as_bytes(), NOW0).unwrap_err().code(), "unknown_feed");
    let other = manifest("other", FeedSchema::IpListV1, good.as_bytes(), 1, NOW0 + 5);
    assert_eq!(e.offer("ips", &manifest_bytes(&other), good.as_bytes(), NOW0 + 5).unwrap_err().code(), "feed_id_mismatch");
    assert!(e.offer("ips", b"{not json", good.as_bytes(), NOW0).is_err());

    let st = &e.status(NOW0 + 5)[0];
    assert_eq!((st.generation, st.state), (Some(1), FeedState::Fresh), "nothing replaced the last good snapshot");
    assert_eq!(st.rejections_total, 10);
    assert_eq!(e.match_ip(&obs("9.9.9.9", NOW0), NOW0).len(), 1);
}

/// BN-09 acceptance: timestamp rollback.
#[test]
fn test_timestamp_rollback_replay_and_future_are_refused() {
    let mut e = ip_engine();
    let r = offer(&mut e, "ips", FeedSchema::IpListV1, "1.1.1.1\n", 1, NOW0 - 100, NOW0).unwrap_err();
    assert_eq!(r.code(), "timestamp_rollback");
    let r = offer(&mut e, "ips", FeedSchema::IpListV1, "1.1.1.1\n", 1, NOW0, NOW0).unwrap_err();
    assert_eq!(r.code(), "timestamp_rollback", "same time, different body");
    let r = offer(&mut e, "ips", FeedSchema::IpListV1, "1.1.1.1\n", 1, NOW0 + 10_000, NOW0).unwrap_err();
    assert_eq!(r.code(), "timestamp_future");
    assert_eq!(offer(&mut e, "ips", FeedSchema::IpListV1, LIST, 3, NOW0, NOW0).unwrap(), OfferOutcome::Unchanged);
    assert_eq!(e.status(NOW0)[0].generation, Some(1));
}

#[test]
fn test_new_generation_keeps_previous_for_rollback() {
    let mut e = ip_engine();
    let out = offer(&mut e, "ips", FeedSchema::IpListV1, "1.1.1.1 ; one\n", 1, NOW0 + 1, NOW0 + 1).unwrap();
    assert_eq!(out, OfferOutcome::Installed { generation: 2, records: 1 });
    let st = &e.status(NOW0 + 1)[0];
    assert!(st.has_previous);
    assert!(e.match_ip(&obs("8.8.4.4", NOW0), NOW0 + 1).is_empty());
    assert_eq!(e.select_previous("ips").unwrap(), 1);
    assert_eq!(e.match_ip(&obs("8.8.4.4", NOW0), NOW0 + 1).len(), 1, "previous verified snapshot selected");
    assert_eq!(e.select_previous("ips").unwrap_err().code(), "no_previous_generation");
    assert_eq!(e.select_previous("nope").unwrap_err().code(), "unknown_feed");
}

/// BN-09: false-positive exceptions are exact, scoped, expiring receipts.
#[test]
fn test_exceptions_annotate_but_never_erase_or_broaden() {
    let mut e = ip_engine();
    let net = |s: &str| s.parse().unwrap();
    e.set_exceptions(vec![
        Exception::new("rcpt-1", "ips", net("8.8.4.0/24"), NOW0, NOW0 + DAY).unwrap(),
        Exception::new("rcpt-2", "ips", net("9.9.9.9/32"), NOW0, NOW0 + 10).unwrap(),
        Exception::new("rcpt-3", "other-feed", net("2606:4700::/32"), NOW0, NOW0 + DAY).unwrap(),
    ])
    .unwrap();
    let m = &e.match_ip(&obs("8.8.4.4", NOW0), NOW0 + 1)[0];
    assert_eq!(m.exception.as_ref().map(|x| x.receipt_id.as_str()), Some("rcpt-1"));
    assert!(m.confidence.value() <= 10, "match is kept, with reduced confidence");
    // Exception on a different feed does not apply.
    assert!(e.match_ip(&obs("2606:4700:1::1", NOW0), NOW0 + 1)[0].exception.is_none());
    // Expired exception no longer applies.
    assert!(e.match_ip(&obs("9.9.9.9", NOW0), NOW0 + 11)[0].exception.is_none());
    // A narrower sibling of an excepted network is not covered by it.
    let mut e2 = ip_engine();
    e2.set_exceptions(vec![Exception::new("rcpt-4", "ips", net("8.8.4.0/25"), NOW0, NOW0 + DAY).unwrap()]).unwrap();
    assert!(e2.match_ip(&obs("8.8.4.4", NOW0), NOW0 + 1)[0].exception.is_none(), "exact network only");
    let too_many: Vec<Exception> = (0..65)
        .map(|i| Exception::new(&format!("r{i}"), "ips", net("8.8.4.0/24"), NOW0, NOW0 + DAY).unwrap())
        .collect();
    assert_eq!(e.set_exceptions(too_many).unwrap_err().code(), "too_many_exceptions");
}

/// Wave 15I: the 90-day limit runs from `created_at`, so an exception dated ahead (a wrong unit or
/// year) was in force from now until then plus 90 days. It starts at its own date.
#[test]
fn wave15i_exception_dated_ahead_is_not_in_force_early() {
    let mut e = ip_engine();
    let net = "8.8.4.0/24".parse().unwrap();
    e.set_exceptions(vec![Exception::new("rcpt-1", "ips", net, NOW0 + 100, NOW0 + 200).unwrap()]).unwrap();
    let excepted = |now| e.match_ip(&obs("8.8.4.4", NOW0), now)[0].exception.is_some();
    assert_eq!([0, 99, 100, 199, 200].map(|t| excepted(NOW0 + t)), [false, false, true, true, false]);
    let millis = NOW0 * 1_000;
    e.set_exceptions(vec![Exception::new("rcpt-2", "ips", net, millis, millis + 1).unwrap()]).unwrap();
    assert!(e.match_ip(&obs("8.8.4.4", NOW0), NOW0)[0].exception.is_none(), "milliseconds are not forever");
}

#[test]
fn test_kev_lookup_context() {
    let mut e = engine(vec![admission("kev", FeedSchema::CisaKevV1)]);
    let body = catalog(&[("CVE-2099-0001", "ExampleCorp", "Widget")]);
    offer(&mut e, "kev", FeedSchema::CisaKevV1, &body, 1, NOW0, NOW0).unwrap();
    let hits = e.kev("cve-2099-0001", NOW0);
    assert_eq!(hits.len(), 1);
    assert_eq!((hits[0].vendor.as_str(), hits[0].freshness, hits[0].authority), ("ExampleCorp", Freshness::Fresh, crate::context::Authority::None));
    assert!(!hits[0].grants_authority());
    assert_eq!(hits[0].to_value().unwrap().get("schema").and_then(|s| s.as_str()), Some("spudguard.intel.kev.v1"));
    assert!(e.kev("CVE-2099-0002", NOW0).is_empty());
    assert!(e.kev("garbage", NOW0).is_empty());
    assert!(e.kev("CVE-2099-0001", NOW0 + 3 * DAY).is_empty(), "expired catalogue never matches");
}

/// BN-09: ≤4 sources and 32 MiB central parsed state.
#[test]
fn test_central_state_budget_is_enforced() {
    let feeds: Vec<FeedAdmission> = (0..4)
        .map(|i| {
            let mut a = admission(&format!("f{i}"), FeedSchema::IpListV1);
            a.max_bytes = 4 << 20;
            a.max_records = 50_000;
            a
        })
        .collect();
    let mut e = engine(feeds);
    let body = |octet: u32, salt: u32| -> String {
        (0..50_000u32)
            .map(|i| format!("{}.{}.{}.{} ; r{salt:02}-{i:024}\n", octet, (i >> 16) & 255, (i >> 8) & 255, i & 255))
            .collect()
    };
    let big = |id: &str, octet, salt, published| {
        let b = body(octet, salt);
        let mut m = manifest(id, FeedSchema::IpListV1, b.as_bytes(), 50_000, published);
        m.max_bytes = 4 << 20;
        m.max_records = 50_000;
        (manifest_bytes(&m), b)
    };
    for (i, octet) in [11u32, 12, 13, 14].into_iter().enumerate() {
        let (m, b) = big(&format!("f{i}"), octet, 0, NOW0);
        e.offer(&format!("f{i}"), &m, b.as_bytes(), NOW0).unwrap();
    }
    let used: usize = (0..4).map(|i| e.current(&format!("f{i}")).unwrap().state_bytes).sum();
    assert!(used < crate::limits::MAX_PARSED_STATE_BYTES, "four feeds fit: {used}");
    let (m, b) = big("f0", 15, 1, NOW0 + 1);
    let err = e.offer("f0", &m, b.as_bytes(), NOW0 + 1).unwrap_err();
    assert_eq!(err.code(), "state_budget_exceeded");
    assert_eq!(e.status(NOW0 + 1)[0].generation, Some(1), "last good kept");
}

mod props {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// No sequence of arbitrary manifest/body bytes can panic the engine or disturb the last-good snapshot.
        #[test]
        fn prop_arbitrary_offers_never_disturb_last_good(
            manifest_bytes in proptest::collection::vec(any::<u8>(), 0..600),
            data in proptest::collection::vec(any::<u8>(), 0..600),
            now in 0i64..4_000_000_000,
        ) {
            let mut e = ip_engine();
            let before = e.status(NOW0)[0].clone();
            if e.offer("ips", &manifest_bytes, &data, now).is_err() {
                let after = e.status(NOW0)[0].clone();
                prop_assert_eq!((after.generation, after.sha256), (before.generation, before.sha256));
            }
            prop_assert_eq!(e.match_ip(&obs("8.8.4.4", NOW0), NOW0).len() <= 1, true);
        }

        /// A valid manifest around a mutated or truncated body either installs a *complete* new
        /// snapshot or leaves the last good one untouched. Digest and size checks catch the rest.
        #[test]
        fn prop_mutated_valid_candidates_install_or_leave_state_alone(
            cut in 0usize..80, flip in 0usize..80, byte in any::<u8>(),
        ) {
            let mut e = ip_engine();
            let mut body = LIST.as_bytes().to_vec();
            let m = manifest("ips", FeedSchema::IpListV1, &body, 3, NOW0 + 5);
            let mb = manifest_bytes(&m);
            if let Some(b) = body.get_mut(flip) { *b = byte; }
            body.truncate(cut.max(1).min(body.len()));
            let r = e.offer("ips", &mb, &body, NOW0 + 5);
            if r.is_err() {
                prop_assert_eq!(e.status(NOW0 + 5)[0].generation, Some(1));
            } else {
                prop_assert_eq!(body, LIST.as_bytes().to_vec());
            }
        }

        #[test]
        fn prop_manifest_and_config_parsers_never_panic(data in proptest::collection::vec(any::<u8>(), 0..1500)) {
            let _ = crate::manifest::FeedManifest::parse(&data);
            let _ = IntelConfig::parse(&data);
        }
    }
}

#[test]
fn review_restore_rejects_future_time_and_exhausted_generation() {
    let body = "8.8.8.8\n";
    let mut e = engine(vec![admission("ips", FeedSchema::IpListV1)]);
    let m = manifest("ips", FeedSchema::IpListV1, body.as_bytes(), 1, NOW0 + 301);
    assert_eq!(e.restore("ips", 1, &manifest_bytes(&m), body.as_bytes(), NOW0).unwrap_err().code(), "timestamp_future");
    let m = manifest("ips", FeedSchema::IpListV1, body.as_bytes(), 1, NOW0);
    for number in [0, u64::MAX] {
        assert_eq!(e.restore("ips", number, &manifest_bytes(&m), body.as_bytes(), NOW0).unwrap_err().code(), "snapshot_pointer");
    }
    assert!(e.current("ips").is_none());
}

#[test]
fn review_retained_snapshot_files_have_aggregate_budget() {
    use crate::limits::MAX_BODY_BYTES;
    let feeds = (0..4).map(|i| {
        let mut a = admission(&format!("f{i}"), FeedSchema::IpListV1);
        a.max_bytes = MAX_BODY_BYTES;
        a
    }).collect();
    let mut e = engine(feeds);
    // Comments occupy disk but almost no parsed state.
    let body = format!("#{}\n", "a".repeat(254)).repeat(MAX_BODY_BYTES as usize / 256);
    for i in 0..4 {
        let id = format!("f{i}");
        let mut m = manifest(&id, FeedSchema::IpListV1, body.as_bytes(), 0, NOW0);
        m.max_bytes = MAX_BODY_BYTES;
        let result = e.offer(&id, &manifest_bytes(&m), body.as_bytes(), NOW0);
        if i < 3 { result.unwrap(); } else {
            assert_eq!(result.unwrap_err().code(), "snapshot_file_budget_exceeded");
            assert!(e.current(&id).is_none());
        }
    }
}

/// Review F10: freshness is no longer only the list's own claim. A list cannot be published after
/// it was retrieved, nor retrieved in the future; status shows when it was retrieved and when this
/// engine installed it, beside what it claims.
#[test]
fn retrieval_and_install_times_are_checked_and_shown() {
    let mut e = engine(vec![admission("ips", FeedSchema::IpListV1)]);
    let mut m = manifest("ips", FeedSchema::IpListV1, LIST.as_bytes(), 3, NOW0);
    m.provenance.retrieved_at = NOW0 - DAY;
    assert_eq!(e.offer("ips", &manifest_bytes(&m), LIST.as_bytes(), NOW0).unwrap_err().code(), "timestamp_inconsistent");
    m.provenance.retrieved_at = NOW0 + DAY;
    assert_eq!(e.offer("ips", &manifest_bytes(&m), LIST.as_bytes(), NOW0 + 10).unwrap_err().code(), "timestamp_future");
    m.provenance.retrieved_at = NOW0 + 60;
    assert!(matches!(e.offer("ips", &manifest_bytes(&m), LIST.as_bytes(), NOW0 + 120), Ok(OfferOutcome::Installed { .. })));
    let s = e.status(NOW0 + 200).into_iter().next().unwrap();
    assert_eq!((s.published_at, s.retrieved_at, s.installed_at), (Some(NOW0), Some(NOW0 + 60), Some(NOW0 + 120)));
}

/// Re-presenting a body under modified metadata cannot certify the current generation.
#[test]
fn held_snapshot_requires_the_same_manifest_and_restore_number() {
    let mut e = ip_engine();
    let original = e.current("ips").unwrap().manifest.clone();
    let mut m = original.clone();
    m.records -= 1;
    let result = e.offer("ips", &manifest_bytes(&m), LIST.as_bytes(), NOW0);
    assert_eq!(result.unwrap_err().code(), "timestamp_rollback");
    assert_eq!(e.current("ips").unwrap().manifest, original);
    let data = manifest_bytes(&original);
    for number in [0, 2, u64::MAX] {
        assert_eq!(e.restore("ips", number, &data, LIST.as_bytes(), NOW0).unwrap_err().code(), "snapshot_pointer");
    }
    let newer = manifest("ips", FeedSchema::IpListV1, LIST.as_bytes(), 3, NOW0 + 1);
    assert_eq!(
        e.restore("ips", 1, &manifest_bytes(&newer), LIST.as_bytes(), NOW0 + 1).unwrap_err().code(),
        "snapshot_pointer"
    );
    assert_eq!(e.offer("ips", &data, LIST.as_bytes(), NOW0 - 301).unwrap_err().code(), "timestamp_future");
    assert_eq!(e.status(NOW0)[0].rejections_total, 6);
    assert_eq!(e.offer("ips", &data, LIST.as_bytes(), NOW0).unwrap(), OfferOutcome::Unchanged);
}

#[test]
fn fallback_ip_and_kev_context_is_downgraded_until_reverified_and_never_extended() {
    let mut e = engine(vec![admission("ips", FeedSchema::IpListV1), admission("kev", FeedSchema::CisaKevV1)]);
    let cat = catalog(&[("CVE-2099-0001", "Example", "ExampleApp")]);
    let accept = |e: &mut IntelEngine| {
        offer(e, "ips", FeedSchema::IpListV1, LIST, 3, NOW0, NOW0).unwrap();
        offer(e, "kev", FeedSchema::CisaKevV1, &cat, 1, NOW0, NOW0).unwrap();
    };
    accept(&mut e);
    let ip = obs("8.8.4.4", NOW0);
    for id in ["ips", "kev"] {
        assert!(e.offer(id, b"{}", b"", NOW0).is_err());
    }
    let hit = &e.match_ip(&ip, NOW0)[0];
    assert_eq!(hit.freshness, Freshness::Stale);
    assert!(hit.confidence.value() <= 30);
    assert_eq!(e.kev("CVE-2099-0001", NOW0)[0].freshness, Freshness::Stale);
    let expired = NOW0 + 2 * DAY + 1;
    assert!(e.match_ip(&ip, expired).is_empty() && e.kev("CVE-2099-0001", expired).is_empty());
    accept(&mut e);
    assert_eq!(e.match_ip(&ip, NOW0)[0].freshness, Freshness::Fresh);
    assert_eq!(e.kev("CVE-2099-0001", NOW0)[0].freshness, Freshness::Fresh);
}

#[test]
fn prepared_snapshots_are_bound_to_the_verifying_engine_and_its_state() {
    use crate::engine::PrepareOutcome;

    let prepare = |e: &mut IntelEngine| {
        let m = manifest("ips", FeedSchema::IpListV1, LIST.as_bytes(), 3, NOW0 + 2);
        let ready = e.prepare("ips", &manifest_bytes(&m), LIST.as_bytes(), NOW0 + 2).unwrap();
        let PrepareOutcome::Ready(p) = ready else { panic!("candidate was not prepared") };
        *p
    };
    let mut e = ip_engine();
    let pending = prepare(&mut e);
    offer(&mut e, "ips", FeedSchema::IpListV1, LIST, 3, NOW0 + 3, NOW0 + 3).unwrap();
    e.commit(pending, NOW0 + 4);
    let current = e.current("ips").unwrap();
    assert_eq!((current.number, current.manifest.published_at), (2, NOW0 + 3));
    let status = &e.status(NOW0 + 4)[0];
    assert_eq!(status.last_rejection.as_ref().unwrap().code, "stale_preparation");
    assert_eq!(status.rejections_total, 1);
    assert_eq!(e.select_previous("ips").unwrap(), 1, "the original rollback target is preserved");

    let mut other = ip_engine();
    other.commit(prepare(&mut e), NOW0 + 5);
    assert_eq!(other.current("ips").unwrap().number, 1);

    let pending = prepare(&mut e);
    e.reserve_generation("ips", 20);
    e.commit(pending, NOW0 + 5);
    assert_eq!(e.current("ips").unwrap().number, 1);
    let pending = prepare(&mut e);
    assert_eq!(pending.number(), 21);
    e.commit(pending, NOW0 + 5);
    assert_eq!(e.current("ips").unwrap().number, 21);
    let m = manifest("ips", FeedSchema::IpListV1, LIST.as_bytes(), 3, NOW0 + 6);
    let PrepareOutcome::Ready(p) = e.prepare("ips", &manifest_bytes(&m), LIST.as_bytes(), NOW0 + 6).unwrap() else {
        panic!("candidate was not prepared")
    };
    assert_eq!(e.select_previous("ips").unwrap(), 1);
    e.commit(*p, NOW0 + 7);
    assert_eq!(e.current("ips").unwrap().number, 1, "an explicit rollback invalidates pending work");
}
