//! The streaming canonical digest against `spud_proto::canonical`, and the strict-check-then-serde
//! decode against the former tree decode.
#![forbid(unsafe_code)]

use super::canonical_hash::{DigestError, canonical_bytes, canonical_sha256};
use super::*;
use crate::device_profile::*;
use serde::Serialize;
use spud_proto::digest::sha256_hex;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;

const T0: u64 = 1_796_515_200;

/// The reference: build the value tree, write it, hash it.
fn reference<T: Serialize + ?Sized>(value: &T) -> (Vec<u8>, String) {
    let body = spud_proto::canonical::to_vec_serialize(value).unwrap();
    let hex = sha256_hex(&body).as_str().to_owned();
    (body, hex)
}

/// Same bytes and the same digest as the reference.
fn assert_same<T: Serialize + ?Sized>(value: &T) {
    let (body, hex) = reference(value);
    let ours = canonical_bytes(value).unwrap();
    assert!(ours == body, "canonical bytes differ:\n ours {}\n  ref {}", String::from_utf8_lossy(&ours), String::from_utf8_lossy(&body));
    assert_eq!(canonical_sha256(value).unwrap().as_str(), hex);
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn hex_words(seed: u64) -> String {
    (0..BLOOM_WORDS as u64).map(|i| format!("{:016x}", seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(i))).collect()
}

fn country(i: usize) -> String {
    let a = (b'A' + (i / 26) as u8) as char;
    let b = (b'A' + (i % 26) as u8) as char;
    format!("{a}{b}")
}

/// A device with every table filled to its cap (a state built from it passes `state_accepts`).
fn full_device(n: usize) -> DeviceProfile {
    let address = if n.is_multiple_of(2) {
        // Documentation ranges only (RFC 5737, RFC 3849).
        let k = n / 2;
        if k < 250 { ip(&format!("192.0.2.{}", k + 1)) } else { ip(&format!("198.51.100.{}", k - 249)) }
    } else {
        ip(&format!("2001:db8::{:x}", n + 1))
    };
    let severity = |i: usize| if i.is_multiple_of(2) { "low" } else { "medium" }.to_owned();
    DeviceProfile {
        address,
        first_seen_unix: T0 - 86_400 * 30,
        last_seen_unix: T0 + n as u64,
        last_slot_unix: T0,
        active_slots: 9_000 + n as u64,
        active_days: 30,
        last_active_day: 20_793,
        active_hours: 700,
        last_active_hour_unix: T0 - 3_600,
        seen_days_weekday: 22,
        seen_days_weekend: 8,
        established_at_unix: if n.is_multiple_of(3) { None } else { Some(T0 - 86_400 * 20) },
        heat: (0..HEAT_BUCKETS as u32).map(|i| i * 7 + n as u32).collect(),
        bloom_current: hex_words(n as u64),
        bloom_previous: hex_words(n as u64 + 99_999),
        bloom_current_inserts: 599,
        prefixes_learned: 12_345,
        countries: (0..MAX_COUNTRIES).map(|i| CountrySeen { code: country(i), hits: i as u64 * 3 }).collect(),
        asns: (0..MAX_ASNS).map(|i| AsnSeen { asn: 4_200_000_000 + i as u32, hits: u64::MAX - i as u64 }).collect(),
        asn_table_full: true,
        inside_peers: (0..MAX_INSIDE_PEERS)
            .map(|i| PeerSeen { address: if i % 2 == 0 { ip(&format!("203.0.113.{}", i + 1)) } else { ip(&format!("2001:db8:9::{:x}", i + 1)) }, hits: i as u64 })
            .collect(),
        inside_peer_table_full: true,
        inside_peer_full_hours: (n % (RING + 1)) as u32,
        inside_networks: (0..MAX_INSIDE_NETWORKS).map(|i| format!("net \"{i}\" \\ / ~{i}")).collect(),
        ports: (0..MAX_PORTS).map(|i| PortSeen { proto: if i % 2 == 0 { 6 } else { 17 }, port: u16::MAX - i as u16, hits: i as u64 }).collect(),
        port_table_full: true,
        client_lines: u64::from(u32::MAX) * 3,
        served_lines: 17,
        hours: (0..RING).map(|i| HourSample { flows: i as u64, bytes_out: u64::MAX / (i as u64 + 1), bytes_in: 1 << 40, novel: u32::MAX - i as u32, inside_new: (i % (lateral::MAX_HOUR_NEW_PEERS + 1)) as u32 }).collect(),
        ewma_flows_milli: 123_456_789,
        ewma_bytes_out: 987_654_321,
        dns_hours: (0..RING).map(|i| DnsSample { queries: i as u64 * 11, nxdomain: i as u64 }).collect(),
        dns_hours_total: 4_000,
        dns_days: 30,
        dns_last_day: -1,
        dns_doh_seen: n % 2 == 1,
        dns_first_seen_recent: vec!["example.com".to_owned(), "example.org".to_owned(), "example.net".to_owned()],
        cooldowns: Reason::ALL.iter().take(MAX_COOLDOWNS).enumerate().map(|(i, r)| Cooldown { group: r.group().to_owned(), last_hour_unix: T0 - i as u64 * 3_600, severity: severity(i), repeats: i as u64 }).collect(),
        recent: (0..MAX_RECENT)
            .map(|i| RecentDeviation { hour_start_unix: T0 - i as u64 * 3_600, severity: severity(i), reasons: Reason::ALL.iter().map(|r| r.label().to_owned()).collect() })
            .collect(),
    }
}

fn full_state() -> ProfileState {
    let mut st = ProfileState::new(T0);
    st.salt = "0123456789abcdef".to_owned();
    st.high_water_slot_unix = T0;
    st.dns_high_water_hour_unix = T0 - 3_600;
    st.global_weekdays = u32::MAX;
    st.global_weekend_days = 8;
    st.last_global_day = i64::MAX;
    st.site_countries = (0..676).map(country).collect();
    st.evicted_stale = u64::MAX;
    st.evicted_learning = 1;
    st.refused_full_lines = 0;
    st.devices = (0..MAX_DEVICES).map(full_device).collect();
    st
}

#[test]
fn an_empty_state_digests_as_the_reference() {
    let st = ProfileState::new(T0);
    assert_eq!(st.last_global_day, i64::MIN);
    assert_same(&st);
}

#[test]
fn a_populated_state_digests_as_the_reference() {
    let mut st = full_state();
    st.devices.truncate(6);
    // Learning devices: empty tables, no establishment.
    for d in st.devices.iter_mut().skip(3) {
        d.countries.clear();
        d.asns.clear();
        d.inside_peers.clear();
        d.ports.clear();
        d.hours.clear();
        d.dns_hours.clear();
        d.cooldowns.clear();
        d.recent.clear();
        d.established_at_unix = None;
    }
    st.devices[1].established_at_unix = Some(u64::MAX);
    st.devices[2].last_active_day = i64::MIN;
    assert!(state_accepts(&st).is_ok());
    assert_same(&st);
}

#[test]
fn escaped_and_extreme_values_digest_as_the_reference() {
    let mut st = full_state();
    st.devices.truncate(2);
    let odd = [
        "",
        "\"",
        "\\",
        "/",
        "\u{0}\u{1}\u{1f}\u{7f}",
        "\u{8}\u{c}\n\r\t",
        "caf\u{e9} \u{2028}\u{2029} \u{fffd}\u{ffff}",
        "\u{1f600} astral \u{10ffff}",
        "\u{d7ff}\u{e000}",
        "~ ascii end",
    ];
    st.salt = odd.concat();
    st.site_countries = odd.iter().map(|s| (*s).to_owned()).collect();
    st.devices[0].inside_networks = odd.iter().map(|s| (*s).to_owned()).collect();
    st.devices[0].dns_first_seen_recent = odd.iter().rev().map(|s| (*s).to_owned()).collect();
    st.devices[0].cooldowns[0].group = "\u{0}".to_owned();
    st.devices[1].recent[0].reasons = odd.iter().map(|s| (*s).to_owned()).collect();
    st.created_unix = u64::MAX;
    st.high_water_slot_unix = i64::MAX as u64 + 1;
    st.last_global_day = i64::MIN;
    st.devices[0].last_active_day = i64::MAX;
    st.devices[0].dns_last_day = i64::MIN;
    st.devices[1].ports[0] = PortSeen { proto: u8::MAX, port: 0, hits: 0 };
    st.devices[1].heat = vec![u32::MAX, 0, 1];
    assert_same(&st);
}

#[test]
fn a_full_cap_state_digests_as_the_reference_and_round_trips() {
    let st = full_state();
    assert!(state_accepts(&st).is_ok());
    assert_same(&st);

    // Saved by this build: the digest in the file is the reference digest and the file reads back.
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let path = dir.path().join("profiles.json");
    let written = save(&path, &st, T0).unwrap();
    assert!(written > 8_000_000 && written <= MAX_PROFILE_STATE_BYTES, "{written}");
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(file["digest"].as_str().unwrap(), reference(&st).1);
    let back = read(&path);
    assert_eq!((back.state, back.reason), ("loaded", None));
    assert!(back.snapshot.as_ref() == Some(&st));
}

#[test]
fn a_file_written_by_the_former_code_reads_back() {
    // The former `save`: tree-built canonical digest, then the same `serde_json` envelope.
    let mut st = full_state();
    st.devices.truncate(40);
    let (_, digest) = reference(&st);
    let env = EnvelopeRef { format: PROFILE_STATE_FORMAT, version: PROFILE_STATE_VERSION, saved_at_unix: T0, digest, snapshot: &st };
    let bytes = serde_json::to_vec(&env).unwrap();
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let path = dir.path().join("profiles.json");
    spud_store::fs::write_private_file_atomic(&path, &bytes).unwrap();
    let back = read(&path);
    assert_eq!((back.state, back.reason), ("loaded", None));
    assert!(back.snapshot.as_ref() == Some(&st));
    // And this build writes the same bytes for the same state and time.
    let path2 = dir.path().join("profiles2.json");
    save(&path2, &st, T0).unwrap();
    assert!(std::fs::read(&path2).unwrap() == bytes);
}

// ------------------------------------------------------------------------------------------
// Shapes beyond the state's own, so the writer is right (or refuses) wherever serde can lead it.
// ------------------------------------------------------------------------------------------

#[derive(Serialize)]
enum Kind {
    Plain,
    Wrapped(u64),
}

#[derive(Serialize)]
struct Inner {
    zeta: i8,
    alpha: Option<u16>,
}

#[derive(Serialize)]
struct Empty {}

#[derive(Serialize)]
struct Unit;

#[derive(Serialize)]
struct Pair(u8, String);

#[derive(Serialize)]
struct Wrapper(Inner);

#[derive(Serialize)]
struct Shapes {
    z_last_declared_first: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    maybe: Option<String>,
    #[serde(rename = "Upper")]
    upper: u32,
    b: Vec<Inner>,
    kinds: Vec<Kind>,
    chars: Vec<char>,
    float: f64,
    small_float: f32,
    tuple: (i128, u128, (), Unit),
    pair: Pair,
    empty: Empty,
    wrapper: Wrapper,
    #[serde(with = "serde_bytes_like")]
    raw: Vec<u8>,
    a_first_in_order_but_declared_last: Inner,
}

mod serde_bytes_like {
    pub fn serialize<S: serde::Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
}

fn shapes(maybe: Option<&str>) -> Shapes {
    Shapes {
        z_last_declared_first: true,
        maybe: maybe.map(str::to_owned),
        upper: 7,
        b: vec![Inner { zeta: -128, alpha: None }, Inner { zeta: 127, alpha: Some(65_535) }],
        kinds: vec![Kind::Plain, Kind::Wrapped(u64::MAX)],
        chars: vec!['a', '"', '\u{0}', '\u{e9}', '\u{1f600}'],
        float: -1.5e-7,
        small_float: 0.1,
        tuple: (i128::MIN, u128::MAX, (), Unit),
        pair: Pair(0, "x".to_owned()),
        empty: Empty {},
        wrapper: Wrapper(Inner { zeta: 0, alpha: Some(1) }),
        raw: vec![0, 1, 255],
        a_first_in_order_but_declared_last: Inner { zeta: -1, alpha: Some(0) },
    }
}

#[test]
fn other_serde_shapes_digest_as_the_reference() {
    assert_same(&shapes(None));
    assert_same(&shapes(Some("present")));
    assert_same(&[1.0f64, 100.0, 1e16, 1e-5, -0.0, 0.0, 5e-324, f64::MAX]);
    assert_same(&Kind::Plain);
    assert_same(&Kind::Wrapped(0));
    assert_same(&Empty {});
    assert_same(&Vec::<Inner>::new());
    assert_same(&"top-level \u{1}string");
    assert_same(&Some(-0i64));
}

#[test]
fn shapes_the_writer_does_not_encode_are_refused_not_guessed() {
    #[derive(Serialize)]
    enum Variant {
        Tuple(u8, u8),
        Struct { a: u8 },
    }
    let map: std::collections::BTreeMap<String, u8> = [("a".to_owned(), 1)].into();
    assert_eq!(canonical_sha256(&map).unwrap_err(), DigestError::Unsupported);
    assert_eq!(canonical_sha256(&Variant::Tuple(1, 2)).unwrap_err(), DigestError::Unsupported);
    assert_eq!(canonical_sha256(&Variant::Struct { a: 1 }).unwrap_err(), DigestError::Unsupported);
    assert_eq!(canonical_sha256(&f64::NAN).unwrap_err(), DigestError::NonFinite);
    assert_eq!(canonical_sha256(&[f32::INFINITY]).unwrap_err(), DigestError::NonFinite);
    // The reference refuses non-finite floats too.
    assert!(spud_proto::canonical::to_vec_serialize(&f64::NAN).is_err());

    // A struct that writes the same key twice, or more members than it announced.
    struct Twice;
    impl Serialize for Twice {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let mut st = s.serialize_struct("Twice", 2)?;
            st.serialize_field("k", &1)?;
            st.serialize_field("k", &2)?;
            st.end()
        }
    }
    struct Overrun;
    impl Serialize for Overrun {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let mut st = s.serialize_struct("Overrun", 1)?;
            st.serialize_field("b", &1)?;
            st.serialize_field("a", &2)?;
            st.end()
        }
    }
    struct Short;
    impl Serialize for Short {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let mut st = s.serialize_struct("Short", 5)?;
            st.serialize_field("b", &1)?;
            st.serialize_field("a", &2)?;
            st.end()
        }
    }
    assert_eq!(canonical_sha256(&Twice).unwrap_err(), DigestError::Members);
    assert_eq!(canonical_sha256(&Overrun).unwrap_err(), DigestError::Members);
    // Fewer members than announced is still written in key order.
    assert_same(&Short);
}

// ------------------------------------------------------------------------------------------
// Decoding: strict check then serde_json, against the former strict parse then tree decode.
// ------------------------------------------------------------------------------------------

fn decode_new(bytes: &[u8]) -> Option<Envelope> {
    spud_proto::strict::validate(bytes, &LIMITS).ok()?;
    serde_json::from_slice::<Envelope>(bytes).ok()
}

fn decode_old(bytes: &[u8]) -> Option<Envelope> {
    spud_proto::from_slice::<Envelope>(bytes, &LIMITS).ok()
}

fn same_envelope(a: &Envelope, b: &Envelope) -> bool {
    a.format == b.format && a.version == b.version && a._saved_at_unix == b._saved_at_unix && a.digest == b.digest && a.snapshot == b.snapshot
}

#[test]
fn the_strict_check_and_serde_decode_agree_with_the_tree_decode() {
    let mut st = full_state();
    st.devices.truncate(3);
    let (_, digest) = reference(&st);
    let env = EnvelopeRef { format: PROFILE_STATE_FORMAT, version: PROFILE_STATE_VERSION, saved_at_unix: T0, digest, snapshot: &st };
    let good = String::from_utf8(serde_json::to_vec(&env).unwrap()).unwrap();
    let dev0 = r#""first_seen_unix":"#;
    let cases: Vec<(&str, String)> = vec![
        ("as written", good.clone()),
        ("pretty", serde_json::to_string_pretty(&env).unwrap()),
        ("trailing whitespace", format!("{good} \n\t\r")),
        ("escaped key", good.replacen("\"salt\"", "\"\\u0073alt\"", 1)),
        ("escaped value", good.replacen("\"low\"", "\"\\u006cow\"", 1)),
        ("float", good.replacen("\"created_unix\":", "\"created_unix\":1.0,\"x\":", 1)),
        ("float in u64", good.replacen(&format!("\"created_unix\":{T0}"), &format!("\"created_unix\":{T0}.0"), 1)),
        ("exponent", good.replacen(&format!("\"created_unix\":{T0}"), "\"created_unix\":1e9", 1)),
        ("duplicate key", good.replacen("\"salt\":", "\"salt\":\"x\",\"salt\":", 1)),
        ("unknown top field", good.replacen("{\"format\"", "{\"extra\":1,\"format\"", 1)),
        ("unknown device field", good.replacen(dev0, &format!("\"extra\":1,{dev0}"), 1)),
        ("unknown nested field", good.replacen("{\"code\":", "{\"extra\":1,\"code\":", 1)),
        ("unknown hour field", good.replacen("{\"f\":", "{\"extra\":1,\"f\":", 1)),
        ("missing field", good.replacen("\"evicted_learning\":1,", "", 1)),
        ("missing option", good.replacen("\"established_at_unix\":null,", "", 1)),
        ("negative u64", good.replacen(&format!("\"created_unix\":{T0}"), "\"created_unix\":-1", 1)),
        ("u64 overflow", good.replacen(&format!("\"created_unix\":{T0}"), "\"created_unix\":18446744073709551616", 1)),
        ("u64 max", good.replacen(&format!("\"created_unix\":{T0}"), "\"created_unix\":18446744073709551615", 1)),
        ("u8 overflow", good.replacen("\"proto\":6", "\"proto\":256", 1)),
        ("i64 below min", good.replacen("\"dns_last_day\":-1", "\"dns_last_day\":-9223372036854775809", 1)),
        ("big integer", good.replacen(&format!("\"created_unix\":{T0}"), &format!("\"created_unix\":{}", "9".repeat(50)), 1)),
        ("leading zero", good.replacen(&format!("\"created_unix\":{T0}"), "\"created_unix\":01", 1)),
        ("lone surrogate", good.replacen("\"low\"", "\"\\ud800\"", 1)),
        ("raw control", good.replacen("\"low\"", "\"l\u{1}w\"", 1)),
        ("bad address", good.replacen("\"192.0.2.1\"", "\"192.0.2.999\"", 1)),
        ("address as number", good.replacen("\"192.0.2.1\"", "3221225985", 1)),
        ("string for number", good.replacen(&format!("\"created_unix\":{T0}"), "\"created_unix\":\"1\"", 1)),
        ("bool for number", good.replacen(&format!("\"created_unix\":{T0}"), "\"created_unix\":true", 1)),
        ("struct as array", good.replacen(&format!("{{\"code\":\"{}\",\"hits\":0}}", country(0)), &format!("[\"{}\",0]", country(0)), 1)),
        ("struct as short array", good.replacen(&format!("{{\"code\":\"{}\",\"hits\":0}}", country(0)), &format!("[\"{}\"]", country(0)), 1)),
        ("trailing data", format!("{good}x")),
        ("two documents", format!("{good}{good}")),
        ("BOM", format!("\u{feff}{good}")),
        ("empty", String::new()),
        ("too deep", good.replacen("\"heat\":[", "\"heat\":[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]],", 1)),
        ("long string", good.replacen("\"low\"", &format!("\"{}\"", "l".repeat(4_097)), 1)),
    ];
    let accepted = ["as written", "pretty", "trailing whitespace", "escaped key", "escaped value", "missing option", "u64 max", "struct as array"];
    for (name, text) in &cases {
        let (old, new) = (decode_old(text.as_bytes()), decode_new(text.as_bytes()));
        assert_eq!(new.is_some(), accepted.contains(name), "{name}: accepted={}", new.is_some());
        match (&old, &new) {
            (Some(a), Some(b)) => assert!(same_envelope(a, b), "{name}: decoded values differ"),
            (None, None) => {}
            _ => panic!("{name}: old accepted={} new accepted={}", old.is_some(), new.is_some()),
        }
    }

    // The one documented difference: a refusal by the new decode of input the former decode
    // took, never written by `save`.
    let minus_zero = good.replacen("\"evicted_learning\":1", "\"evicted_learning\":-0", 1);
    assert!(decode_old(minus_zero.as_bytes()).is_some() && decode_new(minus_zero.as_bytes()).is_none(), "-0");
    // Formerly a second difference: the tree decode dropped trailing array elements of a
    // struct read positionally. Since spud-proto 21858409 it refuses unread members too, so
    // both decodes refuse it.
    let long_array = good.replacen(&format!("{{\"code\":\"{}\",\"hits\":0}}", country(0)), &format!("[\"{}\",0,1]", country(0)), 1);
    assert!(decode_old(long_array.as_bytes()).is_none(), "array with extra elements: tree decode");
    assert!(decode_new(long_array.as_bytes()).is_none(), "array with extra elements: new decode");
}
