//! The class-200 gateway IPS detection: a synthetic collector -> validator fixture, the legacy
//! class-200 record it must not disturb, and the bounded cases around the one confirmed wire key.
//!
//! Mapping version 1 (`unifi::project`, today's records) carries only `UNIFIipsSignatureId`: the
//! `ips` member holds the signature id (or null) and an explicit `mapping: "unresolved"`. Mapping
//! version 2 (`unifi::project_as(.., Mapping::V2)`, what the service writes by default) adds
//! `mapping_version: 2`, the bounded signature name, policy name and risk read by
//! `unifi::ips_detail`, and the fixed names of `unifi::CLASS_NAMES`.
#![forbid(unsafe_code)]

use spud_feeds::{cef, unifi};
use spud_ingest::native;
use spud_proto::{Value, canonical, strict};

const FIXTURE: &str = include_str!("fixtures/unifi-class-200.json");

fn fixture() -> Value {
    strict::parse(FIXTURE.as_bytes(), &strict::Limits::FIXTURE).unwrap()
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("missing {key}"))
}

fn member<'a>(m: &'a spud_proto::Map, key: &str) -> &'a str {
    m.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("missing {key}"))
}

fn project(raw: &[u8]) -> Result<spud_proto::Map, spud_proto::Rejected> {
    let sources = vec![text(&fixture(), "source_ip").to_owned()];
    let f = fixture();
    let row = unifi::Received {
        sequence: f.get("sequence").and_then(Value::as_i64).unwrap(),
        received_at: text(&f, "received_at"),
        source_ip: text(&f, "source_ip"),
        raw,
        sha256: None,
        canonical_json: None,
    };
    let site = unifi::Site { stream: text(&f, "stream"), allowed_sources: &sources };
    unifi::project(&row, &site)
}

fn ips_signature_id(event: &spud_proto::Map) -> Option<&Value> {
    event.get("ips").and_then(Value::as_object).and_then(|m| m.get("signature_id"))
}

#[test]
fn class_200_projection_matches_the_synthetic_fixture() {
    let f = fixture();
    let datagram = text(&f, "datagram").as_bytes();
    let event = project(datagram).unwrap();
    assert_eq!(String::from_utf8(canonical::to_vec(&Value::Object(event.clone()))).unwrap(), text(&f, "canonical"));
    // The manager's own validator accepts exactly this body, including the id it hashes.
    assert_eq!(native::validate_unifi(&Value::Object(event.clone())).unwrap(), event);
    assert_eq!(member(&event, "signature_id"), "200");
    assert_eq!(member(&event, "signature"), "Gateway IPS signature detected");
    assert_eq!(member(&event, "category"), "ips_detection");
    assert_eq!(member(&event, "action"), "detected");
    assert_eq!(member(&event, "detector_severity"), "medium");
    assert_eq!(ips_signature_id(&event).and_then(Value::as_str), Some("2009967"));
    assert_eq!(event.get("ips").and_then(|i| i.get("mapping")).and_then(Value::as_str), Some("unresolved"));
    // No CEF text beyond the confirmed key is carried; no invented name/policy/risk members.
    let body = String::from_utf8(canonical::to_vec(&Value::Object(event.clone()))).unwrap();
    assert!(!body.contains("Threat Detected"), "{body}");
    for absent in ["\"signature_name\":", "\"policy\":", "\"risk\":"] {
        assert!(!body.contains(absent), "{absent}: {body}");
    }
}

#[test]
fn class_200_without_the_key_still_emits_the_ips_shape() {
    let datagram = text(&fixture(), "datagram").replace(" UNIFIipsSignatureId=2009967", "");
    let event = project(datagram.as_bytes()).unwrap();
    assert_eq!(ips_signature_id(&event), Some(&Value::Null));
    assert_eq!(event.get("ips").and_then(|i| i.get("mapping")).and_then(Value::as_str), Some("unresolved"));
    native::validate_unifi(&Value::Object(event)).unwrap();
}

#[test]
fn a_malformed_signature_id_is_never_carried_as_text() {
    let base = text(&fixture(), "datagram").replace("UNIFIipsSignatureId=2009967", "");
    let long = "9".repeat(21);
    for value in ["abc", "12a", "0x10", long.as_str()] {
        let datagram = format!("{base}UNIFIipsSignatureId={value}");
        let event = project(datagram.as_bytes()).unwrap();
        assert_eq!(ips_signature_id(&event), Some(&Value::Null), "{value}");
        let body = String::from_utf8(canonical::to_vec(&Value::Object(event.clone()))).unwrap();
        assert!(!body.contains(value), "{value}: {body}");
        native::validate_unifi(&Value::Object(event)).unwrap();
    }
}

#[test]
fn a_legacy_class_200_record_still_validates_byte_for_byte() {
    let f = fixture();
    let legacy = f.get("legacy_event").and_then(Value::as_object).unwrap().clone();
    assert!(!legacy.contains_key("ips"));
    assert_eq!(String::from_utf8(canonical::to_vec(&Value::Object(legacy.clone()))).unwrap(), text(&f, "legacy_canonical"));
    assert_eq!(native::validate_unifi(&Value::Object(legacy.clone())).unwrap(), legacy);
    // The new writer never emits the legacy projection for class 200.
    let event = project(text(&f, "datagram").as_bytes()).unwrap();
    assert!(event.contains_key("ips"));
    assert_ne!(event.get("event_id"), legacy.get("event_id"));
}

#[test]
fn the_same_class_200_datagram_keeps_one_identity() {
    let f = fixture();
    let datagram = text(&f, "datagram");
    let (a, b) = (project(datagram.as_bytes()).unwrap(), project(datagram.as_bytes()).unwrap());
    assert_eq!(a.get("event_id"), b.get("event_id"));
    // Class 200 is not retention-only: the detection is written for review.
    assert!(!unifi::retention_only("200"));
}

fn ext(extension: &str) -> std::collections::BTreeMap<String, String> {
    cef::parse(&format!("CEF:0|Ubiquiti|UniFi Network|1|200|Threat Detected|7|{extension}")).unwrap().extension
}

#[test]
fn ips_details_are_kept_when_bounded() {
    let d = unifi::ips_detail(&ext(
        "UNIFIipsSignatureId=2009967 UNIFIipsSignature=ET SCAN Example Probe Seen UNIFIpolicyName=Example Policy 1 UNIFIrisk=high",
    ));
    assert_eq!(d.signature_id.as_deref(), Some("2009967"));
    assert_eq!(d.signature_name.as_deref(), Some("ET SCAN Example Probe Seen"));
    assert_eq!(d.policy_name.as_deref(), Some("Example Policy 1"));
    assert_eq!(d.risk, Some("high"));
    assert_eq!(d.dropped, unifi::IpsDrops::default());
    assert_eq!(d.dropped.count(), 0);
    for risk in unifi::IPS_RISKS {
        assert_eq!(unifi::ips_detail(&ext(&format!("UNIFIrisk={risk}"))).risk, Some(risk));
    }
}

#[test]
fn missing_ips_details_are_absent_not_dropped() {
    let d = unifi::ips_detail(&ext("src=192.0.2.1 dst=198.51.100.2"));
    assert_eq!(d, unifi::IpsDetail::default());
    assert_eq!(d.dropped.count(), 0);
}

#[test]
fn overlong_ips_names_are_dropped_and_counted() {
    let at_limit = "A".repeat(unifi::MAX_IPS_NAME_CHARS);
    let over = "A".repeat(unifi::MAX_IPS_NAME_CHARS + 1);
    let d = unifi::ips_detail(&ext(&format!("UNIFIipsSignature={at_limit} UNIFIpolicyName={over}")));
    assert_eq!(d.signature_name.as_deref(), Some(at_limit.as_str()));
    assert_eq!(d.policy_name, None);
    assert!(d.dropped.policy_name && !d.dropped.signature_name);
    assert_eq!(d.dropped.count(), 1);
}

#[test]
fn ips_names_with_control_or_non_printable_text_are_dropped_and_counted() {
    // CEF escapes `\n` and `\r` decode to control characters; the parser itself refuses raw ones.
    for bad in ["Probe\\nSecond line", "Probe\\r", "Caf\u{e9} rule", "Probe\u{202e}txt"] {
        let d = unifi::ips_detail(&ext(&format!("UNIFIipsSignature={bad} UNIFIpolicyName=x{bad}")));
        assert_eq!((d.signature_name.as_deref(), d.policy_name.as_deref()), (None, None), "{bad:?}");
        assert!(d.dropped.signature_name && d.dropped.policy_name, "{bad:?}");
    }
    for bad in ["\u{7}bell", "tab\there", "del\u{7f}", " leading", "trailing ", "", "   "] {
        assert!(!unifi::ips_name_ok(bad), "{bad:?}");
    }
    assert!(unifi::ips_name_ok("ET POLICY Example (rule) #2 - v1.0"));
}

#[test]
fn unknown_risk_words_and_bad_signature_ids_are_dropped_and_counted() {
    for risk in ["critical", "High", "MEDIUM", "lowest", "1"] {
        let d = unifi::ips_detail(&ext(&format!("UNIFIrisk={risk}")));
        assert_eq!(d.risk, None, "{risk:?}");
        assert!(d.dropped.risk, "{risk:?}");
    }
    let d = unifi::ips_detail(&ext("UNIFIipsSignatureId=12a UNIFIrisk=extreme UNIFIipsSignature=ok"));
    assert_eq!(d.signature_id, None);
    assert_eq!(d.dropped.count(), 2);
}

#[test]
fn the_projection_does_not_emit_the_staged_details_yet() {
    // Mapping version 1 (`project`) never carries the details.
    let datagram = format!(
        "{} UNIFIipsSignature=ET SCAN Example Probe Seen UNIFIpolicyName=Example Policy 1 UNIFIrisk=high",
        text(&fixture(), "datagram")
    );
    let event = project(datagram.as_bytes()).unwrap();
    let body = String::from_utf8(canonical::to_vec(&Value::Object(event.clone()))).unwrap();
    for absent in ["Example Probe", "Example Policy", "\"risk\":", "\"signature_name\":", "\"policy_name\":"] {
        assert!(!body.contains(absent), "{absent}: {body}");
    }
    native::validate_unifi(&Value::Object(event)).unwrap();
}

#[test]
fn every_class_seen_from_the_gateway_has_a_fixed_name() {
    let expected = [
        ("107", "wan_status", "medium"),
        ("200", "ips_detection", "medium"),
        ("203", "firewall_policy", "medium"),
        ("400", "client_lifecycle", "low"),
        ("401", "client_lifecycle", "low"),
        ("402", "client_lifecycle", "low"),
        ("403", "client_lifecycle", "low"),
        ("404", "client_lifecycle", "low"),
        ("510", "software_update", "medium"),
        ("520", "vpn_session", "medium"),
        ("521", "vpn_session", "medium"),
        ("544", "admin_access", "medium"),
        // By design: configuration classes keep today's severity and
        // retention-only status (most were the old defence system's own edits), so 545, 546, 548
        // and 549 stay low rather than the staged medium; 547 was already medium.
        ("545", "configuration_audit", "low"),
        ("546", "configuration_audit", "low"),
        ("547", "configuration_audit", "medium"),
        ("548", "configuration_audit", "low"),
        ("549", "configuration_audit", "low"),
        ("575", "device_status", "medium"),
        ("576", "device_status", "medium"),
        ("578", "software_update", "medium"),
    ];
    assert_eq!(unifi::CLASS_NAMES.len(), expected.len());
    for (class, category, severity) in expected {
        let c = unifi::class_name(class).unwrap_or_else(|| panic!("{class}"));
        assert_eq!((c.class, c.category, c.detector_severity), (class, category, severity), "{class}");
        assert!(!c.name.is_empty() && c.name.len() <= 64 && c.name.is_ascii(), "{class}");
        let action = match class {
            "200" => "detected",
            "203" => "blocked",
            _ => "observed",
        };
        assert_eq!(c.action, action, "{class}");
    }
    // Names already written today are unchanged.
    assert_eq!(unifi::class_name("200").unwrap().name, "Gateway IPS signature detected");
    assert_eq!(unifi::class_name("203").unwrap().name, "Firewall traffic blocked");
    assert_eq!(unifi::class_name("404").unwrap().name, "Wired client disconnected");
}

#[test]
fn uncertain_or_unseen_classes_stay_unclassified() {
    for class in ["0", "11", "201", "202", "405", "550", "999"] {
        assert_eq!(unifi::class_name(class), None, "{class}");
    }
}

#[test]
fn naming_does_not_change_retention() {
    for class in ["400", "401", "402", "403", "404", "545", "546", "548", "549"] {
        assert!(unifi::retention_only(class), "{class}");
    }
    for class in ["107", "200", "203", "510", "520", "521", "544", "547", "575", "576", "578"] {
        assert!(!unifi::retention_only(class), "{class}");
    }
}

#[test]
fn newly_named_classes_still_project_with_todays_names() {
    // Mapping version 1 keeps today's fixed fields, so every installed manager accepts the event.
    let f = fixture();
    let base = text(&f, "datagram");
    for class in ["107", "400", "401", "402", "403", "510", "520", "521", "544", "547", "575", "576", "578"] {
        let datagram = base.replace("|200|Threat Detected|", &format!("|{class}|Example|")).replace(" UNIFIipsSignatureId=2009967", "");
        let event = project(datagram.as_bytes()).unwrap();
        assert_eq!(member(&event, "signature"), "Unclassified UniFi event", "{class}");
        assert_eq!(member(&event, "category"), "unclassified", "{class}");
        assert!(!event.contains_key("ips"), "{class}");
    }
}

// ---------------------------------------------------------------------------------------------
// Mapping version 2.
// ---------------------------------------------------------------------------------------------

fn project_v2(raw: &[u8]) -> Result<unifi::Projected, spud_proto::Rejected> {
    let f = fixture();
    let sources = vec![text(&f, "source_ip").to_owned()];
    let row = unifi::Received {
        sequence: f.get("sequence").and_then(Value::as_i64).unwrap(),
        received_at: text(&f, "received_at"),
        source_ip: text(&f, "source_ip"),
        raw,
        sha256: None,
        canonical_json: None,
    };
    let site = unifi::Site { stream: text(&f, "stream"), allowed_sources: &sources };
    unifi::project_as(&row, &site, unifi::Mapping::V2)
}

fn canonical_text(event: &spud_proto::Map) -> String {
    String::from_utf8(canonical::to_vec(&Value::Object(event.clone()))).unwrap()
}

#[test]
fn version_2_class_200_matches_the_synthetic_fixture() {
    let f = fixture();
    let p = project_v2(text(&f, "datagram_v2").as_bytes()).unwrap();
    assert_eq!(canonical_text(&p.event), text(&f, "canonical_v2"));
    assert_eq!(p.ips_dropped, unifi::IpsDrops::default());
    assert_eq!(native::validate_unifi(&Value::Object(p.event.clone())).unwrap(), p.event);
    assert_eq!(p.event.get("mapping_version"), Some(&Value::from(2)));
    let ips = p.event.get("ips").and_then(Value::as_object).unwrap();
    assert_eq!(member(ips, "signature_id"), "2009967");
    assert_eq!(member(ips, "signature_name"), "ET SCAN Example Probe Seen");
    assert_eq!(member(ips, "policy_name"), "Example Policy 1");
    assert_eq!(member(ips, "risk"), "high");
    assert_eq!(member(ips, "mapping"), "unresolved");
    // The same datagram keeps one version 2 identity, distinct from its version 1 identity.
    let again = project_v2(text(&f, "datagram_v2").as_bytes()).unwrap();
    assert_eq!(again.event.get("event_id"), p.event.get("event_id"));
    let v1 = project(text(&f, "datagram_v2").as_bytes()).unwrap();
    assert_ne!(v1.get("event_id"), p.event.get("event_id"));
    // Apart from the marker, the words and the details, the two versions are the same record.
    let strip = |m: &spud_proto::Map| {
        let mut m = m.clone();
        for k in ["mapping_version", "ips", "event_id", "signature", "category", "action", "detector_severity"] {
            m.remove(k);
        }
        m
    };
    assert_eq!(strip(&v1), strip(&p.event));
}

#[test]
fn version_2_writes_refused_details_as_null_and_counts_them() {
    let base = text(&fixture(), "datagram").replace(" UNIFIipsSignatureId=2009967", "");
    let p = project_v2(
        format!("{base} UNIFIipsSignatureId=12a UNIFIipsSignature=Probe\\nSecond UNIFIpolicyName=Caf\u{e9} UNIFIrisk=extreme")
            .as_bytes(),
    )
    .unwrap();
    let ips = p.event.get("ips").and_then(Value::as_object).unwrap();
    for key in ["signature_id", "signature_name", "policy_name", "risk"] {
        assert_eq!(ips.get(key), Some(&Value::Null), "{key}");
    }
    assert_eq!(p.ips_dropped.count(), 4);
    let body = canonical_text(&p.event);
    for absent in ["12a", "Probe", "Second", "Caf", "extreme"] {
        assert!(!body.contains(absent), "{absent}: {body}");
    }
    // Absent details are null and not counted.
    let p = project_v2(base.as_bytes()).unwrap();
    assert_eq!(p.ips_dropped.count(), 0);
    let ips = p.event.get("ips").and_then(Value::as_object).unwrap();
    assert!(ips.values().filter(|v| **v == Value::Null).count() == 4);
    native::validate_unifi(&Value::Object(p.event)).unwrap();
}

#[test]
fn version_2_names_every_known_class_with_todays_severity() {
    let f = fixture();
    let base = text(&f, "datagram");
    for class in unifi::CLASS_NAMES.iter().map(|c| c.class).chain(["0", "11", "201", "999"]) {
        let datagram = base.replace("|200|Threat Detected|", &format!("|{class}|Example|"));
        let p = project_v2(datagram.as_bytes()).unwrap();
        let v1 = project(datagram.as_bytes()).unwrap();
        let (name, category, action) = match unifi::class_name(class) {
            Some(c) => (c.name, c.category, c.action),
            None => ("Unclassified UniFi event", "unclassified", "observed"),
        };
        assert_eq!(member(&p.event, "signature"), name, "{class}");
        assert_eq!(member(&p.event, "category"), category, "{class}");
        assert_eq!(member(&p.event, "action"), action, "{class}");
        assert_eq!(member(&p.event, "detector_severity"), member(&v1, "detector_severity"), "{class}");
        assert_eq!(p.event.contains_key("ips"), class == "200", "{class}");
        assert_eq!(native::validate_unifi(&Value::Object(p.event.clone())).unwrap(), p.event, "{class}");
        // The manager's admission refuses validator-level retention-only classes; receiver-level
        // routine client lifecycle classes 400..=403 are omitted from `unifi.jsonl` by `spud-feeds`.
        let admit = |e: &spud_proto::Map| {
            native::validate_for_admission(&Value::Object(e.clone()), "unifi-cef-v1", &[], 0.0).err().map(|e| e.code())
        };
        assert_eq!(admit(&p.event), admit(&v1), "{class}");
        if !matches!(class, "400" | "401" | "402" | "403") {
            assert_eq!(admit(&p.event).is_some(), unifi::retention_only(class), "{class}");
        }
    }
}

#[test]
fn the_mapping_version_is_configured_as_1_or_2() {
    assert_eq!(unifi::Mapping::from_version(1), Some(unifi::Mapping::V1));
    assert_eq!(unifi::Mapping::from_version(2), Some(unifi::Mapping::V2));
    for v in [0, 3, 255] {
        assert_eq!(unifi::Mapping::from_version(v), None);
    }
    assert_eq!(unifi::Mapping::DEFAULT, unifi::Mapping::V2);
}
