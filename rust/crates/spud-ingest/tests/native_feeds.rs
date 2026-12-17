#![forbid(unsafe_code)]
use spud_ingest::{intake::to_alert, native};
use spud_proto::{Value, canonical, strict};

/// Ports the projected-event cases from test_unifi_events.py and test_nas.py.
/// Expected results came from executing the Python reference (see generator).
#[test]
fn python_projected_event_and_admission_parity() {
    let vectors = strict::parse(include_bytes!("native_vectors/vectors.json"), &strict::Limits::FIXTURE).unwrap();
    let mut codes = std::collections::BTreeSet::new();
    for (i, case) in vectors.as_array().unwrap().iter().enumerate() {
        let event = case.get("event").unwrap();
        let format = case.get("format").unwrap().as_str().unwrap();
        let result = match format {
            "unifi-cef-v1" => native::validate_unifi(event),
            _ => native::validate_nas(event, &["nas-a.example.test"]),
        };
        let context = format!("vector {i}: {:?}", case.get("name"));
        if let Some(error) = case.get("error") {
            let code = error.as_str().unwrap();
            assert_eq!(result.unwrap_err().code(), code, "{context}");
            codes.insert(code);
            continue;
        }
        let m = result.unwrap_or_else(|e| panic!("{context}: {e}"));
        assert_eq!(
            String::from_utf8(canonical::to_vec(&Value::Object(m.clone()))).unwrap(),
            case.get("canonical").unwrap().as_str().unwrap(),
            "{context}"
        );
        let alert = to_alert(&m).unwrap();
        assert_eq!(canonical::to_vec(&Value::Object(alert.to_map().unwrap())), canonical::to_vec(event), "{context}");
        assert_eq!(alert.compute_event_id().unwrap(), alert.event_id, "{context}");
        assert_eq!(Value::from(native::queue_priority(&m).unwrap()), *case.get("priority").unwrap(), "{context}");
        assert_ne!(alert.provenance, "verified_local_manager_file");
        let now = spud_ingest::py::num_f64(case.get("now").unwrap()).unwrap();
        let admitted = native::validate_for_admission(event, format, &["nas-a.example.test"], now);
        match case.get("admission").unwrap().as_str().unwrap() {
            "ok" => assert_eq!(canonical::to_vec(&Value::Object(admitted.unwrap())), canonical::to_vec(event)),
            code => assert_eq!(admitted.unwrap_err().code(), code, "{context}"),
        }
    }
    for code in [
        "invalid_schema",
        "invalid_occurrence",
        "invalid_class",
        "invalid_fixed_fields",
        "invalid_time",
        "invalid_digest",
        "invalid_ip",
        "invalid_port",
        "invalid_transport",
        "invalid_severity",
        "invalid_event_hash",
        "nas_event_schema",
        "nas_endpoint",
        "nas_metadata",
        "nas_audit_id",
        "nas_occurrence",
        "nas_event_integrity",
    ] {
        assert!(codes.contains(code), "missing code: {code}");
    }
}

#[test]
fn nas_requires_explicit_site_allowlist_and_admission_clock_is_bounded() {
    let cases = strict::parse(include_bytes!("native_vectors/vectors.json"), &strict::Limits::FIXTURE).unwrap();
    let event = cases
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c.get("format").and_then(Value::as_str) == Some("truenas-audit-v1") && c.get("canonical").is_some())
        .unwrap()
        .get("event")
        .unwrap();
    assert_eq!(native::validate_nas(event, &[]).unwrap_err().code(), "nas_endpoint");
    for now in [f64::NAN, f64::INFINITY, -1.0, 4102444801.0] {
        assert_eq!(
            native::validate_for_admission(event, "truenas-audit-v1", &["nas-a.example.test"], now).unwrap_err().code(),
            "nas_health_number"
        );
    }
    assert_eq!(native::validate_for_admission(event, "unknown", &[], 1000.0).unwrap_err().code(), "unsupported_event");
}

proptest::proptest! {
    #[test]
    fn arbitrary_json_does_not_panic(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2048)) {
        if let Ok(v) = strict::parse(&bytes, &strict::Limits::EVENT) {
            let _ = native::validate_unifi(&v);
            let _ = native::validate_nas(&v, &["nas-a.example.test"]);
            let _ = native::validate_for_admission(&v, "unifi-cef-v1", &[], 1000.0);
            let _ = native::validate_for_admission(&v, "truenas-audit-v1", &[], 1000.0);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The class-200 IPS extension: exactly two shapes, strict bounds, old records untouched.
// ---------------------------------------------------------------------------------------------

const CLASS_200: &str = include_str!("../../spud-feeds/tests/fixtures/unifi-class-200.json");

fn class_200_fixture() -> Value {
    strict::parse(CLASS_200.as_bytes(), &strict::Limits::FIXTURE).unwrap()
}

/// The event with its id made again, as its writer does.
fn signed(mut m: spud_proto::Map) -> Value {
    m.remove("event_id");
    let id = format!("evt-{}", spud_proto::digest::digest_value(&Value::Object(m.clone())));
    m.insert("event_id".into(), Value::from(id));
    Value::Object(m)
}

fn ips_object(pairs: &[(&str, Value)]) -> Value {
    Value::Object(pairs.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect())
}

#[test]
fn class_200_ips_member_is_strictly_bounded() {
    let f = class_200_fixture();
    let new = f.get("event").and_then(Value::as_object).unwrap().clone();
    let legacy = f.get("legacy_event").and_then(Value::as_object).unwrap().clone();
    // Both shapes validate, and each keeps its own id.
    assert_eq!(native::validate_unifi(&Value::Object(new.clone())).unwrap(), new);
    assert_eq!(native::validate_unifi(&Value::Object(legacy.clone())).unwrap(), legacy);
    assert_ne!(new.get("event_id"), legacy.get("event_id"));
    // The new event reaches admission and the queue with its severity unchanged.
    let admitted = native::validate_for_admission(&Value::Object(new.clone()), "unifi-cef-v1", &[], 0.0).unwrap();
    assert_eq!(admitted, new);
    assert_eq!(native::queue_priority(&new).unwrap(), 50);
    // The typed view preserves the whole body, extension included.
    let alert = to_alert(&new).unwrap();
    assert_eq!(
        canonical::to_vec(&Value::Object(alert.to_map().unwrap())),
        canonical::to_vec(&Value::Object(new.clone()))
    );
    assert_eq!(alert.compute_event_id().unwrap(), alert.event_id);

    // Null is the only non-digit value accepted.
    let mut null = new.clone();
    null.insert("ips".into(), ips_object(&[("signature_id", Value::Null), ("mapping", Value::from("unresolved"))]));
    native::validate_unifi(&signed(null)).unwrap();

    // Every other shape is refused.
    let bad = |event: spud_proto::Map, code: &str| {
        assert_eq!(native::validate_unifi(&signed(event)).unwrap_err().code(), code);
    };
    let mut other_class = new.clone();
    other_class.insert("signature_id".into(), Value::from("203"));
    other_class.insert("signature".into(), Value::from("Firewall traffic blocked"));
    other_class.insert("category".into(), Value::from("firewall_policy"));
    other_class.insert("action".into(), Value::from("blocked"));
    bad(other_class, "invalid_ips");
    let mut extra = new.clone();
    extra.insert(
        "ips".into(),
        ips_object(&[
            ("signature_id", Value::from("2009967")),
            ("mapping", Value::from("unresolved")),
            ("policy", Value::from("allow")),
        ]),
    );
    bad(extra, "invalid_ips");
    for (value, code) in [
        (Value::from("confirmed"), "invalid_ips"),
        (Value::from("abc"), "invalid_ips"),
        (Value::from("12a"), "invalid_ips"),
        (Value::from("9".repeat(21)), "invalid_ips"),
        (Value::from(2009967), "invalid_ips"),
        (Value::Bool(true), "invalid_ips"),
    ] {
        let mut m = new.clone();
        m.insert("ips".into(), ips_object(&[("signature_id", Value::from("2009967")), ("mapping", value)]));
        bad(m, code);
    }
    for value in [Value::from("abc"), Value::from("12a"), Value::from("9".repeat(21)), Value::from(2009967)] {
        let mut m = new.clone();
        m.insert("ips".into(), ips_object(&[("signature_id", value), ("mapping", Value::from("unresolved"))]));
        bad(m, "invalid_ips");
    }
    // A legacy class-200 body with the new member has the wrong fixed words.
    let mut legacy_with_ips = legacy.clone();
    legacy_with_ips.insert("ips".into(), new.get("ips").unwrap().clone());
    bad(legacy_with_ips, "invalid_fixed_fields");
    // A legacy body with any added member is still refused as a shape error.
    let mut legacy_extra = legacy;
    legacy_extra.insert("extra".into(), Value::Null);
    bad(legacy_extra, "invalid_schema");
}

// ---------------------------------------------------------------------------------------------
// Mapping version 2: the `mapping_version` marker, named classes and bounded class-200 details.
// Records without the marker are version 1 and keep today's rules, bytes and ids.
// ---------------------------------------------------------------------------------------------

/// A version 1 record of `class` (today's words), from the fixture's legacy class-200 record.
fn v1_of(class: &str) -> spud_proto::Map {
    let f = class_200_fixture();
    let mut m = f.get("legacy_event").and_then(Value::as_object).unwrap().clone();
    let (signature, category, action) = match class {
        "200" => ("Unclassified UniFi event".to_owned(), "unclassified", "observed"),
        "203" => ("Firewall traffic blocked".to_owned(), "firewall_policy", "blocked"),
        "404" => ("Wired client disconnected".to_owned(), "client_lifecycle", "observed"),
        "545" | "546" | "548" | "549" => (format!("Configuration audit event {class}"), "configuration_audit", "observed"),
        _ => ("Unclassified UniFi event".to_owned(), "unclassified", "observed"),
    };
    let low = matches!(class, "400" | "401" | "402" | "403" | "404" | "545" | "546" | "548" | "549");
    m.insert("signature_id".into(), Value::from(class));
    m.insert("signature".into(), Value::from(signature));
    m.insert("category".into(), Value::from(category));
    m.insert("action".into(), Value::from(action));
    m.insert("detector_severity".into(), Value::from(if low { "low" } else { "medium" }));
    signed(m).as_object().unwrap().clone()
}

fn v2_ips(pairs: &[(&str, Value)]) -> Value {
    let mut ips: spud_proto::Map = [
        ("signature_id", Value::from("2009967")),
        ("mapping", Value::from("unresolved")),
        ("signature_name", Value::from("ET SCAN Example Probe Seen")),
        ("policy_name", Value::from("Example Policy 1")),
        ("risk", Value::from("high")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    for (k, v) in pairs {
        ips.insert((*k).to_owned(), v.clone());
    }
    Value::Object(ips)
}

/// A version 2 record of `class`, written as the receiver writes it.
fn v2_of(class: &str) -> spud_proto::Map {
    let mut m = v1_of(class);
    let (name, category, action, severity) = native::unifi_v2_fixed(class);
    m.insert("mapping_version".into(), Value::from(2));
    m.insert("signature".into(), Value::from(name));
    m.insert("category".into(), Value::from(category));
    m.insert("action".into(), Value::from(action));
    m.insert("detector_severity".into(), Value::from(severity));
    if class == "200" {
        m.insert("ips".into(), v2_ips(&[]));
    }
    signed(m).as_object().unwrap().clone()
}

const NAMED: [&str; 20] = [
    "107", "200", "203", "400", "401", "402", "403", "404", "510", "520", "521", "544", "545", "546", "547", "548", "549",
    "575", "576", "578",
];

#[test]
fn version_1_records_keep_their_rules_bytes_and_ids() {
    // The python-parity vectors (all version 1) are checked byte for byte above; here every
    // version 1 class still validates unchanged, keeps today's words, and refuses version 2 words.
    for class in NAMED.iter().copied().chain(["11", "201", "999"]) {
        let v1 = v1_of(class);
        let before = canonical::to_vec(&Value::Object(v1.clone()));
        let back = native::validate_unifi(&Value::Object(v1.clone())).unwrap_or_else(|e| panic!("{class}: {e}"));
        assert_eq!(canonical::to_vec(&Value::Object(back)), before, "{class}");
        assert!(!v1.contains_key("mapping_version"));
        let v2 = v2_of(class);
        assert_ne!(v1.get("event_id"), v2.get("event_id"), "{class}");
        let (name, _, _, _) = native::unifi_v2_fixed(class);
        if name != text_of(&v1, "signature") {
            // Version 2 words without the marker are refused.
            let mut mixed = v1.clone();
            mixed.insert("signature".into(), Value::from(name));
            assert_eq!(native::validate_unifi(&signed(mixed)).unwrap_err().code(), "invalid_fixed_fields", "{class}");
        }
    }
    // The receiver's current class-200 record (version 1 with the two-member `ips`) is unchanged.
    let f = class_200_fixture();
    let current = f.get("event").and_then(Value::as_object).unwrap().clone();
    assert_eq!(
        String::from_utf8(canonical::to_vec(&Value::Object(native::validate_unifi(&Value::Object(current.clone())).unwrap()))).unwrap(),
        f.get("canonical").and_then(Value::as_str).unwrap()
    );
    // Version 1 cannot carry the version 2 details.
    let mut more = current;
    more.insert("ips".into(), v2_ips(&[]));
    assert_eq!(native::validate_unifi(&signed(more)).unwrap_err().code(), "invalid_ips");
}

fn text_of<'a>(m: &'a spud_proto::Map, key: &str) -> &'a str {
    m.get(key).and_then(Value::as_str).unwrap()
}

#[test]
fn version_2_records_are_accepted_with_todays_severity_and_retention() {
    for class in NAMED.iter().copied().chain(["11", "201", "999"]) {
        let v2 = v2_of(class);
        let back = native::validate_unifi(&Value::Object(v2.clone())).unwrap_or_else(|e| panic!("{class}: {e}"));
        assert_eq!(back, v2, "{class}");
        // Severity, priority and retention are exactly version 1's.
        let v1 = v1_of(class);
        assert_eq!(v2.get("detector_severity"), v1.get("detector_severity"), "{class}");
        assert_eq!(native::queue_priority(&v2).unwrap(), native::queue_priority(&v1).unwrap(), "{class}");
        let admitted = native::validate_for_admission(&Value::Object(v2.clone()), "unifi-cef-v1", &[], 0.0);
        let old = native::validate_for_admission(&Value::Object(v1.clone()), "unifi-cef-v1", &[], 0.0);
        assert_eq!(admitted.as_ref().err().map(|e| e.code()), old.as_ref().err().map(|e| e.code()), "{class}");
        // The typed view keeps the whole body and its id.
        let alert = to_alert(&v2).unwrap();
        assert_eq!(canonical::to_vec(&Value::Object(alert.to_map().unwrap())), canonical::to_vec(&Value::Object(v2.clone())));
        assert_eq!(alert.compute_event_id().unwrap(), alert.event_id);
    }
    assert_eq!(text_of(&v2_of("544"), "signature"), "Administrator signed in to the network application");
    assert_eq!(text_of(&v2_of("544"), "category"), "admin_access");
    assert_eq!(text_of(&v2_of("544"), "detector_severity"), "medium");
    assert_eq!(text_of(&v2_of("545"), "category"), "configuration_audit");
    assert_eq!(text_of(&v2_of("545"), "detector_severity"), "low");
    assert_eq!(text_of(&v2_of("11"), "signature"), "Unclassified UniFi event");
    // Every table severity follows the retention rule (retention-only classes low, all others medium).
    for c in native::UNIFI_CLASS_NAMES {
        let low = matches!(c.class, "400" | "401" | "402" | "403" | "404" | "545" | "546" | "548" | "549");
        assert_eq!(c.detector_severity, if low { "low" } else { "medium" }, "{}", c.class);
    }
    // Class-200 details may each be null.
    for key in ["signature_id", "signature_name", "policy_name", "risk"] {
        let mut m = v2_of("200");
        m.insert("ips".into(), v2_ips(&[(key, Value::Null)]));
        native::validate_unifi(&signed(m)).unwrap_or_else(|e| panic!("{key}: {e}"));
    }
    let mut at_limit = v2_of("200");
    at_limit.insert("ips".into(), v2_ips(&[("signature_name", Value::from("A".repeat(native::MAX_IPS_NAME_CHARS)))]));
    native::validate_unifi(&signed(at_limit)).unwrap();
}

#[test]
fn malformed_version_2_records_are_refused() {
    let bad = |event: spud_proto::Map, code: &str, context: &str| {
        assert_eq!(native::validate_unifi(&signed(event)).unwrap_err().code(), code, "{context}");
    };
    // Unknown or mistyped versions, including an explicit 1.
    for version in [Value::from(1), Value::from(3), Value::from(0), Value::from(-2), Value::from("2"), Value::Null, Value::Bool(true)]
        .into_iter()
        .chain(Value::from_f64(2.0))
    {
        for class in ["200", "203", "545"] {
            let mut m = v2_of(class);
            m.insert("mapping_version".into(), version.clone());
            bad(m, "invalid_mapping_version", &format!("{class} {version:?}"));
        }
    }
    // Version 2 must carry version 2 words: today's words are refused.
    for class in ["200", "545", "400", "544"] {
        let mut m = v1_of(class);
        m.insert("mapping_version".into(), Value::from(2));
        if class == "200" {
            m.insert("ips".into(), v2_ips(&[]));
        }
        bad(m, "invalid_fixed_fields", class);
    }
    // Severity is fixed per class: raising a configuration class is refused.
    let mut raised = v2_of("545");
    raised.insert("detector_severity".into(), Value::from("medium"));
    bad(raised, "invalid_fixed_fields", "545 medium");
    let mut lowered = v2_of("544");
    lowered.insert("detector_severity".into(), Value::from("low"));
    bad(lowered, "invalid_fixed_fields", "544 low");
    // `ips` is required on class 200 and refused elsewhere.
    let mut missing = v2_of("200");
    missing.remove("ips");
    bad(missing, "invalid_ips", "200 without ips");
    let mut elsewhere = v2_of("203");
    elsewhere.insert("ips".into(), v2_ips(&[]));
    bad(elsewhere, "invalid_ips", "203 with ips");
    // The version 1 `ips` shape is not version 2's.
    let mut short = v2_of("200");
    short.insert("ips".into(), ips_object(&[("signature_id", Value::from("2009967")), ("mapping", Value::from("unresolved"))]));
    bad(short, "invalid_ips", "two-member ips");
    let mut extra = v2_of("200");
    extra.insert("ips".into(), v2_ips(&[("action", Value::from("blocked"))]));
    bad(extra, "invalid_ips", "extra ips member");
    let long = "A".repeat(native::MAX_IPS_NAME_CHARS + 1);
    for (key, value) in [
        ("mapping", Value::from("confirmed")),
        ("signature_id", Value::from("12a")),
        ("signature_id", Value::from("9".repeat(21))),
        ("signature_id", Value::from(2009967)),
        ("signature_name", Value::from(long.as_str())),
        ("signature_name", Value::from("")),
        ("signature_name", Value::from(" leading")),
        ("signature_name", Value::from("trailing ")),
        ("signature_name", Value::from("two\nlines")),
        ("signature_name", Value::from("Caf\u{e9} rule")),
        ("signature_name", Value::from("Probe\u{202e}txt")),
        ("signature_name", Value::from(5)),
        ("policy_name", Value::from("tab\there")),
        ("policy_name", Value::from(long.as_str())),
        ("policy_name", Value::Bool(false)),
        ("risk", Value::from("High")),
        ("risk", Value::from("critical")),
        ("risk", Value::from("")),
        ("risk", Value::from(3)),
    ] {
        let mut m = v2_of("200");
        m.insert("ips".into(), v2_ips(&[(key, value.clone())]));
        bad(m, "invalid_ips", &format!("{key} {value:?}"));
    }
    // Any other added member is a shape error; a changed body breaks the id.
    let mut other = v2_of("203");
    other.insert("names".into(), Value::Null);
    bad(other, "invalid_schema", "extra member");
    let mut forged = v2_of("544");
    forged.insert("src_port".into(), Value::from(80));
    assert_eq!(native::validate_unifi(&Value::Object(forged)).unwrap_err().code(), "invalid_event_hash");
}

#[test]
fn unifi_client_lifecycle_classes_are_low_retention_only_while_security_classes_admit() {
    for class in ["400", "401", "402", "403", "404"] {
        let entry = native::unifi_class_name(class).unwrap();
        assert_eq!(entry.category, "client_lifecycle", "{class}");
        assert_eq!(entry.detector_severity, "low", "{class}");
        assert_eq!(native::unifi_v2_fixed(class).3, "low", "{class}");

        for (label, record) in [("v1", v1_of(class)), ("v2", v2_of(class))] {
            let validated = native::validate_unifi(&Value::Object(record.clone())).unwrap();
            assert_eq!(text_of(&validated, "detector_severity"), "low", "{class} {label}");
            assert_eq!(native::queue_priority(&validated).unwrap(), 25, "{class} {label}");

            let err =
                native::validate_for_admission(&Value::Object(record.clone()), "unifi-cef-v1", &[], 0.0).unwrap_err();
            assert_eq!(err.code(), "retention_only_event", "{class} {label}");

            let mut raised = record;
            raised.insert("detector_severity".into(), Value::from("medium"));
            assert_eq!(
                native::validate_unifi(&signed(raised)).unwrap_err().code(),
                "invalid_fixed_fields",
                "{class} {label} raised"
            );
        }
    }

    let f = class_200_fixture();
    let v1_200_ips = f.get("event").and_then(Value::as_object).unwrap().clone();
    for (label, record) in [
        ("200-v1-ips", v1_200_ips),
        ("200-v2", v2_of("200")),
        ("203-v1", v1_of("203")),
        ("203-v2", v2_of("203")),
        ("520-v2", v2_of("520")),
        ("521-v2", v2_of("521")),
        ("544-v2", v2_of("544")),
        ("547-v2", v2_of("547")),
    ] {
        assert_eq!(text_of(&record, "detector_severity"), "medium", "{label}");
        let admitted =
            native::validate_for_admission(&Value::Object(record.clone()), "unifi-cef-v1", &[], 0.0).unwrap();
        assert_eq!(admitted, record, "{label}");
        assert_eq!(native::queue_priority(&admitted).unwrap(), 50, "{label}");
    }
}
