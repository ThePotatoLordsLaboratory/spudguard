//! The native rule pack's second opinion on one agent record, and its labels.
use spud_detect::*;

fn value(v: serde_json::Value) -> spud_proto::Value {
    spud_proto::Value::try_from(v).unwrap()
}
fn record<'a>(source: &'a str, data: &'a spud_proto::Value, verified: bool) -> NativeRecord<'a> {
    NativeRecord { source, data, asset: "host1", event_seconds: 1_800_000_000, origin_verified: verified }
}
fn id(n: u8) -> Id {
    Id([n; 16])
}
fn event(fact: Fact, verified: bool) -> Event {
    Event {
        epoch: 1,
        boot: id(2),
        sequence: 1,
        event_id: id(9),
        event_seconds: 100,
        cursor: 1,
        dropped: 0,
        delivery: Delivery::Live,
        target: id(3),
        vantage: id(4),
        severity: Level::Low,
        native_context_verified: verified,
        fact,
    }
}
struct Sink;
impl EvidenceSink for Sink {
    fn retain(&mut self, _: &Evidence) -> EvidenceAdmission {
        EvidenceAdmission::Retained
    }
}
/// The rule the existing Detector records directly for the same record, if any.
fn detector_rule(source: &str, data: &spud_proto::Value, verified: bool) -> Option<Rule> {
    let mut d = Detector::new(Config { rules_enabled: true, ..Config::default() }).unwrap();
    let p = d.enroll(id(1), 0, id(10), 1, id(2), 0).unwrap();
    d.process_collector(p, event(Fact::Context, verified), CollectorInput { source, data }, 1, &mut Sink).unwrap();
    // Only direct (single-record) findings: correlations need a second record.
    d.findings().find(|f| f.supporting.is_none()).map(|f| f.key.rule)
}

fn inputs() -> Vec<(&'static str, spud_proto::Value)> {
    let mut out = Vec::new();
    for group in ["account", "cron", "systemd", "ssh", "authorized_keys", "sudoers", "pam", "loader", "defender", "other"]
    {
        for change in ["created", "modified", "deleted", "replaced", "metadata", "type_changed", "baseline"] {
            for baseline in [false, true] {
                out.push((
                    "fim",
                    value(serde_json::json!({"kind":"fim_extended","initial_baseline":baseline,"group":group,"change":change})),
                ));
            }
        }
    }
    for class in [
        "account_added",
        "account_removed",
        "ssh_auth_failure",
        "ssh_auth_success",
        "su_success",
        "cron_success",
        "something_else",
    ] {
        for identity in ["verified", "unverified_claim"] {
            out.push(("journal", value(serde_json::json!({"selector":{"identity":identity,"message_class":class}}))));
        }
    }
    for kind in ["ADD_USER", "DEL_GROUP", "USER_CHAUTHTOK", "USER_AUTH", "USER_LOGIN", "SYSCALL"] {
        out.push(("audit", value(serde_json::json!({"record_types":[kind]}))));
    }
    for res in ["failed", "success"] {
        for exe in ["/usr/bin/sudo", "/usr/bin/printf"] {
            let user_cmd = serde_json::json!({"record_types":["USER_CMD"],
                "user_record":{"exe":exe,"res":res},"process":{"uid":1000}});
            out.push(("audit", value(user_cmd)));
        }
    }
    for uid in [65534, 998, 1000] {
        let exec = serde_json::json!({"record_types":["SYSCALL","EXECVE"],
            "process":{"uid":uid,"syscall":59,"arch":"c000003e"},"executable":{"path":"/usr/bin/sudo"}});
        out.push(("audit", value(exec)));
    }
    out.push(("tail", value(serde_json::json!({"line":"anything"}))));
    out
}

#[test]
fn agrees_with_the_detector_on_every_single_record_rule() {
    let mut seen = std::collections::BTreeSet::new();
    for (source, data) in inputs() {
        for verified in [true, false] {
            let finding = native_finding(&record(source, &data, verified)).unwrap();
            assert_eq!(finding.map(|f| f.rule), detector_rule(source, &data, verified), "{source} {data:?} {verified}");
            if let Some(f) = finding {
                assert!(verified, "an unverified origin never gives a finding");
                assert_eq!(f.code, f.rule.code());
                assert_eq!(f.level, f.rule.floor());
                assert_eq!((f.description, f.groups), (native_label(f.rule).description, native_label(f.rule).groups));
                seen.insert(f.rule.code());
            }
        }
    }
    let expected: std::collections::BTreeSet<_> =
        [Rule::AccountChange, Rule::TrustChange, Rule::CronSuccess, Rule::PrivilegeDenied]
            .iter()
            .map(|r| r.code())
            .collect();
    assert_eq!(seen, expected, "the rules one record can reach");
}

#[test]
fn examples_in_plain_terms() {
    let fim = value(serde_json::json!({"kind":"fim_extended","initial_baseline":false,"group":"sudoers","change":"modified"}));
    let f = native_finding(&record("fim", &fim, true)).unwrap().unwrap();
    assert_eq!((f.rule, f.level), (Rule::TrustChange, Level::High));
    let baseline = value(serde_json::json!({"kind":"fim_extended","initial_baseline":true,"group":"sudoers","change":"modified"}));
    assert_eq!(native_finding(&record("fim", &baseline, true)).unwrap(), None, "a first scan is not a change");
    let cron = value(serde_json::json!({"selector":{"identity":"verified","message_class":"cron_success"}}));
    assert_eq!(native_finding(&record("journal", &cron, true)).unwrap().map(|f| f.level), Some(Level::Low));
    let login = value(serde_json::json!({"selector":{"identity":"verified","message_class":"ssh_auth_success"}}));
    assert_eq!(native_finding(&record("journal", &login, true)).unwrap(), None, "a login alone is a correlation input");
}

#[test]
fn bounds_are_the_detectors() {
    let small = value(serde_json::json!({"record_types":["ADD_USER"]}));
    let mut r = record("audit", &small, true);
    r.asset = "";
    assert_eq!(native_finding(&r), Err(Error::Boundary));
    let long_asset = "x".repeat(129);
    r.asset = &long_asset;
    assert_eq!(native_finding(&r), Err(Error::Boundary));
    let long_source = "s".repeat(65);
    let r = NativeRecord { source: &long_source, ..record("audit", &small, true) };
    assert_eq!(native_finding(&r), Err(Error::Boundary));
    let r = NativeRecord { event_seconds: i64::MAX as u64 + 1, ..record("audit", &small, true) };
    assert_eq!(native_finding(&r), Err(Error::Boundary));
    let big = value(serde_json::json!({"record_types":["ADD_USER"],"pad":"p".repeat(MAX_EVENT_BYTES)}));
    assert_eq!(native_finding(&record("audit", &big, true)), Err(Error::Boundary));
    assert!(native_finding(&record("audit", &small, true)).unwrap().is_some());
}

const ALLOWED_GROUPS: &[&str] = &[
    "login",
    "login_failure",
    "session",
    "sudo",
    "account",
    "file_change",
    "process",
    "web",
    "network",
    "vulnerability",
    "sensor_health",
    "system",
    "self_test",
];

#[test]
fn every_native_rule_has_a_valid_label() {
    let mut descriptions = std::collections::BTreeSet::new();
    for rule in RULES {
        let label = native_label(rule);
        let d = label.description;
        assert!(!d.is_empty() && d.len() <= 90, "{d}");
        assert!(d.chars().next().is_some_and(char::is_uppercase) && d.ends_with('.'), "{d}");
        assert!(!d.contains('\n') && !d.chars().any(|c| c.is_ascii_digit()), "{d}");
        assert!((1..=3).contains(&label.groups.len()));
        let mut seen = std::collections::BTreeSet::new();
        for g in label.groups {
            assert!(ALLOWED_GROUPS.contains(g), "{g}");
            assert!(seen.insert(g));
        }
        assert!(descriptions.insert(d), "labels are distinct");
    }
}
