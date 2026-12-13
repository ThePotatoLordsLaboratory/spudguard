#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
//! The "why not" explainer beside the routine classifiers: the closest binding of the same
//! machine, which members matched and which differed, as codes; never a value; and no
//! classification result changes. All names are made up.
use spud_ingest::binding_id::BindingKind;
use spud_ingest::routine::{self, MEMBERS, NearMiss, RoutineSite, Sessions};
use spud_ingest::site::testing::{self, ADMIN, ADMIN_IP, COLLECTOR, FINGERPRINT, MANAGER};
use spud_ingest::site::RoutineRules;
use spud_proto::{Map, Value};

fn record(json: serde_json::Value) -> Map {
    Value::try_from(json).unwrap().as_object().unwrap().clone()
}

const NAS: &str = "nas-a.example.test";

/// A sudo command line on the machine with the `admin_sudo` approval.
fn sudo(account: &str, runas: &str, command: &str) -> Map {
    record(serde_json::json!({
        "agent": {"id": "021", "name": NAS}, "location": "journald",
        "rule": {"id": "5402", "level": 3}, "decoder": {"name": "sudo"},
        "predecoder": {"hostname": NAS, "timestamp": "Nov 01 12:00:00", "program_name": "sudo"},
        "data": {"srcuser": account, "dstuser": runas, "tty": "pts/0", "pwd": "/srv/work", "command": command},
        "full_log": format!("Nov 01 12:00:00 {NAS} sudo[77]: {account} : TTY=pts/0 ; PWD=/srv/work ; USER={runas} ; COMMAND={command}")
    }))
}

/// An accepted SSH login on the machine with the `admin_ssh` approval.
fn accepted(account: &str, source: &str, key: &str) -> Map {
    record(serde_json::json!({
        "agent": {"id": "021", "name": NAS}, "location": "journald",
        "rule": {"id": "5715", "level": 3}, "decoder": {"name": "sshd"},
        "predecoder": {"hostname": NAS, "timestamp": "Nov 01 12:00:00", "program_name": "sshd"},
        "data": {"srcip": source, "dstuser": account},
        "full_log": format!("Nov 01 12:00:00 {NAS} sshd[88]: Accepted publickey for {account} from {source} port 50000 ssh2: ED25519 {key}")
    }))
}

/// The answer as text: what a caller could pass on.
fn text(n: &NearMiss) -> String {
    format!("{} {:?} {:?}", n.kind.as_str(), n.matched, n.differs)
}

fn all_codes(n: &NearMiss) {
    for code in n.matched.iter().chain(&n.differs) {
        assert!(MEMBERS.contains(code), "{code}");
    }
}

#[test]
fn a_sudo_near_miss_names_the_command_and_never_a_value() {
    let site = testing::site();
    let other = sudo(ADMIN, "root", "/usr/bin/apt-get update");
    let mut state = Sessions::new();
    // Not routine, as before.
    assert!(!routine::classify_admin(&site, &other, COLLECTOR, &Value::from(1000), Some(&mut state)).unwrap());
    let near = routine::why_not(&site, &other, COLLECTOR).unwrap();
    assert_eq!(near.kind, BindingKind::AdminSudo);
    assert_eq!(near.matched, vec!["machine", "rule", "program", "account", "run_as"]);
    assert_eq!(near.differs, vec!["command"]);
    all_codes(&near);
    let shown = text(&near);
    for value in [ADMIN, "opctl", "/opt/example", "root", "apt-get", NAS, "021"] {
        assert!(!shown.contains(value), "{value} in {shown}");
    }
    // Another account and another run-as differ too.
    let near = routine::why_not(&site, &sudo("someone", "svc-x", "/usr/bin/id"), COLLECTOR).unwrap();
    assert_eq!(near.differs, vec!["account", "run_as", "command"]);
}

#[test]
fn an_ssh_near_miss_names_the_address_and_the_key() {
    let site = testing::site();
    let near = routine::why_not(&site, &accepted(ADMIN, "198.51.100.9", "SHA256:BBBB"), COLLECTOR).unwrap();
    assert_eq!(near.kind, BindingKind::AdminSsh);
    assert_eq!(near.matched, vec!["machine", "rule", "program", "account"]);
    assert_eq!(near.differs, vec!["source_address", "key"]);
    assert!(!text(&near).contains(ADMIN_IP) && !text(&near).contains(FINGERPRINT));
    // The exact approval: it is routine, and every static member matches.
    let exact = accepted(ADMIN, ADMIN_IP, FINGERPRINT);
    let mut state = Sessions::new();
    assert!(routine::classify_admin(&site, &exact, COLLECTOR, &Value::from(1000), Some(&mut state)).unwrap());
    assert!(routine::why_not(&site, &exact, COLLECTOR).unwrap().differs.is_empty());
}

#[test]
fn no_binding_of_that_machine_and_kind_is_no_answer() {
    let site = testing::site();
    // A machine with no binding at all.
    let mut elsewhere = sudo(ADMIN, "root", "/usr/bin/id");
    elsewhere.insert("agent".into(), Value::try_from(serde_json::json!({"id": "777", "name": "other.example.test"})).unwrap());
    assert_eq!(routine::why_not(&site, &elsewhere, COLLECTOR), None);
    // Another collector.
    assert_eq!(routine::why_not(&site, &sudo(ADMIN, "root", "/usr/bin/id"), "other.collector"), None);
    // An unconfigured site.
    assert_eq!(routine::why_not(&RoutineSite::default(), &sudo(ADMIN, "root", "/usr/bin/id"), COLLECTOR), None);
}

#[test]
fn a_scheduled_run_with_a_terminal_differs_in_its_line_only() {
    let rules = RoutineRules { service_sudo: vec![testing::service_binding()], ..testing::rules() };
    let site = RoutineSite::new(COLLECTOR, MANAGER, rules).unwrap();
    let b = testing::service_binding();
    let host = b.host.as_str();
    let message = format!("{} : TTY=pts/3 ; PWD={} ; USER={} ; COMMAND={}", b.account, b.cwd, b.runas, b.command);
    let line = record(serde_json::json!({
        "agent": {"id": b.agent_id, "name": host}, "location": "journald",
        "rule": {"id": "5402", "level": 3}, "decoder": {"name": "sudo"},
        "predecoder": {"hostname": host, "timestamp": "Nov 01 12:00:00", "program_name": "sudo"},
        "data": {"srcuser": b.account, "dstuser": b.runas, "pwd": b.cwd, "command": b.command, "tty": "pts/3"},
        "full_log": format!("Nov 01 12:00:00 {host} sudo[9]: {message}")
    }));
    let mut state = Sessions::new();
    assert!(routine::classify_sessions_binding(&site, &line, COLLECTOR, &Value::from(1000), &mut state).unwrap().is_none());
    let near = routine::why_not(&site, &line, COLLECTOR).unwrap();
    assert_eq!(near.kind, BindingKind::ServiceSudo);
    assert_eq!(near.differs, vec!["line"]);
    for value in [b.account.as_str(), b.runas.as_str(), b.cwd.as_str(), b.command.as_str()] {
        assert!(!text(&near).contains(value));
    }
}

/// Every classification of the existing vectors is the same with the explainer called before,
/// between and after: the explainer is read-only and decides nothing.
#[test]
fn every_existing_classification_result_is_unchanged() {
    let site = testing::site();
    let service = RoutineSite::new(
        COLLECTOR,
        MANAGER,
        RoutineRules { service_sudo: vec![testing::service_binding()], ..testing::rules() },
    )
    .unwrap();
    let vectors =
        spud_proto::strict::parse(include_bytes!("r2_vectors.json"), &spud_proto::strict::Limits::FIXTURE).unwrap();
    let mut records: Vec<(String, Map)> = Vec::new();
    for case in vectors.get("cases").unwrap().as_array().unwrap() {
        records.push((case.get("collector").unwrap().as_str().unwrap().to_owned(), case.get("record").unwrap().as_object().unwrap().clone()));
    }
    records.push((COLLECTOR.into(), sudo(ADMIN, "root", "/usr/bin/apt-get update")));
    records.push((COLLECTOR.into(), accepted(ADMIN, ADMIN_IP, FINGERPRINT)));
    records.push((COLLECTOR.into(), accepted(ADMIN, "198.51.100.9", "SHA256:BBBB")));
    type Out = (String, String, String, String, String, String);
    let classify = |site: &RoutineSite, collector: &str, r: &Map| -> Out {
        let at = Value::from(1000);
        let mut admin = Sessions::new();
        let mut sessions = Sessions::new();
        (
            format!("{:?}", routine::classify_admin_binding(site, r, collector, &at, Some(&mut admin))),
            format!("{admin:?}"),
            format!("{:?}", routine::classify_sessions_binding(site, r, collector, &at, &mut sessions)),
            format!("{:?}", routine::routine_integration_session_binding(site, r, collector)),
            format!("{:?}", routine::classify_audit_binding(site, &Value::Object(r.clone()), collector)),
            format!("{:?}", routine::classify_package_binding(site, r, collector)),
        )
    };
    let mut answered = 0;
    for site in [&site, &service] {
        for (collector, r) in &records {
            let before = classify(site, collector, r);
            let copy = r.clone();
            let near = routine::why_not(site, r, collector);
            assert_eq!(*r, copy, "the record is not changed");
            if let Some(n) = &near {
                all_codes(n);
                answered += 1;
            }
            assert_eq!(classify(site, collector, r), before, "the explainer changed a classification");
            assert_eq!(routine::why_not(site, r, collector), near, "the explainer answers the same every time");
        }
    }
    assert!(answered > 0);
}
