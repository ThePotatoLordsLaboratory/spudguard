//! `sg-privilege-denied-v1`: a privilege tool refused a request, or `nobody` ran one.
//!
//! The first seven tests are the acceptance cases of the reviewed prototype predicate, ported
//! one for one (same fixtures, same expectations). The rest check the wiring: the collector
//! fact, the Detector, the native finding, the rule tables and settings written by a build that
//! knew seven rules.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use serde_json::{Value as Json, json};
use spud_detect::*;

const CODE: &str = "sg-privilege-denied-v1";
/// A marker standing in for command text; it must never reach a finding.
const SECRET_CMD: &str = "2F7573722F62696E2F7072696E7466207367642D30303131";

fn value(v: Json) -> spud_proto::Value {
    spud_proto::Value::try_from(v).unwrap()
}

fn event_user_cmd(res: &str) -> Json {
    json!({"record_types": ["USER_CMD"], "records": 1,
           "user_record": {"exe": "/usr/bin/sudo", "res": res, "terminal": "pts/1", "cmd": SECRET_CMD},
           "process": {"uid": 65534, "auid": 4294967295u64}})
}

fn event_exec(uid: Json, exe: &str, syscall: Json, arch: &str) -> Json {
    json!({"record_types": ["SYSCALL", "EXECVE", "CWD", "PATH", "PROCTITLE"],
           "process": {"uid": uid, "euid": 0, "auid": 4294967295u64, "success": true,
                       "syscall": syscall, "arch": arch, "key": "exec_watch"},
           "executable": {"path": exe}})
}

fn nobody_exec() -> Json {
    event_exec(json!(65534), "/usr/bin/sudo", json!(59), "x86_64")
}

fn judge(data: &Json, verified: bool) -> Option<PrivilegeDenied> {
    let found = privilege_denied("audit", &value(data.clone()), verified);
    // The collector fact and the native finding always agree with the predicate.
    let fact = collector_fact("audit", &value(data.clone()), verified);
    assert_eq!(fact == Fact::PrivilegeDenied, found.is_some(), "{data}");
    let record = NativeRecord {
        source: "audit",
        data: &value(data.clone()),
        asset: "host1",
        event_seconds: 1_800_000_000,
        origin_verified: verified,
    };
    let finding = native_finding(&record).unwrap();
    assert_eq!(finding.map(|f| f.code), found.as_ref().map(|_| CODE), "{data}");
    found
}

fn trigger(data: &Json) -> Option<&'static str> {
    judge(data, true).map(|f| f.trigger.code())
}

#[test]
fn user_cmd_failed() {
    let f = judge(&event_user_cmd("failed"), true).unwrap();
    assert_eq!(f.trigger.code(), "audit_user_cmd_failed");
    assert_eq!((Rule::PrivilegeDenied.code(), Rule::PrivilegeDenied.floor()), (CODE, Level::Medium));
    let record = value(event_user_cmd("failed"));
    let n = native_finding(&NativeRecord {
        source: "audit",
        data: &record,
        asset: "host1",
        event_seconds: 1,
        origin_verified: true,
    })
    .unwrap()
    .unwrap();
    assert_eq!((n.code, n.level, n.rule), (CODE, Level::Medium, Rule::PrivilegeDenied));
    // Command text never surfaces: not in the detail, not in the finding.
    assert!(!format!("{f:?}").contains(SECRET_CMD));
    assert!(!format!("{n:?}").contains(SECRET_CMD));
    assert_eq!((f.exe, f.acct.as_deref(), f.uid, f.auid), ("/usr/bin/sudo", None, Some(65534), Some(4_294_967_295)));
}

#[test]
fn success_and_unverified_are_silent() {
    assert_eq!(judge(&event_user_cmd("success"), true), None);
    assert_eq!(judge(&event_user_cmd("failed"), false), None);
    // Python's `origin_verified == 1` case has no Rust form: the flag is a `bool` by type.
    assert_eq!(judge(&json!({"record_types": "USER_CMD"}), true), None);
    assert_eq!(judge(&Json::Null, true), None);
    // Only an audit record: the same data under another source is not judged.
    assert_eq!(privilege_denied("journal", &value(event_user_cmd("failed")), true), None);
    assert_eq!(collector_fact("journal", &value(event_user_cmd("failed")), true), Fact::Context);
}

#[test]
fn exec_by_nobody() {
    assert_eq!(trigger(&nobody_exec()), Some("privilege_tool_by_nobody"));
    assert_eq!(
        trigger(&event_exec(json!(65534), "/usr/bin/sudo", json!(322), "c000003e")),
        Some("privilege_tool_by_nobody")
    );
    assert_eq!(
        trigger(&event_exec(json!(1000), "/usr/bin/sudo", json!(59), "x86_64")),
        None,
        "a person's account: normal sudo use"
    );
    assert_eq!(trigger(&event_exec(json!(0), "/usr/bin/sudo", json!(59), "x86_64")), None);
    assert_eq!(trigger(&event_exec(json!(65534), "/usr/bin/printf", json!(59), "x86_64")), None);
    assert_eq!(trigger(&event_exec(json!(65534), "/usr/bin/sudo", json!(2), "x86_64")), None, "not an exec group");
    let f = judge(&nobody_exec(), true).unwrap();
    assert_eq!((f.exe, f.acct, f.uid, f.euid), ("/usr/bin/sudo", None, Some(65534), Some(0)));
}

#[test]
fn b2_authorized_service_account_exec_does_not_flood() {
    // Routine sudo by service accounts (scheduled export jobs): many execs, no finding.
    for uid in [998, 33, 1, 999] {
        for _ in 0..300 {
            assert_eq!(trigger(&event_exec(json!(uid), "/usr/bin/sudo", json!(59), "x86_64")), None, "{uid}");
        }
        assert_eq!(trigger(&event_exec(json!(uid), "/usr/bin/sudo", json!(221), "c00000b7")), None, "{uid}");
    }
}

#[test]
fn b2_bool_uid_and_bool_syscall_are_rejected() {
    for uid in [json!(true), json!(false), json!("65534"), json!(65534.0)] {
        assert_eq!(trigger(&event_exec(uid.clone(), "/usr/bin/sudo", json!(59), "x86_64")), None, "{uid}");
    }
    // `true == 1` must not be an exec number (nor `true` where 59 is wanted).
    assert_eq!(trigger(&event_exec(json!(65534), "/usr/bin/sudo", json!(true), "x86_64")), None);
    assert_eq!(trigger(&event_exec(json!(65534), "/usr/bin/sudo", json!("59"), "x86_64")), None);
    let f = judge(&event_user_cmd("failed"), true).unwrap();
    assert_eq!(f.uid, Some(65534));
    let mut e = event_user_cmd("failed");
    e["process"]["uid"] = json!(true);
    assert_eq!(judge(&e, true).unwrap().uid, None, "a bool id is never reported as a uid");
}

#[test]
fn m4_aarch64_exec_matches_nobody() {
    for arch in ["aarch64", "c00000b7"] {
        for nr in [221, 281] {
            assert_eq!(
                trigger(&event_exec(json!(65534), "/usr/bin/sudo", json!(nr), arch)),
                Some("privilege_tool_by_nobody")
            );
        }
    }
    // x86_64 numbers on aarch64 (and the reverse) are not exec syscalls there.
    assert_eq!(trigger(&event_exec(json!(65534), "/usr/bin/sudo", json!(59), "c00000b7")), None);
    assert_eq!(trigger(&event_exec(json!(65534), "/usr/bin/sudo", json!(221), "c000003e")), None);
    // i386 compat, as the sensor's is_exec_syscall.
    assert!(trigger(&event_exec(json!(65534), "/usr/bin/sudo", json!(11), "40000003")).is_some());
    assert!(trigger(&event_exec(json!(65534), "/usr/bin/sudo", json!(358), "40000003")).is_some());
}

#[test]
fn b2_user_cmd_from_non_privilege_tool_is_rejected() {
    for exe in
        [json!("/usr/bin/printf"), json!("/usr/sbin/cron"), json!("/tmp/sudo"), json!("sudo"), Json::Null, json!("")]
    {
        let mut e = event_user_cmd("failed");
        e["user_record"]["exe"] = exe.clone();
        assert_eq!(judge(&e, true), None, "{exe}");
    }
    for exe in ["/usr/bin/sudo", "/bin/su", "/usr/bin/su", "/usr/bin/pkexec", "/usr/bin/doas", "/bin/sudo"] {
        let mut e = event_user_cmd("failed");
        e["user_record"]["exe"] = json!(exe);
        let f = judge(&e, true).unwrap();
        assert_eq!((f.trigger, f.exe), (PrivilegeDeniedTrigger::AuditUserCmdFailed, exe), "{exe}");
    }
}

// ------------------------------------------------------------------------------- the wiring

#[test]
fn a_person_mistyping_reaches_the_rule_only_through_the_user_cmd_record() {
    let mut e = event_user_cmd("failed");
    e["process"] = json!({"uid": 1000, "auid": 1000});
    e["user_record"]["acct"] = json!("alice");
    let f = judge(&e, true).unwrap();
    assert_eq!((f.acct.as_deref(), f.uid), (Some("alice"), Some(1000)));
    // Overlong, empty, or control-character accounts are left out rather than reported.
    for bad in ["a".repeat(65), String::new(), "alice\nbob".to_owned(), "alice\x1b[31m".to_owned()] {
        e["user_record"]["acct"] = json!(bad);
        assert_eq!(judge(&e, true).unwrap().acct, None);
    }
}

#[test]
fn a_record_that_already_gave_another_fact_keeps_it() {
    // Account management and authentication records are judged first, as before.
    let both =
        json!({"record_types": ["USER_AUTH", "USER_CMD"], "user_record": {"exe": "/usr/bin/sudo", "res": "failed"}});
    assert_eq!(collector_fact("audit", &value(both.clone()), true), Fact::AuthActivity);
    assert!(privilege_denied("audit", &value(both), true).is_some(), "the predicate itself still matches");
    let account =
        json!({"record_types": ["USER_MGMT", "USER_CMD"], "user_record": {"exe": "/usr/bin/sudo", "res": "failed"}});
    assert_eq!(collector_fact("audit", &value(account), true), Fact::AccountChange);
}

fn id(n: u8) -> Id {
    Id([n; 16])
}
struct Sink;
impl EvidenceSink for Sink {
    fn retain(&mut self, _: &Evidence) -> EvidenceAdmission {
        EvidenceAdmission::Retained
    }
}
fn event(sequence: u64, verified: bool) -> Event {
    Event {
        epoch: 1,
        boot: id(2),
        sequence,
        event_id: id(u8::try_from(sequence).unwrap()),
        event_seconds: 100 + sequence,
        cursor: sequence,
        dropped: 0,
        delivery: Delivery::Live,
        target: id(3),
        vantage: id(4),
        severity: Level::Low,
        native_context_verified: verified,
        fact: Fact::Context,
    }
}

#[test]
fn the_detector_records_it_and_its_version_can_be_deselected() {
    let data = value(event_user_cmd("failed"));
    let mut d = Detector::new(Config { rules_enabled: true, ..Config::default() }).unwrap();
    let p = d.enroll(id(1), 0, id(10), 1, id(2), 0).unwrap();
    let r =
        d.process_collector(p, event(1, true), CollectorInput { source: "audit", data: &data }, 1, &mut Sink).unwrap();
    let f = r.finding.unwrap();
    assert_eq!((f.key.rule, f.severity), (Rule::PrivilegeDenied, Level::Medium));
    // Unverified: kept as evidence, no finding.
    let r =
        d.process_collector(p, event(2, false), CollectorInput { source: "audit", data: &data }, 2, &mut Sink).unwrap();
    assert!(r.finding.is_none());
    d.select_rule_version(CODE, false).unwrap();
    let r =
        d.process_collector(p, event(3, true), CollectorInput { source: "audit", data: &data }, 3, &mut Sink).unwrap();
    assert!(r.finding.is_none(), "a deselected version records nothing");
    d.select_rule_version(CODE, true).unwrap();
    // The checkpoint of a detector with the new rule's finding restores.
    let restored =
        Detector::restore(&d.checkpoint().unwrap(), Config { rules_enabled: true, ..Config::default() }).unwrap();
    assert_eq!(restored.findings().filter(|f| f.key.rule == Rule::PrivilegeDenied).count(), 1);
}

#[test]
fn the_rule_tables_keep_the_old_indexes() {
    assert_eq!(RULE_COUNT, 8);
    assert_eq!(LEGACY_RULE_COUNT, 7);
    let old = [
        Rule::SourceLoss,
        Rule::AccountChange,
        Rule::TrustChange,
        Rule::ServicePersistence,
        Rule::DefenderFailure,
        Rule::ManagementAuth,
        Rule::CronSuccess,
    ];
    for (i, rule) in old.iter().enumerate() {
        assert_eq!((RULES[i], *rule as usize), (*rule, i), "an existing rule moved");
    }
    assert_eq!((RULES[7], Rule::PrivilegeDenied as usize), (Rule::PrivilegeDenied, 7));
    let codes: std::collections::BTreeSet<_> = RULES.iter().map(|r| r.code()).collect();
    assert_eq!(codes.len(), RULE_COUNT);
    let label = native_label(Rule::PrivilegeDenied);
    assert_eq!(label.groups, &["sudo", "login_failure"]);
    assert!(!label.description.is_empty() && label.description.len() <= 240);
    assert_eq!(serde_json::to_value(Fact::PrivilegeDenied).unwrap(), json!({"kind": "privilege_denied"}));
    assert_eq!(serde_json::from_value::<Fact>(json!({"kind": "privilege_denied"})).unwrap(), Fact::PrivilegeDenied);
}

/// Settings as a build that knew seven rules serialized them.
fn legacy_settings(selected: [bool; 7], model: [bool; 7], page: [bool; 7]) -> Json {
    let mut v = serde_json::to_value(Config::default()).unwrap();
    v["selected_versions"] = json!(selected);
    v["qualified_model"] = json!(model);
    v["qualified_page"] = json!(page);
    v
}

#[test]
fn settings_written_by_a_seven_rule_build_still_load() {
    let mut selected = [true; 7];
    selected[5] = false;
    let mut model = [false; 7];
    model[1] = true;
    let old = legacy_settings(selected, model, [false; 7]);
    // Through the strict codec the parent uses, and through serde_json.
    let bytes = spud_proto::canonical::to_vec(&value(old.clone()));
    let read: Config = spud_proto::from_slice(&bytes, &spud_proto::strict::Limits::EVENT).unwrap();
    let again: Config = serde_json::from_value(old).unwrap();
    for c in [read, again] {
        assert_eq!(c.selected_versions, [true, true, true, true, true, false, true, true], "a later rule is selected");
        assert_eq!(
            c.qualified_model,
            [false, true, false, false, false, false, false, false],
            "a later rule is not qualified"
        );
        assert_eq!(c.qualified_page, [false; 8]);
        // And it writes the bytes the seven-rule build wrote, so a digest of them still matches.
        assert_eq!(c.legacy_canonical_bytes().unwrap(), Some(bytes.clone()));
    }
    // Missing selection still means every rule.
    let mut v = serde_json::to_value(Config::default()).unwrap();
    v.as_object_mut().unwrap().remove("selected_versions");
    assert_eq!(serde_json::from_value::<Config>(v).unwrap().selected_versions, [true; 8]);
    // The current form round-trips.
    let c = Config { rules_enabled: true, qualified_page: [true; 8], ..Config::default() };
    let back: Config = serde_json::from_value(serde_json::to_value(c).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(back).unwrap(), serde_json::to_value(c).unwrap());
    // Any other length is refused.
    for n in [0usize, 6, 9] {
        let mut v = serde_json::to_value(Config::default()).unwrap();
        v["qualified_model"] = json!(vec![false; n]);
        assert!(serde_json::from_value::<Config>(v).is_err(), "{n}");
    }
}

#[test]
fn no_legacy_form_for_settings_a_seven_rule_build_could_not_write() {
    let base = Config::default();
    assert!(base.legacy_canonical_bytes().unwrap().is_some());
    let mut deselected = base;
    deselected.selected_versions[7] = false;
    let mut model = base;
    model.qualified_model[7] = true;
    let mut page = base;
    page.qualified_page[7] = true;
    for c in [deselected, model, page] {
        assert_eq!(c.legacy_canonical_bytes().unwrap(), None);
    }
    // The legacy bytes differ from the current ones only in the list lengths.
    let current = spud_proto::canonical::to_vec_serialize(&base).unwrap();
    assert_ne!(base.legacy_canonical_bytes().unwrap().unwrap(), current);
}
