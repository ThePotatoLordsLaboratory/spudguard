//! Tests for the opt-in release change-impact and onboarding projection and its panel.
//! Fixtures use neutral labels and made-up digests only.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;
use crate::views::release_onboarding::{MAX_RELEASE_ONBOARDING_HTML_BYTES, render_release_onboarding};

fn h(c: char) -> String {
    c.to_string().repeat(64)
}

fn r(id: &str, c: char) -> Value {
    json!({"id": id, "sha256": h(c)})
}

fn change() -> Value {
    json!({
        "role": "manager",
        "current": {"commit": "1111111", "artifact_sha256": h('a'), "schema_version": 4, "rule_version": 7, "checkpoint_version": 2},
        "candidate": {"commit": "2222222", "artifact_sha256": h('b'), "schema_version": 5, "rule_version": 8, "checkpoint_version": 2},
        "compat": {"schema": "one_way", "rules": "two_way", "checkpoint": "unchanged"},
        "backup": {"receipt": r("backup-pre-upgrade", 'c'), "verified": true, "covers_commit": "1111111", "covers_artifact_sha256": h('a')},
        "services": [
            {"name": "spud-manager", "effect": "restarted"},
            {"name": "spud-console", "effect": "untouched"},
            {"name": "spud-gateway", "effect": "reloaded"}
        ],
        "dependencies": [
            {"name": "store-restore", "check": "passed", "receipt": r("restore-drill", 'd')},
            {"name": "gateway-reconnect", "check": "passed", "receipt": r("reconnect-drill", 'e')}
        ],
        "rollback": {"target_commit": "1111111", "rehearsal_receipt": r("rollback-rehearsal", 'f')},
        "evidence": {"implemented": r("impl", '1'), "reviewed": r("review", '2'), "qualified": r("qual", '3')}
    })
}

fn item(state: &str, receipt: Option<Value>) -> Value {
    match receipt {
        Some(rc) => json!({"state": state, "receipt": rc}),
        None => json!({"state": state}),
    }
}

fn target(label: &str, role: &str) -> Value {
    json!({
        "label": label,
        "role": role,
        "custody": item("observed", Some(r("custody", '4'))),
        "qualification": item("observed", Some(r("qualify", '5'))),
        "telemetry": item("observed", Some(r("telemetry", '6'))),
        "black_box": if role == "sensor" { item("observed", Some(r("box", '7'))) } else { item("not_applicable", None) },
        "gates": [{"name": "custody-review", "state": "cleared", "receipt": r("gate", '8')}]
    })
}

fn doc() -> Value {
    json!({
        "schema": INPUT_SCHEMA,
        "change_impact": change(),
        "onboarding": {"targets": [target("sensor-b", "sensor"), target("manager-a", "manager")]}
    })
}

fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

fn run(v: &Value) -> std::result::Result<Summary, &'static str> {
    project(&bytes(v)).map_err(|e| e.code())
}

fn set(v: &mut Value, pointer: &str, value: Value) {
    *v.pointer_mut(pointer).unwrap() = value;
}

fn ci(s: &Summary) -> &ChangeImpact {
    s.change_impact().unwrap()
}

#[test]
fn a_valid_document_projects_every_part() {
    let s = run(&doc()).unwrap();
    let c = ci(&s);
    assert_eq!(c.role, Role::Manager);
    assert_eq!(c.backup_state(), BackupState::Verified);
    assert_eq!(c.qualification(), Qualification::Qualified);
    assert_eq!(c.hazards(), [Hazard::OneWayNeedsRestore { kind: StateKind::Schema }]);
    assert_eq!(c.transitions.len(), 2);
    assert_eq!(c.transitions[0].direction, Direction::UpgradeOneWay);
    assert_eq!(c.transitions[1].kind, StateKind::Rules);
    let services: Vec<_> = c.services.iter().map(|s| (s.name.as_str(), s.effect)).collect();
    assert_eq!(services, [
        ("spud-console", ServiceEffect::Untouched),
        ("spud-gateway", ServiceEffect::Reloaded),
        ("spud-manager", ServiceEffect::Restarted)
    ]);
    let o = s.onboarding().unwrap();
    let labels: Vec<_> = o.targets().iter().map(|t| t.label.as_str()).collect();
    assert_eq!(labels, ["manager-a", "sensor-b"]);
    assert!(o.targets().iter().all(|t| t.state() == TargetState::Observed));
    assert_eq!(o.targets()[0].black_box.state, ItemState::NotApplicable);
    assert!(is_sha256_hex(s.digest()));
}

#[test]
fn a_one_way_upgrade_without_a_verified_bound_backup_is_unqualified() {
    // No backup receipt at all.
    let mut v = doc();
    v["change_impact"].as_object_mut().unwrap().remove("backup");
    let s = run(&v).unwrap();
    assert_eq!(ci(&s).backup_state(), BackupState::Missing);
    assert_eq!(ci(&s).qualification(), Qualification::Unqualified);
    assert!(ci(&s).hazards().contains(&Hazard::OneWayWithoutVerifiedBackup { kind: StateKind::Schema }));

    // A receipt that is not verified.
    let mut v = doc();
    set(&mut v, "/change_impact/backup/verified", json!(false));
    let s = run(&v).unwrap();
    assert_eq!(ci(&s).backup_state(), BackupState::Unqualified);
    assert_eq!(ci(&s).qualification(), Qualification::Unqualified);

    // Verified, but bound to another commit or another artifact: identity, never order.
    for (p, val) in [("/change_impact/backup/covers_commit", json!("2222222")),
                     ("/change_impact/backup/covers_artifact_sha256", json!(h('b')))] {
        let mut v = doc();
        set(&mut v, p, val);
        let s = run(&v).unwrap();
        assert_eq!(ci(&s).backup_state(), BackupState::Unqualified, "{p}");
        assert_eq!(ci(&s).qualification(), Qualification::Unqualified, "{p}");
    }

    // A two-way upgrade with no backup is not held by the backup rule.
    let mut v = doc();
    set(&mut v, "/change_impact/compat/schema", json!("two_way"));
    v["change_impact"].as_object_mut().unwrap().remove("backup");
    let s = run(&v).unwrap();
    assert_eq!(ci(&s).backup_state(), BackupState::Missing);
    assert_eq!(ci(&s).qualification(), Qualification::Qualified);
    assert!(ci(&s).hazards().is_empty());
}

#[test]
fn missing_receipts_lower_the_reading_or_are_refused() {
    // Qualification is cumulative and never higher than the receipts.
    let mut v = doc();
    v["change_impact"]["evidence"] = json!({});
    assert_eq!(ci(&run(&v).unwrap()).qualification(), Qualification::Missing);
    v["change_impact"]["evidence"] = json!({"implemented": r("impl", '1')});
    assert_eq!(ci(&run(&v).unwrap()).qualification(), Qualification::Implemented);
    v["change_impact"]["evidence"] = json!({"implemented": r("impl", '1'), "reviewed": r("rev", '2')});
    assert_eq!(ci(&run(&v).unwrap()).qualification(), Qualification::Reviewed);
    for ev in [json!({"reviewed": r("rev", '2')}), json!({"implemented": r("impl", '1'), "qualified": r("q", '3')})] {
        v["change_impact"]["evidence"] = ev;
        assert_eq!(run(&v).unwrap_err(), "release_onboarding_contradiction");
    }
    // Missing implementation stays "missing" even with blocking hazards.
    let mut v = doc();
    v["change_impact"]["evidence"] = json!({});
    v["change_impact"].as_object_mut().unwrap().remove("backup");
    assert_eq!(ci(&run(&v).unwrap()).qualification(), Qualification::Missing);

    // No rollback rehearsal is a caution only.
    let mut v = doc();
    v["change_impact"]["rollback"].as_object_mut().unwrap().remove("rehearsal_receipt");
    let s = run(&v).unwrap();
    assert!(ci(&s).hazards().contains(&Hazard::RollbackNotRehearsed));
    assert_eq!(ci(&s).qualification(), Qualification::Qualified);

    // Onboarding items.
    let mut v = doc();
    set(&mut v, "/onboarding/targets/0/telemetry", item("missing", None));
    let s = run(&v).unwrap();
    assert_eq!(s.onboarding().unwrap().targets()[1].state(), TargetState::Missing);
    set(&mut v, "/onboarding/targets/0/telemetry", item("unqualified", None));
    assert_eq!(run(&v).unwrap().onboarding().unwrap().targets()[1].state(), TargetState::Unqualified);
    let mut v = doc();
    set(&mut v, "/onboarding/targets/1/gates/0", json!({"name": "first-look", "state": "open"}));
    let s = run(&v).unwrap();
    assert_eq!(s.onboarding().unwrap().targets()[0].state(), TargetState::Unqualified);

    for (p, val) in [
        ("/onboarding/targets/0/custody", item("observed", None)),
        ("/onboarding/targets/0/custody", item("missing", Some(r("x", '9')))),
        ("/onboarding/targets/0/black_box", item("not_applicable", None)),
        ("/onboarding/targets/1/custody", item("not_applicable", None)),
        ("/onboarding/targets/0/gates/0", json!({"name": "g", "state": "cleared"})),
        ("/change_impact/dependencies/0", json!({"name": "x", "check": "passed"})),
        ("/change_impact/dependencies/0", json!({"name": "x", "check": "not_run", "receipt": r("y", '9')})),
    ] {
        let mut v = doc();
        set(&mut v, p, val);
        assert_eq!(run(&v).unwrap_err(), "release_onboarding_contradiction", "{p}");
    }
}

#[test]
fn hazards_hold_the_change_at_unqualified() {
    let cases: [(&str, Value, Hazard); 4] = [
        ("/change_impact/dependencies/0", json!({"name": "store-restore", "check": "failed"}),
            Hazard::DependencyFailed { name: "store-restore".into() }),
        ("/change_impact/dependencies/0", json!({"name": "store-restore", "check": "not_run"}),
            Hazard::DependencyNotRun { name: "store-restore".into() }),
        ("/change_impact/rollback/target_commit", json!("3333333"), Hazard::RollbackTargetNotCurrent),
        ("/change_impact/candidate/rule_version", json!(6), Hazard::Downgrade { kind: StateKind::Rules }),
    ];
    for (p, val, hazard) in cases {
        let mut v = doc();
        set(&mut v, p, val);
        let s = run(&v).unwrap();
        assert!(hazard.blocking());
        assert!(ci(&s).hazards().contains(&hazard), "{p}");
        assert_eq!(ci(&s).qualification(), Qualification::Unqualified, "{p}");
    }
}

#[test]
fn contradictory_descriptors_are_refused() {
    for (p, val) in [
        ("/change_impact/candidate/commit", json!("1111111")),
        ("/change_impact/candidate/artifact_sha256", json!(h('a'))),
        ("/change_impact/compat/checkpoint", json!("two_way")),
        ("/change_impact/compat/schema", json!("unchanged")),
    ] {
        let mut v = doc();
        set(&mut v, p, val);
        assert_eq!(run(&v).unwrap_err(), "release_onboarding_contradiction", "{p}");
    }
    let mut v = doc();
    set(&mut v, "/change_impact/candidate/schema_version", json!(3));
    assert_eq!(run(&v).unwrap_err(), "release_onboarding_contradiction", "one-way downgrade");
    // Duplicates.
    let mut v = doc();
    set(&mut v, "/change_impact/services/1/name", json!("spud-manager"));
    assert_eq!(run(&v).unwrap_err(), "release_onboarding_contradiction");
    let mut v = doc();
    set(&mut v, "/onboarding/targets/1/label", json!("sensor-b"));
    assert_eq!(run(&v).unwrap_err(), "release_onboarding_contradiction");
    let mut v = doc();
    let gate = v["onboarding"]["targets"][0]["gates"][0].clone();
    v["onboarding"]["targets"][0]["gates"].as_array_mut().unwrap().push(gate);
    assert_eq!(run(&v).unwrap_err(), "release_onboarding_contradiction");
}

#[test]
fn hostile_or_private_looking_text_is_refused_at_the_grammar() {
    let long = "a".repeat(MAX_NAME_BYTES + 1);
    let hostile = [
        "<script>alert(1)</script>", "a\"onmouseover=x", "x\u{202e}y", "x\u{200b}y", "x\u{1b}[31m", "x\ny",
        "192.0.2.10", "198-51-100-7.example", "host.test", "2001:db8::1", "/var/lib/x", "Upper", "12345",
        "", "-lead", "é", long.as_str(),
    ];
    for bad in hostile {
        for p in ["/onboarding/targets/0/label", "/onboarding/targets/0/gates/0/name",
                  "/change_impact/services/0/name", "/change_impact/dependencies/0/name"] {
            let mut v = doc();
            set(&mut v, p, json!(bad));
            let err = run(&v).unwrap_err();
            assert!(err == "release_onboarding_identifier" || err == "release_onboarding_input_bound", "{p} {bad:?} {err}");
        }
    }
    for bad in ["../x", "a/b", "id with space", "<b>", "123", "x\u{2066}"] {
        let mut v = doc();
        set(&mut v, "/change_impact/evidence/implemented/id", json!(bad));
        assert_eq!(run(&v).unwrap_err(), "release_onboarding_identifier", "{bad:?}");
    }
    let upper = h('A');
    for (p, bad) in [("/change_impact/current/commit", "ABCDEF1"), ("/change_impact/current/commit", "123456"),
                     ("/change_impact/current/artifact_sha256", "g"), ("/change_impact/evidence/implemented/sha256", upper.as_str())] {
        let mut v = doc();
        set(&mut v, p, json!(bad));
        assert_eq!(run(&v).unwrap_err(), "release_onboarding_identifier", "{p}");
    }
}

#[test]
fn unknown_fields_floats_and_wrong_types_are_refused() {
    for p in ["", "/change_impact", "/change_impact/current", "/change_impact/compat", "/change_impact/backup",
              "/change_impact/services/0", "/change_impact/dependencies/0", "/change_impact/rollback",
              "/change_impact/evidence", "/change_impact/evidence/implemented", "/onboarding",
              "/onboarding/targets/0", "/onboarding/targets/0/custody", "/onboarding/targets/0/gates/0"] {
        let mut v = doc();
        v.pointer_mut(p).unwrap().as_object_mut().unwrap().insert("deployed".into(), json!(true));
        assert_eq!(run(&v).unwrap_err(), "release_onboarding_input_format", "{p}");
    }
    for (p, val) in [
        ("/change_impact/role", json!("root")),
        ("/change_impact/services/0/effect", json!("stopped")),
        ("/onboarding/targets/0/custody/state", json!("deployed")),
        ("/change_impact/current/schema_version", json!(-1)),
        ("/change_impact/current/schema_version", json!("4")),
        ("/change_impact/current/schema_version", json!(4_294_967_296_u64)),
        ("/change_impact/backup/verified", json!("true")),
    ] {
        let mut v = doc();
        set(&mut v, p, val);
        assert_eq!(run(&v).unwrap_err(), "release_onboarding_input_format", "{p}");
    }
    let text = String::from_utf8(bytes(&doc())).unwrap().replace("\"schema_version\":4", "\"schema_version\":4.0");
    assert_eq!(project(text.as_bytes()).unwrap_err().code(), "release_onboarding_input_format");
    let dup = format!("{{\"schema\":\"{INPUT_SCHEMA}\",\"schema\":\"{INPUT_SCHEMA}\"}}");
    assert_eq!(project(dup.as_bytes()).unwrap_err().code(), "release_onboarding_input_format");
    assert_eq!(project(b"\xef\xbb\xbf{}").unwrap_err().code(), "release_onboarding_input_format");
    assert_eq!(project(b"{} trailing").unwrap_err().code(), "release_onboarding_input_format");
    let mut v = doc();
    set(&mut v, "/schema", json!("spudguard.release_onboarding_input/v2"));
    assert_eq!(run(&v).unwrap_err(), "release_onboarding_unsupported");
    assert_eq!(run(&json!({"schema": INPUT_SCHEMA})).unwrap_err(), "release_onboarding_empty");
    assert_eq!(run(&json!({"schema": INPUT_SCHEMA, "onboarding": {"targets": []}})).unwrap_err(), "release_onboarding_empty");
}

#[test]
fn oversized_inputs_are_refused_before_projection() {
    let mut big = bytes(&doc());
    big.resize(MAX_INPUT_BYTES + 1, b' ');
    assert_eq!(project(&big).unwrap_err().code(), "release_onboarding_input_bound");
    // Over the per-list limits, inside the parser's container budget.
    let mut v = doc();
    v["onboarding"]["targets"] = Value::Array((0..=MAX_TARGETS).map(|i| target(&format!("t{i}"), "sensor")).collect());
    assert_eq!(run(&v).unwrap_err(), "release_onboarding_input_bound");
    let mut v = doc();
    v["onboarding"]["targets"][0]["gates"] =
        Value::Array((0..=MAX_GATES).map(|i| json!({"name": format!("g{i}"), "state": "open"})).collect());
    assert_eq!(run(&v).unwrap_err(), "release_onboarding_input_bound");
    let mut v = doc();
    v["change_impact"]["services"] =
        Value::Array((0..=MAX_SERVICES).map(|i| json!({"name": format!("s{i}"), "effect": "untouched"})).collect());
    assert_eq!(run(&v).unwrap_err(), "release_onboarding_input_bound");
    // Over the parser's own budgets: a long string, a long list, deep nesting.
    let mut v = doc();
    set(&mut v, "/onboarding/targets/0/label", json!("a".repeat(200)));
    assert_eq!(run(&v).unwrap_err(), "release_onboarding_input_bound");
    let mut v = doc();
    v["change_impact"]["services"] =
        Value::Array((0..100).map(|i| json!({"name": format!("s{i}"), "effect": "untouched"})).collect());
    assert_eq!(run(&v).unwrap_err(), "release_onboarding_input_bound");
    let deep = format!("{{\"schema\":\"{INPUT_SCHEMA}\",\"onboarding\":{}{}}}", "[".repeat(20), "]".repeat(20));
    assert_eq!(project(deep.as_bytes()).unwrap_err().code(), "release_onboarding_input_bound");
}

#[test]
fn the_projection_is_deterministic_and_canonical() {
    let a = run(&doc()).unwrap();
    // Reorder every list and every object's keys.
    let mut v = doc();
    for p in ["/change_impact/services", "/change_impact/dependencies", "/onboarding/targets"] {
        v.pointer_mut(p).unwrap().as_array_mut().unwrap().reverse();
    }
    let reordered: Value = serde_json::from_str(&reverse_keys(&v)).unwrap();
    let b = run(&reordered).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.to_json().unwrap(), b.to_json().unwrap());
    // Whitespace makes no difference.
    let pretty = serde_json::to_vec_pretty(&doc()).unwrap();
    assert_eq!(project(&pretty).unwrap().digest(), a.digest());
    // The digest is the SHA-256 of the canonical body, and it is carried in the JSON form.
    let body = serde_json::to_vec(&super::body(a.change_impact(), a.onboarding())).unwrap();
    assert_eq!(a.digest(), hex::encode(Sha256::digest(&body)));
    let out: Value = serde_json::from_str(&a.to_json().unwrap()).unwrap();
    assert_eq!(out["sha256"], json!(a.digest()));
    assert_eq!(out["schema"], json!(SUMMARY_SCHEMA));
    assert_eq!(out["limits"], json!(LIMITS_TEXT));
    assert_eq!(out["change_impact"]["qualification"], json!("qualified"));
    assert_eq!(out["onboarding"]["targets"][0]["label"], json!("manager-a"));
    // A changed receipt hash changes the digest.
    let mut v = doc();
    set(&mut v, "/onboarding/targets/0/custody/receipt/sha256", json!(h('0')));
    assert_ne!(run(&v).unwrap().digest(), a.digest());
}

fn reverse_keys(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let parts: Vec<String> =
                m.iter().rev().map(|(k, x)| format!("{}:{}", serde_json::to_string(k).unwrap(), reverse_keys(x))).collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(reverse_keys).collect::<Vec<_>>().join(",")),
        other => other.to_string(),
    }
}

fn assert_clean_html(html: &str) {
    for forbidden in ["<script", "<style", " style=", "<a ", "href", "http:", "https:", "<form", "<input", "<button",
                      "<img", "<iframe", "onerror", "onload", "onclick", "onmouseover", "javascript:", "deployed", "Deployed", " safe", "Safe", "healthy"] {
        assert!(!html.contains(forbidden), "{forbidden}");
    }
}

#[test]
fn the_panel_shows_the_readings_and_nothing_executable() {
    let s = run(&doc()).unwrap();
    let html = render_release_onboarding(Some(&s)).into_string();
    assert_clean_html(&html);
    let (ha, hb) = (h('a'), h('b'));
    for want in ["Change impact", "Onboarding", "Qualified (receipt)", "1111111", "2222222", ha.as_str(), hb.as_str(),
                 "Schema 4 to 5", "one-way upgrade", "Rules 7 to 8", "two-way upgrade",
                 "Verified receipt bound to the current commit and artifact", "spud-manager", "spud-gateway",
                 "spud-console", "Caution: Schema upgrade is one-way", "manager-a · Manager", "sensor-b · Sensor",
                 "Not applicable to this role", "custody-review · cleared", "not a live check", s.digest()] {
        assert!(html.contains(want), "{want}");
    }
    let mut v = doc();
    v["change_impact"].as_object_mut().unwrap().remove("backup");
    set(&mut v, "/onboarding/targets/1/gates/0", json!({"name": "first-look", "state": "open"}));
    let html = render_release_onboarding(Some(&run(&v).unwrap())).into_string();
    assert_clean_html(&html);
    for want in ["Unqualified: a blocking hazard is present", "Missing: no backup receipt",
                 "Blocking: Schema upgrade is one-way and no verified backup receipt", "first-look · open (blocking)",
                 "Unqualified: an item is unqualified or a gate is open"] {
        assert!(html.contains(want), "{want}");
    }
}

#[test]
fn the_panel_escapes_and_defangs_text_even_past_the_grammar() {
    // Built directly (not through the grammar) to show the view's own defence.
    let mut s = run(&doc()).unwrap();
    let evil = "<script>alert(1)</script>\u{202e}\u{200b}\u{1b}[0m\"'&";
    s.onboarding.as_mut().unwrap().targets[0].label = evil.into();
    s.onboarding.as_mut().unwrap().targets[0].gates[0].name = evil.into();
    s.change_impact.as_mut().unwrap().services[0].name = evil.into();
    s.change_impact.as_mut().unwrap().evidence.implemented.as_mut().unwrap().id = evil.into();
    s.digest = evil.into();
    let html = render_release_onboarding(Some(&s)).into_string();
    assert_clean_html(&html);
    assert!(html.contains("&lt;script&gt;"));
    for raw in ['\u{202e}', '\u{200b}', '\u{1b}'] {
        assert!(!html.contains(raw), "U+{:04X}", raw as u32);
    }
    assert!(html.contains('\u{fffd}'));
}

#[test]
fn the_largest_document_renders_within_its_ceiling() {
    let gates: Vec<Value> = (0..MAX_GATES).map(|i| json!({"name": format!("gate-{i:02}"), "state": "open"})).collect();
    let targets: Vec<Value> = (0..MAX_TARGETS)
        .map(|i| {
            let mut t = target(&format!("target-{i:02}"), "sensor");
            t["gates"] = Value::Array(gates.clone());
            t
        })
        .collect();
    let v = json!({"schema": INPUT_SCHEMA, "change_impact": change(), "onboarding": {"targets": targets}});
    assert!(bytes(&v).len() <= MAX_INPUT_BYTES, "{}", bytes(&v).len());
    let s = run(&v).unwrap();
    let html = render_release_onboarding(Some(&s)).into_string();
    assert!(html.len() <= MAX_RELEASE_ONBOARDING_HTML_BYTES, "{}", html.len());
    assert_clean_html(&html);
}

#[test]
fn off_by_default_nothing_is_projected_or_shown_and_only_the_opt_in_page_reads_it() {
    assert_eq!(summarize(None), Ok(None));
    assert!(summarize(Some(&bytes(&doc()))).unwrap().is_some());
    assert_eq!(render_release_onboarding(None).into_string(), "");
    assert_eq!(crate::api::Config::default().release_onboarding_input, None);
    // Only `opt_in.rs` reads the module (its tests check the page is a 404 while off). No other
    // route, page, overview or API source refers to it, apart from the name of the setting that
    // turns the page on and that setting's doc link.
    for (file, source) in [
        ("server.rs", include_str!("server.rs")),
        ("api.rs", include_str!("api.rs")),
        ("main.rs", include_str!("main.rs")),
        ("live.rs", include_str!("live.rs")),
        ("views/pages.rs", include_str!("views/pages.rs")),
        ("views/home.rs", include_str!("views/home.rs")),
        ("views/today.rs", include_str!("views/today.rs")),
    ] {
        let rest = source.replace("release_onboarding_input", "").replace("[`crate::release_onboarding`]", "");
        assert!(!rest.contains("release_onboarding"), "{file}");
    }
}
