//! Material uncertainties: full path viability, exact diffs, immutable input, and capability confinement.
#![forbid(unsafe_code)]
use spud_proto::types::Timestamp;
use spudd::shadow::{self, EventResult};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
static SITE: std::sync::LazyLock<spudd::site::SiteConfig> = std::sync::LazyLock::new(spudd::site::testing::site);
fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let input = dir.path().join("input");
    fs::create_dir(&input).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/shadow");
    for name in ["alerts.json", "python.jsonl"] {
        fs::copy(source.join(name), input.join(name)).unwrap();
    }
    let output = dir.path().join("output");
    (dir, input, output)
}
fn now() -> Timestamp {
    Timestamp::from_secs(1800000300).unwrap()
}
#[test]
fn end_to_end_retained_fixture_python_parity_reports_every_difference() {
    let (_d, input, output) = setup();
    let r = shadow::run(&input, &output, None, SITE.collector_id(), &SITE, now()).unwrap();
    assert_eq!(r.events.len(), 10);
    assert_eq!(r.events.iter().filter(|e| e.case_created).count(), 8);
    assert_eq!(r.events.iter().filter(|e| e.routine_retained).count(), 1);
    assert_eq!(r.reviewed, 8);
    assert_eq!(r.incomplete, 0);
    assert!(r.parity_checked);
    assert!(r.differences.iter().all(|d| matches!(d.field.as_str(), "rule_ids" | "rule_severity")));
    assert_eq!(r.differences.len(), 18);
    assert!(output.join("report.json").is_file());
    assert_eq!(fs::metadata(output).unwrap().permissions().mode() & 0o777, 0o700);
}
#[test]
fn shadow_opens_input_read_only_and_preserves_bytes_and_permissions() {
    let (_d, input, output) = setup();
    let file = input.join("alerts.json");
    let original = fs::read(&file).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
    shadow::run(&input, &output, None, SITE.collector_id(), &SITE, now()).unwrap();
    assert_eq!(fs::read(&file).unwrap(), original);
    assert_eq!(fs::metadata(file).unwrap().permissions().mode() & 0o777, 0o400);
    assert_eq!(fs::read_dir(input).unwrap().count(), 2);
}
#[test]
fn shadow_has_file_notifications_only() {
    let (_d, input, output) = setup();
    let r = shadow::run(&input, &output, None, SITE.collector_id(), &SITE, now()).unwrap();
    assert_eq!(r.notification_transport, "private_file_only");
    let bytes = fs::read(output.join("notifications.json")).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["real_publication_verified"], false);
    assert!(v["records"].as_array().unwrap().iter().all(|r| r["attempts"] == 0));
}
#[test]
fn shadow_has_no_response_or_quarantine_calls() {
    let (_d, input, output) = setup();
    let r = shadow::run(&input, &output, None, SITE.collector_id(), &SITE, now()).unwrap();
    assert_eq!(r.execution, "none");
    assert_eq!(r.model_transport, "fake_only");
    // Scope has no response/quarantine callback and never constructs those clients.
    let source = include_str!("../src/shadow.rs");
    assert!(!source.contains("spud_response::"));
    assert!(!source.contains("spud_execd::"));
}
#[test]
fn shadow_refuses_production_and_existing_output_paths() {
    let (_d, input, output) = setup();
    assert!(shadow::run(&input, Path::new("/var/lib/spudguard/shadow"), None, "fixture", &SITE, now()).is_err());
    fs::create_dir(&output).unwrap();
    fs::write(output.join("sentinel"), b"preserve").unwrap();
    assert!(shadow::run(&input, &output, None, "fixture", &SITE, now()).is_err());
    assert_eq!(fs::read(output.join("sentinel")).unwrap(), b"preserve");
    assert!(shadow::run(&input, &input.join("nested"), None, "fixture", &SITE, now()).is_err());
}
#[test]
fn symlink_and_sqlite_inputs_refused() {
    let (_d, input, output) = setup();
    fs::rename(input.join("alerts.json"), input.join("real")).unwrap();
    std::os::unix::fs::symlink(input.join("real"), input.join("alerts.json")).unwrap();
    assert!(shadow::run(&input, &output, None, "fixture", &SITE, now()).is_err());
    fs::remove_file(input.join("alerts.json")).unwrap();
    fs::write(input.join("alerts.json"), b"SQLite format 3\0").unwrap();
    assert!(shadow::run(&input, &output, None, "fixture", &SITE, now()).is_err());
}
#[test]
fn parity_does_not_hide_missing_duplicate_or_field_differences() {
    let e = EventResult {
        source_digest: "a".repeat(64),
        admission: "accepted".into(),
        case_created: true,
        routine_retained: false,
        severity: "high".into(),
        rule_ids: vec!["1".into()],
        rule_severity: Some("high".into()),
    };
    let mut p = e.clone();
    p.admission = "routine".into();
    p.case_created = false;
    p.routine_retained = true;
    p.severity = "low".into();
    p.rule_ids.clear();
    let differences = shadow::compare(&[e.clone(), e.clone()], &[p]);
    assert_eq!(differences.len(), 7);
    assert_eq!(shadow::compare(&[], &[e]).len(), 2);
}
#[test]
fn flow_and_protocol_records_reach_case_evidence_and_strict_review() {
    let (_d, input, output) = setup();
    let first: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/shadow/python.jsonl").lines().next().unwrap()).unwrap();
    let digest = first["source_digest"].as_str().unwrap();
    let flow = serde_json::json!({"source_digest":digest,"record":{"src_addr":"192.0.2.1","dst_addr":"192.0.2.2","dst_port":443,"bytes":100,"proto":"TCP","src_mac":"00:00:00:00:00:00"}});
    let protocol = serde_json::json!({"source_digest":digest,"record":{"schema_version":1,"kind":"conn","ts":1800000000,"uid":"C1","orig_h":"192.0.2.1","orig_p":50000,"resp_h":"192.0.2.2","resp_p":443,"transport":"tcp"}});
    fs::write(input.join("flows.jsonl"), format!("{flow}\n")).unwrap();
    fs::write(input.join("protocol.jsonl"), format!("{protocol}\n")).unwrap();
    struct Lookup(std::cell::Cell<usize>);
    impl spud_intel::IntelLookup for Lookup {
        fn match_ip(&self, _: &spud_intel::Observation, _: i64) -> Vec<spud_intel::MatchContext> {
            self.0.set(self.0.get() + 1);
            Vec::new()
        }
        fn kev(&self, _: &str, _: i64) -> Vec<spud_intel::KevContext> {
            Vec::new()
        }
    }
    let lookup = Lookup(std::cell::Cell::new(0));
    let report = shadow::run_with_intel(&input, &output, None, SITE.collector_id(), &SITE, now(), &lookup).unwrap();
    assert!(lookup.0.get() >= 4);
    assert_eq!(report.evidence_records, 2);
    assert_eq!(report.reviewed, 8);
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(output.join("offline-manager-shadow/offline-queue.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let result: String = db
        .query_row(
            "SELECT result FROM events WHERE json_array_length(json_extract(result,'$.context_evidence_ids'))=2",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(result.contains("investigated"));
}
#[test]
fn model_quota_retains_excess_cases_as_incomplete() {
    let (_d, input, output) = setup();
    let first = fs::read_to_string(input.join("alerts.json")).unwrap();
    let mut record: serde_json::Value = serde_json::from_str(first.lines().next().unwrap()).unwrap();
    let mut lines = String::new();
    for i in 0..12 {
        record["full_log"] = format!("synthetic quota event {i}").into();
        lines.push_str(&format!("{record}\n"));
    }
    fs::write(input.join("alerts.json"), lines).unwrap();
    fs::remove_file(input.join("python.jsonl")).unwrap();
    let r = shadow::run(&input, &output, None, "fixture", &SITE, now()).unwrap();
    assert_eq!(r.events.iter().filter(|e| e.case_created).count(), 12);
    assert_eq!(r.reviewed, 10);
    assert_eq!(r.model_quota_refused, 2);
}
#[test]
fn malformed_lines_are_reported_and_valid_events_continue() {
    let (_d, input, output) = setup();
    let old = fs::read_to_string(input.join("alerts.json")).unwrap();
    // The extra valid record has no Python counterpart; `{}` would now be refused by the
    // ingest normalizer (invalid_wazuh_record) instead of becoming an unmatched event.
    let extra = old.lines().next().unwrap();
    fs::write(input.join("alerts.json"), format!("{{invalid\n{{\"a\":1,\"a\":2}}\n{extra}\n{old}")).unwrap();
    let r = shadow::run(&input, &output, None, SITE.collector_id(), &SITE, now()).unwrap();
    assert_eq!(r.rejected_lines.len(), 2);
    assert_eq!(r.events.len(), 11);
    assert_eq!(r.reviewed, 8);
    assert!(r.differences.iter().any(|d| d.field == "missing_python_event"));
}
#[test]
fn configured_shadow_profiles_never_promote_their_fake_verdicts() {
    let (_d, input, output) = setup();
    let config = input.join("models.toml");
    fs::write(&config, spud_ai::profiles::DEFAULTS.replace("mode = \"active\"", "mode = \"shadow\"")).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    let r = shadow::run(&input, &output, Some(&config), SITE.collector_id(), &SITE, now()).unwrap();
    assert_eq!(r.reviewed, 0);
    assert_eq!(r.incomplete, 8);
    assert_eq!(r.events.iter().filter(|e| e.case_created).count(), 8);
}
#[test]
fn recorded_timing_is_checked_without_using_source_time_as_manager_clock() {
    let (_d, input, output) = setup();
    let timeline: Vec<_> = (0..10).map(|i| format!("{{\"processing_seconds\":{}}}\n", 1800000300 + i)).collect();
    fs::write(input.join("timeline.jsonl"), timeline.concat()).unwrap();
    let r = shadow::run(&input, &output, None, SITE.collector_id(), &SITE, now()).unwrap();
    assert!(r.recorded_timing);
    assert_eq!(r.reviewed, 8);
}
#[test]
fn cli_runs_shadow_and_reports_difference_count() {
    let (d, input, output) = setup();
    let site_dir = d.path().join("site");
    fs::create_dir(&site_dir).unwrap();
    fs::set_permissions(&site_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let site_file = site_dir.join("spudguard-site.toml");
    fs::write(&site_file, spudd::site::testing::EXAMPLE_TOML).unwrap();
    fs::set_permissions(&site_file, fs::Permissions::from_mode(0o600)).unwrap();
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_spudd"))
        .env_clear()
        .arg("--site")
        .arg(&site_file)
        .arg("--shadow")
        .arg("--input")
        .arg(&input)
        .arg("--output")
        .arg(&output)
        .arg("--now")
        .arg("1800000300")
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    assert!(String::from_utf8_lossy(&result.stdout).contains("differences=18"));
}
#[test]
fn cli_without_site_or_collector_refuses_and_unconfigured_site_retains_nothing() {
    let (_d, input, output) = setup();
    let run = |extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_spudd"))
            .env_clear()
            .args(["--shadow", "--now", "1800000300", "--input"])
            .arg(&input)
            .arg("--output")
            .arg(&output)
            .args(extra)
            .output()
            .unwrap()
    };
    let refused = run(&[]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("collector_required"));
    // An unconfigured site binds nothing: the package-update record that the example site
    // retains as routine goes to review instead.
    let r = shadow::run(&input, &output, None, SITE.collector_id(), &spudd::site::SiteConfig::unconfigured(), now())
        .unwrap();
    assert_eq!(r.events.iter().filter(|e| e.routine_retained).count(), 0);
    assert_eq!(r.events.iter().filter(|e| e.case_created).count(), 9);
}
#[test]
fn shadow_preserves_source_test_flags_in_cases() {
    let (_d, input, output) = setup();
    shadow::run(&input, &output, None, SITE.collector_id(), &SITE, now()).unwrap();
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(output.join("offline-manager-shadow/offline-queue.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let n: i64 = db
        .query_row("SELECT count(*) FROM events WHERE json_extract(body,'$.test_event')=1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
}
/// The three long-running units can be enabled: each ends with an install section that ties it to
/// the ordinary boot target, and says that enabling stays the installer's or operator's step.
#[test]
fn long_running_units_can_be_enabled_at_boot() {
    let units = Path::new(env!("CARGO_MANIFEST_DIR")).join("units");
    for name in ["spudguard-gateway.service", "spudguard-shadow.service", "spudguard-shadow-console.service"] {
        let text = fs::read_to_string(units.join(name)).unwrap();
        let install = text.split("\n[Install]\n").nth(1).unwrap_or_else(|| panic!("{name}: no [Install] section"));
        assert!(!install.contains("\n["), "{name}: [Install] is the last section");
        let lines: Vec<&str> = install.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).collect();
        assert_eq!(lines, ["WantedBy=multi-user.target"], "{name}");
        assert_eq!(text.matches("[Install]").count(), 1, "{name}");
    }
    for name in ["spudguard-gateway.service", "spudguard-shadow-console.service"] {
        let text = fs::read_to_string(units.join(name)).unwrap();
        assert!(text.contains("# Started at boot only once enabled"), "{name}");
    }
}
