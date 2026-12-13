//! `spud-flowd`: configuration, health and end-to-end tests for the service assembly.
//!
//! The loop tests drive the same `service::run_with` the binary uses, with the scripted source and
//! the manual clock, so they touch no network except in the one loopback test at the end.

mod support;

use serde_json::json;
use spud_flow::collector::Collector;
use spud_flow::config::FlowConfig;
use spud_flow::detector::{Alert, Detector};
use spud_flow::ingress::{
    AlertSink, DetectorHandler, EndReason, JsonLineHandler, ManualClock, ReceiveLoop, ScriptedSource, SystemClock,
    UdpSource,
};
use spud_flow::intel_feed::IntelTracker;
use spud_flow::output::WriteSink;
use spud_flow::output::MIN_MAX_RECORD_FILE_BYTES;
use spud_flow::service::{self, Composed, CONFIG_OK, Driver, Health, HealthWriter, ServiceConfig, StateTracker};
use spud_flow::state_file::{self, save_state, STATE_FORMAT, STATE_VERSION};
use spud_flow::site;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use support::*;

const START_UNIX: u64 = 1_793_580_000;

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

/// One accepted example configuration. Addresses are documentation ranges only.
fn example(dir: &Path) -> serde_json::Value {
    json!({
        "flow": {
            "bind": "127.0.0.1:0",
            "allowed_exporters": ["192.0.2.0/24", "198.51.100.0/24"],
            "listener_id": 1
        },
        "site": {
            "network": [
                {"cidr": "192.0.2.128/26", "name": "IoT", "untrusted": true},
                {"cidr": "198.51.100.0/25", "name": "Servers", "server": true}
            ],
            "admins": []
        },
        "alerts": dir.join("alerts.jsonl"),
        "records": dir.join("records.jsonl"),
        "health": dir.join("health.json")
    })
}

fn write_config(dir: &Path, value: &serde_json::Value) -> PathBuf {
    let path = dir.join("flowd.json");
    std::fs::write(&path, value.to_string()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn load(value: &serde_json::Value) -> Result<ServiceConfig, &'static str> {
    let dir = private_dir();
    let path = write_config(dir.path(), value);
    ServiceConfig::load(&path).map_err(|e| e.code())
}

fn health_at(now: u64) -> Health {
    Health {
        generated_at_unix: now,
        started_at_unix: 1,
        pid: 2,
        listener: "127.0.0.1:2055".to_owned(),
        stopped: false,
        datagrams: 0,
        datagrams_accepted: 0,
        datagrams_refused: 0,
        records: 0,
        templates_installed: 0,
        templates_refreshed: 0,
        suspected_missing: 0,
        unresolved_units: 0,
        sequence_uncertain: 0,
        socket_drops: 0,
        queue_drops: 0,
        socket_drops_status: "unknown",
        socket_receive_queue_bytes: None,
        socket_receive_buffer_bytes: None,
        output_failures: 0,
        exporters_evicted: 0,
        seconds_since_last_accepted: None,
        alerts_written: 0,
        record_lines_written: 0,
        record_lines_dropped: 0,
        last_error: None,
        state_loaded: "none",
        state_reject_reason: None,
        state_relearn_until_unix: None,
        state_saved_at_unix: None,
        state_saves: 0,
        state_save_failures: 0,
        state_bytes: None,
        record_bytes_current: 0,
        record_rotations: 0,
        detector: service::DetectorFacts {
            flows: 0,
            rule_flow_counts: None,
            known_devices: 0,
            admin_paths: 0,
            learning_admin_paths: true,
            learning_new_devices: true,
            evictions: 0,
            learn_refused: 0,
            windows_complete: false,
            alerts_by_kind: Default::default(),
            sampled_flows: 0,
        },
        intel: IntelTracker::absent().facts(now, 0, 0),
        network_pairs: Default::default(),
        conversation_summary: None,
        doors: None,
        optional_outputs: None,
    }
}

fn read_health(dir: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(dir.join("health.json")).unwrap()).unwrap()
}

fn clock() -> ManualClock {
    let clock = ManualClock::default();
    clock.mono.set(10_000);
    clock.wall.set(START_UNIX * 1_000_000_000);
    clock
}

/// Template + one IoT flow to an admin port on a server network: exactly one alert.
fn one_alert_datagrams() -> Vec<Vec<u8>> {
    let rec = canonical_record([192, 0, 2, 148], [198, 51, 100, 11], 5555, 22, 6, 100, 1, [2, 0, 0, 0, 0, 1]);
    vec![canonical_message(0), canonical_data(1, std::slice::from_ref(&rec))]
}

#[test]
fn example_configuration_is_accepted_and_defaults_apply() {
    let dir = private_dir();
    let cfg = ServiceConfig::load(&write_config(dir.path(), &example(dir.path()))).unwrap();
    assert_eq!(cfg.flow.bind, Some("127.0.0.1:0".parse().unwrap()));
    assert_eq!(cfg.flow.listener_id, 1);
    assert!(cfg.records.is_some());
    assert_eq!(cfg.health_interval_secs, service::DEFAULT_HEALTH_INTERVAL_SECS);
    cfg.validate().unwrap();
}

#[test]
fn unknown_keys_are_refused_at_every_level() {
    let dir = private_dir();
    let mut cfg = example(dir.path());
    cfg["bogus"] = json!(1);
    assert_eq!(
        ServiceConfig::load(&write_config(dir.path(), &cfg)).unwrap_err().code(),
        "config_parse_failed"
    );
    let mut cfg = example(dir.path());
    cfg["flow"]["bogus"] = json!(1);
    assert_eq!(
        ServiceConfig::load(&write_config(dir.path(), &cfg)).unwrap_err().code(),
        "config_parse_failed"
    );
    let mut cfg = example(dir.path());
    cfg["site"]["bogus"] = json!(1);
    assert_eq!(
        ServiceConfig::load(&write_config(dir.path(), &cfg)).unwrap_err().code(),
        "config_parse_failed"
    );
}

#[test]
fn a_configuration_without_bind_is_refused() {
    let mut cfg = example(Path::new("/nonexistent"));
    cfg["flow"] = json!({"allowed_exporters": ["192.0.2.0/24"]});
    assert_eq!(load(&cfg).unwrap_err(), "no_bind_configured");
}

#[test]
fn relative_paths_wildcard_binds_and_interval_range_are_refused() {
    let mut cfg = example(Path::new("/nonexistent"));
    cfg["alerts"] = json!("alerts.jsonl");
    assert_eq!(load(&cfg).unwrap_err(), "output_path_not_absolute");

    let mut cfg = example(Path::new("/nonexistent"));
    cfg["health"] = json!("health.json");
    assert_eq!(load(&cfg).unwrap_err(), "output_path_not_absolute");

    let mut cfg = example(Path::new("/nonexistent"));
    cfg["flow"]["bind"] = json!("0.0.0.0:2055");
    assert_eq!(load(&cfg).unwrap_err(), "wildcard_bind_refused");
    cfg["flow"]["allow_unspecified_bind"] = json!(true);
    assert!(load(&cfg).is_ok(), "a wildcard bind is allowed only when it is asked for");

    let mut cfg = example(Path::new("/nonexistent"));
    cfg["flow"]["bind"] = json!("192.0.2.5:0");
    assert_eq!(load(&cfg).unwrap_err(), "ephemeral_port_only_on_loopback");

    for bad in ["0", "3601"] {
        let mut cfg = example(Path::new("/nonexistent"));
        cfg["health_interval_secs"] = json!(bad.parse::<u64>().unwrap());
        assert_eq!(load(&cfg).unwrap_err(), "health_interval_out_of_range");
    }
    let mut cfg = example(Path::new("/nonexistent"));
    cfg["alerts"] = json!("/var/lib/spud-flow/health.json");
    cfg["health"] = json!("/var/lib/spud-flow/health.json");
    assert_eq!(load(&cfg).unwrap_err(), "output_paths_not_distinct");
}

#[test]
fn check_validates_and_refuses_without_binding_or_writing() {
    let dir = private_dir();
    let path = write_config(dir.path(), &example(dir.path()));
    let bin = env!("CARGO_BIN_EXE_spud-flowd");
    let out = std::process::Command::new(bin).arg("--config").arg(&path).arg("--check").output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), CONFIG_OK);
    for name in ["alerts.jsonl", "records.jsonl", "health.json"] {
        assert!(!dir.path().join(name).exists(), "--check must not open outputs");
    }

    let out = std::process::Command::new(bin).arg("--config").arg(&path).arg("--bogus").output().unwrap();
    assert!(!out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "flowd_argument_invalid");

    let out = std::process::Command::new(bin).arg("--config").arg("flowd.json").output().unwrap();
    assert!(!out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "flowd_path_not_absolute");
}

#[test]
fn the_service_writes_alerts_records_and_health_without_a_socket() {
    let dir = private_dir();
    let dir_path = dir.path().to_path_buf();
    let cfg = ServiceConfig::load(&write_config(&dir_path, &example(&dir_path))).unwrap();
    let source = ScriptedSource::new(one_alert_datagrams().into_iter().map(|d| (d, peer())));
    let stop = AtomicBool::new(false);
    let outcome = service::run_with(&cfg, source, clock(), &stop).unwrap();
    assert_eq!(outcome.ended, EndReason::SourceClosed);
    assert!(outcome.ok());
    assert_eq!((outcome.received, outcome.records), (2, 2));

    let alerts = std::fs::read_to_string(dir_path.join("alerts.jsonl")).unwrap();
    let lines: Vec<serde_json::Value> = alerts.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["defense_flow_type"], "untrusted_admin_attempt");
    assert_eq!(lines[0]["dstport"], 22);
    assert_eq!(outcome.alerts_written, 1);

    let records = std::fs::read_to_string(dir_path.join("records.jsonl")).unwrap();
    let rows: Vec<serde_json::Value> = records.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["proto"], "TCP");
    assert_eq!(outcome.record_lines_written, 2);

    let health = read_health(&dir_path);
    assert_eq!(health["stopped"], true);
    assert_eq!(health["generated_at_unix"], START_UNIX);
    assert_eq!(health["listener"], "127.0.0.1:0");
    assert_eq!(health["datagrams"], 2);
    assert_eq!(health["datagrams_accepted"], 2);
    assert_eq!(health["datagrams_refused"], 0);
    assert_eq!(health["records"], 2);
    assert_eq!(health["templates_installed"], 1);
    assert_eq!(health["suspected_missing"], 0);
    assert_eq!(health["socket_drops"], 0);
    assert_eq!(health["queue_drops"], 0);
    // A scripted source cannot see kernel drops: health says so rather than claiming none (review F2).
    assert_eq!(health["socket_drops_status"], "unknown");
    assert_eq!(health["socket_receive_queue_bytes"], serde_json::Value::Null);
    assert_eq!(health["output_failures"], 0);
    assert_eq!(health["seconds_since_last_accepted"], 0);
    assert_eq!(health["alerts_written"], 1);
    assert_eq!(health["record_lines_written"], 2);
    assert_eq!(health["record_lines_dropped"], 0);
    assert_eq!(health["last_error"], serde_json::Value::Null);
    assert_eq!(health["state_loaded"], "none");
    assert_eq!(health["record_rotations"], 0);
    assert!(health["pid"].as_u64().unwrap() > 0, "the process id is reported");
    assert!(health["started_at_unix"].as_u64().unwrap() >= START_UNIX);
}

#[test]
fn a_refused_exporter_is_counted_and_writes_nothing() {
    let dir = private_dir();
    let dir_path = dir.path().to_path_buf();
    let cfg = ServiceConfig::load(&write_config(&dir_path, &example(&dir_path))).unwrap();
    let intruder = addr("203.0.113.9:2055");
    let source = ScriptedSource::new(vec![(canonical_message(0), intruder)]);
    let stop = AtomicBool::new(false);
    let outcome = service::run_with(&cfg, source, clock(), &stop).unwrap();
    assert_eq!(outcome.ended, EndReason::SourceClosed);
    assert_eq!((outcome.received, outcome.records, outcome.alerts_written), (1, 0, 0));
    assert_eq!(std::fs::read_to_string(dir_path.join("alerts.jsonl")).unwrap(), "");
    assert_eq!(std::fs::read_to_string(dir_path.join("records.jsonl")).unwrap(), "");
    let health = read_health(&dir_path);
    assert_eq!(health["datagrams"], 1);
    assert_eq!(health["datagrams_accepted"], 0);
    assert_eq!(health["datagrams_refused"], 1);
    assert_eq!(health["last_error"], serde_json::Value::Null, "a refusal is not an error");
}

struct FailingAlerts;

impl AlertSink for FailingAlerts {
    fn alert(&mut self, _a: &Alert) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
    }
}

#[test]
fn a_failing_alert_sink_ends_the_loop_as_a_failure() {
    let dir = private_dir();
    let dir_path = dir.path().to_path_buf();
    let flow = FlowConfig {
        bind: Some("127.0.0.1:0".parse().unwrap()),
        allowed_exporters: vec!["192.0.2.0/24".parse().unwrap()],
        ..Default::default()
    };
    let detector = Detector::new(site::testing::detector_config(), std::iter::empty::<&str>(), START_UNIX as f64, None);
    let records: Option<JsonLineHandler<WriteSink<Vec<u8>>>> = None;
    let handler = Composed::new(DetectorHandler::new(detector, FailingAlerts), records);
    let collector = Collector::new(flow.clone()).unwrap();
    let rec = canonical_record([192, 0, 2, 148], [198, 51, 100, 11], 5555, 22, 6, 100, 1, [2, 0, 0, 0, 0, 1]);
    let template = ipfix(0, 1, &[ipfix_tpl_set(256, &canonical_fields())]);
    let source = ScriptedSource::new(vec![(template, peer()), (canonical_data(0, std::slice::from_ref(&rec)), peer())]);
    let mut lp = ReceiveLoop::new(source, clock(), handler, collector, &flow);
    let writer = HealthWriter::new(dir_path.join("health.json"), START_UNIX, "127.0.0.1:0".to_owned());
    let mut driver = Driver::new(writer, Duration::from_secs(30), StateTracker::absent());
    let stop = AtomicBool::new(false);
    let outcome = driver.run(&mut lp, &stop);
    assert_eq!(outcome.ended, EndReason::HandlerFailed);
    assert_eq!(outcome.last_error, Some("output_failed"));
    assert!(!outcome.ok(), "a dropped alert is a service failure");
    assert_eq!(lp.collector().stats().count(spud_flow::Reason::OutputFailed), 1);
    let health = read_health(&dir_path);
    assert_eq!(health["stopped"], true);
    assert_eq!(health["output_failures"], 1);
    assert_eq!(health["last_error"], "output_failed");
    assert_eq!(health["datagrams_accepted"], 2, "both datagrams were accepted");
}

#[test]
fn health_file_is_replaced_atomically_and_stays_private() {
    use std::os::unix::fs::MetadataExt;
    let dir = private_dir();
    let path = dir.path().join("health.json");
    let writer = HealthWriter::new(path.clone(), 1, "127.0.0.1:2055".to_owned());
    let mut health = health_at(1);
    writer.write(&health).unwrap();
    let first = std::fs::symlink_metadata(&path).unwrap();
    assert_eq!(first.permissions().mode() & 0o777, 0o600);
    assert_eq!(first.nlink(), 1);

    health.generated_at_unix = 2;
    health.records = 7;
    writer.write(&health).unwrap();
    let second = std::fs::symlink_metadata(&path).unwrap();
    assert_ne!(second.ino(), first.ino(), "replaced by rename, never truncated in place");
    assert_eq!(second.permissions().mode() & 0o777, 0o600);
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(value["generated_at_unix"], 2);
    assert_eq!(value["records"], 7);

    let mut names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, vec!["health.json".to_owned()], "no temporary file is left behind");
}

fn learning_site(dir: &Path) -> serde_json::Value {
    let mut cfg = example(dir);
    cfg["site"]["network"] = json!([
        {"cidr": "192.0.2.0/25", "name": "MAIN LAN"},
        {"cidr": "198.51.100.0/25", "name": "Servers", "server": true}
    ]);
    cfg
}

fn learn_mac_datagrams(mac: [u8; 6], seq: u32) -> Vec<Vec<u8>> {
    let rec = canonical_record([192, 0, 2, 77], [1, 1, 1, 1], 4000, 443, 6, 100, 1, mac);
    vec![canonical_message(seq), canonical_data(seq.saturating_add(1), std::slice::from_ref(&rec))]
}

fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn state_limits_and_clashing_paths_are_refused() {
    let dir = private_dir();
    let base = example(dir.path());
    let mut cfg = base.clone();
    cfg["state_interval_secs"] = json!(29);
    assert_eq!(load(&cfg).unwrap_err(), "state_interval_out_of_range");
    let mut cfg = base.clone();
    cfg["state_max_age_secs"] = json!(3_599);
    assert_eq!(load(&cfg).unwrap_err(), "state_max_age_out_of_range");
    let mut cfg = base.clone();
    cfg["max_record_file_bytes"] = json!(MIN_MAX_RECORD_FILE_BYTES - 1);
    assert_eq!(load(&cfg).unwrap_err(), "record_file_limit_out_of_range");
    let mut cfg = base.clone();
    cfg["keep_rotated_files"] = json!(17);
    assert_eq!(load(&cfg).unwrap_err(), "keep_rotated_files_out_of_range");
    let mut cfg = base.clone();
    cfg["state"] = cfg["health"].clone();
    assert_eq!(load(&cfg).unwrap_err(), "output_paths_not_distinct");
}

#[test]
fn persisted_state_suppresses_a_repeat_new_device_alert() {
    let dir = private_dir();
    let dir_path = dir.path();
    let state_path = dir_path.join("detector-state.json");
    let mac1 = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x09];
    let snap = spud_flow::detector::DetectorState {
        started: START_UNIX as f64,
        device_started: START_UNIX as f64,
        // Both devices the two datagrams below carry: the one under test and the shared test
        // record's. This site names no gateway prefix, so a device it does not know is reported.
        known_macs: vec!["02:00:00:00:00:01".into(), "de:ad:be:ef:00:09".into()],
        admin_paths: Vec::new(),
    };
    save_state(&state_path, &snap, START_UNIX).unwrap();

    let mut value = learning_site(dir_path);
    value["state"] = json!(state_path);
    let cfg = ServiceConfig::load(&write_config(dir_path, &value)).unwrap();
    let stop = AtomicBool::new(false);
    let clk = clock();
    clk.wall.set((START_UNIX + 50_000) * 1_000_000_000);
    let outcome = service::run_with(
        &cfg,
        ScriptedSource::new(learn_mac_datagrams(mac1, 0).into_iter().map(|d| (d, peer()))),
        clk,
        &stop,
    )
    .unwrap();
    assert!(outcome.ok());
    assert_eq!(outcome.alerts_written, 0);
    assert_eq!(read_health(dir_path)["state_loaded"], "loaded");

    let site = site::testing::detector_config();
    let flow = spud_flow::detector::DetectorFlow {
        src: "192.0.2.77".parse().unwrap(),
        dst: "1.1.1.1".parse().unwrap(),
        dst_port: 443,
        bytes: 100,
        proto: spud_flow::detector::FlowProto::Tcp,
        src_mac: mac1,
        sampling_rate: 1,
    };
    let later = (START_UNIX + 50_000) as f64;
    let mut fresh = Detector::new(site.clone(), std::iter::empty::<&str>(), later, None);
    fresh.set_device_started(later - 10_000.0);
    assert_eq!(fresh.observe(&flow, later).len(), 1);
    let loaded = state_file::load_state(&state_path, service::DEFAULT_STATE_MAX_AGE_SECS, START_UNIX + 50_000)
        .snapshot
        .unwrap();
    let mut restored = Detector::new(site, std::iter::empty::<&str>(), later, Some(loaded));
    assert!(restored.observe(&flow, later).is_empty());
}

/// Review F10: after a rejected state file the learning that follows is visible in health and
/// bounded by `state_rejected_learn_secs` (default one hour), not a fresh day of silent learning.
#[test]
fn a_rejected_state_file_starts_a_bounded_visible_relearning() {
    let dir = private_dir();
    let dir_path = dir.path();
    let state_path = dir_path.join("detector-state.json");
    let snap = spud_flow::detector::DetectorState { started: 1.0, device_started: 1.0, known_macs: Vec::new(), admin_paths: Vec::new() };
    // A valid file older than the age bound (seven days) is rejected.
    save_state(&state_path, &snap, START_UNIX - 8 * 86_400).unwrap();
    let mut value = learning_site(dir_path);
    value["state"] = json!(state_path);
    let cfg = ServiceConfig::load(&write_config(dir_path, &value)).unwrap();
    let stop = AtomicBool::new(false);
    let run = |cfg: &ServiceConfig, at: u64| {
        let clk = clock();
        clk.wall.set(at * 1_000_000_000);
        let datagrams = learn_mac_datagrams([2, 0, 0, 0, 0, 1], 0);
        service::run_with(cfg, ScriptedSource::new(datagrams.into_iter().map(|d| (d, peer()))), clk, &stop).unwrap()
    };
    assert!(run(&cfg, START_UNIX).ok());
    let h = read_health(dir_path);
    assert_eq!(h["state_loaded"], "rejected");
    assert_eq!(h["state_reject_reason"], "state_too_old");
    assert_eq!(h["state_relearn_until_unix"], START_UNIX + 3_600);
    assert_eq!(h["detector"]["learning_admin_paths"], true);
    assert_eq!(h["detector"]["windows_complete"], false, "scan and upload windows restart with the process");
    // One hour and a bit later the relearning is over, though administration-path learning normally
    // runs a day.
    assert!(run(&cfg, START_UNIX + 3_601).ok());
    let h = read_health(dir_path);
    assert_eq!(h["state_loaded"], "loaded");
    assert_eq!(h["state_relearn_until_unix"], serde_json::Value::Null);
    assert_eq!(h["detector"]["learning_admin_paths"], false);
    assert_eq!(h["detector"]["learning_new_devices"], false);

    // With the bound at zero a rejected state leaves no silent learning: an unknown device alerts at once.
    std::fs::remove_file(&state_path).unwrap();
    save_state(&state_path, &snap, START_UNIX - 8 * 86_400).unwrap();
    value["state_rejected_learn_secs"] = json!(0);
    let cfg = ServiceConfig::load(&write_config(dir_path, &value)).unwrap();
    let outcome = run(&cfg, START_UNIX);
    assert_eq!(outcome.alerts_written, 1, "new_device");
    assert_eq!(read_health(dir_path)["state_relearn_until_unix"], START_UNIX);
    value["state_rejected_learn_secs"] = json!(86_401);
    assert_eq!(load(&value).unwrap_err(), "state_rejected_learn_out_of_range");
}

#[test]
fn each_bad_state_file_is_quarantined_with_a_reason() {
    let dir = private_dir();
    let path = dir.path().join("detector-state.json");
    let now = START_UNIX;
    let snap = spud_flow::detector::DetectorState { started: 1.0, device_started: 1.0, known_macs: Vec::new(), admin_paths: Vec::new() };
    let cases: &[(&str, &[u8])] = &[
        ("state_damaged", b"{not json"),
        ("state_digest_mismatch", br#"{"format":"spudguard.flow-detector-state","version":1,"saved_at_unix":1,"digest":"deadbeef","snapshot":{"started":1.0,"device_started":1.0,"known_macs":[],"admin_paths":[]}}"#),
    ];
    save_state(&path, &snap, now).unwrap();
    let mut raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    raw["version"] = json!(99);
    std::fs::write(&path, raw.to_string()).unwrap();
    let load = state_file::load_state(&path, service::DEFAULT_STATE_MAX_AGE_SECS, now);
    assert_eq!(load.reject_reason, Some("state_unknown_version"));
    let clear = || {
        for name in rejected_copies(dir.path()) {
            std::fs::remove_file(dir.path().join(name)).unwrap();
        }
    };
    clear();

    for (reason, bytes) in cases {
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        clear();
        let load = state_file::load_state(&path, service::DEFAULT_STATE_MAX_AGE_SECS, now);
        assert_eq!(load.reject_reason, Some(*reason), "{reason}");
        assert_eq!(load.loaded.label(), "rejected");
        assert_eq!(rejected_copies(dir.path()), [format!("detector-state.json.rejected.{now}")], "{reason}");
        assert!(!path.exists(), "{reason}");
    }
    let huge = vec![b'x'; state_file::MAX_STATE_FILE_BYTES as usize + 1];
    std::fs::write(&path, huge).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let load = state_file::load_state(&path, service::DEFAULT_STATE_MAX_AGE_SECS, now);
    assert_eq!(load.reject_reason, Some("state_oversized"));
    save_state(&path, &snap, now.saturating_sub(120)).unwrap();
    let load = state_file::load_state(&path, 60, now);
    assert_eq!(load.reject_reason, Some("state_too_old"));
}

/// A dangling symbolic link under the state name is not "no file": that would start a full day of
/// silent learning and leave a name no save can replace.
#[test]
fn a_dangling_state_link_is_refused_and_set_aside() {
    let dir = private_dir();
    let path = dir.path().join("detector-state.json");
    std::os::unix::fs::symlink(dir.path().join("gone"), &path).unwrap();
    let load = state_file::load_state(&path, service::DEFAULT_STATE_MAX_AGE_SECS, START_UNIX);
    assert_eq!((load.loaded.label(), load.reject_reason), ("rejected", Some("state_read_failed")));
    assert_eq!(rejected_copies(dir.path()), [format!("detector-state.json.rejected.{START_UNIX}")]);
    let snap = spud_flow::detector::DetectorState { started: 1.0, device_started: 1.0, known_macs: Vec::new(), admin_paths: Vec::new() };
    save_state(&path, &snap, START_UNIX).unwrap();
    assert_eq!(state_file::load_state(&path, service::DEFAULT_STATE_MAX_AGE_SECS, START_UNIX).loaded.label(), "loaded");
}

/// An alert and a record line cut short by a full disk or a lost machine: the next run's first
/// alert and record are lines of their own, not the tail of the broken one.
#[test]
fn a_line_cut_short_by_an_earlier_run_does_not_swallow_the_next_one() {
    let dir = private_dir();
    let dir_path = dir.path().to_path_buf();
    let cfg = ServiceConfig::load(&write_config(&dir_path, &example(&dir_path))).unwrap();
    let torn = br#"{"defense_flow_type":"untru"#;
    for name in ["alerts.jsonl", "records.jsonl"] {
        std::fs::write(dir_path.join(name), torn).unwrap();
        std::fs::set_permissions(dir_path.join(name), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    for (run, expected) in [(1, [2, 3]), (2, [3, 5])] {
        let source = ScriptedSource::new(one_alert_datagrams().into_iter().map(|d| (d, peer())));
        let outcome = service::run_with(&cfg, source, clock(), &AtomicBool::new(false)).unwrap();
        assert_eq!((outcome.ok(), outcome.alerts_written, outcome.record_lines_written), (true, 1, 2));
        for (name, lines) in ["alerts.jsonl", "records.jsonl"].into_iter().zip(expected) {
            let text = std::fs::read_to_string(dir_path.join(name)).unwrap();
            assert_eq!(text.lines().next().map(str::as_bytes), Some(torn.as_slice()));
            assert_eq!(text.lines().count(), lines, "run {run}: {name}");
            for line in text.lines().skip(1) {
                let row: serde_json::Value = serde_json::from_str(line).unwrap();
                assert!(row.is_object(), "run {run}: {name}");
            }
        }
        assert_eq!(read_health(&dir_path)["record_bytes_current"], std::fs::metadata(dir_path.join("records.jsonl")).unwrap().len());
    }
}

/// Names of the set-aside copies of `detector-state.json` in `dir`, sorted.
fn rejected_copies(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with("detector-state.json.rejected"))
        .collect();
    names.sort();
    names
}

/// A new rejection no longer replaces the earlier copy: copies are named by the time they were set
/// aside, and only the newest few are kept.
#[test]
fn rejected_state_files_are_kept_by_time_and_bounded() {
    let dir = private_dir();
    let path = dir.path().join("detector-state.json");
    let damaged = |path: &Path| {
        std::fs::write(path, b"{not json").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    // An older build's single copy, and files the bound must never touch.
    std::fs::write(dir.path().join("detector-state.json.rejected"), b"older build").unwrap();
    std::fs::write(dir.path().join("detector-state.json.rejected.notes"), b"keep").unwrap();
    std::fs::write(dir.path().join("other.json.rejected.1"), b"keep").unwrap();
    let kept = state_file::MAX_REJECTED_KEPT;
    let rounds = kept as u64 + 2;
    for i in 0..rounds {
        damaged(&path);
        let at = START_UNIX + i * 10;
        let load = state_file::load_state(&path, service::DEFAULT_STATE_MAX_AGE_SECS, at);
        assert_eq!(load.reject_reason, Some("state_damaged"));
        assert!(!path.exists());
        let names = rejected_copies(dir.path());
        assert!(names.contains(&format!("detector-state.json.rejected.{at}")), "{names:?}");
        assert!(names.iter().filter(|n| *n != "detector-state.json.rejected.notes").count() <= kept, "{names:?}");
    }
    let mut want: Vec<String> =
        (rounds - kept as u64..rounds).map(|i| format!("detector-state.json.rejected.{}", START_UNIX + i * 10)).collect();
    want.push("detector-state.json.rejected.notes".into());
    want.sort();
    assert_eq!(rejected_copies(dir.path()), want, "the newest copies stay; the older build's copy went first");
    assert!(dir.path().join("other.json.rejected.1").exists());
    // Two rejections in the same second keep both.
    let at = START_UNIX + 1_000;
    damaged(&path);
    state_file::load_state(&path, service::DEFAULT_STATE_MAX_AGE_SECS, at);
    damaged(&path);
    state_file::load_state(&path, service::DEFAULT_STATE_MAX_AGE_SECS, at);
    let names = rejected_copies(dir.path());
    assert!(names.contains(&format!("detector-state.json.rejected.{at}")), "{names:?}");
    assert!(names.contains(&format!("detector-state.json.rejected.{at}-1")), "{names:?}");
}

/// A state file that is refused only for its age keeps its learned devices and paths: they do not
/// depend on the age. The learning periods follow the bounded relearning of any refused file.
#[test]
fn a_state_file_that_is_only_too_old_keeps_its_learned_devices_and_paths() {
    let dir = private_dir();
    let dir_path = dir.path();
    let state_path = dir_path.join("detector-state.json");
    let snap = spud_flow::detector::DetectorState {
        started: 1.0,
        device_started: 1.0,
        known_macs: vec!["02:00:00:00:00:01".into(), "de:ad:be:ef:00:09".into()],
        admin_paths: vec![("192.0.2.77".into(), "198.51.100.11".into(), 22)],
    };
    save_state(&state_path, &snap, START_UNIX - 8 * 86_400).unwrap();
    let load = state_file::load_state(&state_path, service::DEFAULT_STATE_MAX_AGE_SECS, START_UNIX);
    assert_eq!((load.loaded.label(), load.reject_reason), ("rejected", Some("state_too_old")));
    let kept = load.snapshot.expect("the learned lists are kept");
    assert_eq!((kept.known_macs, kept.admin_paths), (snap.known_macs.clone(), snap.admin_paths.clone()));
    assert_eq!(rejected_copies(dir_path).len(), 1, "the old file is still set aside as evidence");

    // In the service: with no silent relearning, the known device stays quiet, the counts show the
    // kept lists, and the next save carries them.
    save_state(&state_path, &snap, START_UNIX - 8 * 86_400).unwrap();
    let mut value = learning_site(dir_path);
    value["state"] = json!(state_path);
    value["state_rejected_learn_secs"] = json!(0);
    let cfg = ServiceConfig::load(&write_config(dir_path, &value)).unwrap();
    let stop = AtomicBool::new(false);
    let clk = clock();
    clk.wall.set(START_UNIX * 1_000_000_000);
    let datagrams = learn_mac_datagrams([0xde, 0xad, 0xbe, 0xef, 0x00, 0x09], 0);
    let outcome =
        service::run_with(&cfg, ScriptedSource::new(datagrams.into_iter().map(|d| (d, peer()))), clk, &stop).unwrap();
    assert!(outcome.ok());
    assert_eq!(outcome.alerts_written, 0, "a kept device is not new");
    let h = read_health(dir_path);
    assert_eq!((h["state_loaded"].as_str(), h["state_reject_reason"].as_str()), (Some("rejected"), Some("state_too_old")));
    assert_eq!(h["detector"]["known_devices"], 2);
    assert_eq!(h["detector"]["admin_paths"], 1);
    let saved = state_file::load_state(&state_path, service::DEFAULT_STATE_MAX_AGE_SECS, START_UNIX + 5).snapshot.unwrap();
    assert_eq!(saved.known_macs, snap.known_macs);
    assert_eq!(saved.admin_paths, snap.admin_paths);
    // A file that is too old and also invalid keeps nothing.
    let mut bad = snap.clone();
    bad.known_macs.push("not-a-mac".into());
    save_state(&state_path, &bad, START_UNIX - 8 * 86_400).unwrap();
    let load = state_file::load_state(&state_path, service::DEFAULT_STATE_MAX_AGE_SECS, START_UNIX);
    assert_eq!(load.reject_reason, Some("state_invalid"));
    assert!(load.snapshot.is_none());
}

#[test]
fn without_state_configured_no_state_file_is_created() {
    let dir = private_dir();
    let cfg = ServiceConfig::load(&write_config(dir.path(), &example(dir.path()))).unwrap();
    assert!(cfg.state.is_none());
    let stop = AtomicBool::new(false);
    service::run_with(
        &cfg,
        ScriptedSource::new(learn_mac_datagrams([2, 0, 0, 0, 0, 1], 0).into_iter().map(|d| (d, peer()))),
        clock(),
        &stop,
    )
    .unwrap();
    assert!(!dir.path().join("detector-state.json").exists());
}

#[test]
fn state_file_is_private_replaced_atomically_and_a_failing_save_is_counted() {
    use std::os::unix::fs::MetadataExt;
    let dir = private_dir();
    let path = dir.path().join("detector-state.json");
    let snap = spud_flow::detector::DetectorState::default();
    let first = save_state(&path, &snap, 1).unwrap();
    let first_ino = std::fs::symlink_metadata(&path).unwrap().ino();
    assert_eq!(mode_of(&path), 0o600);
    let second = save_state(&path, &snap, 2).unwrap();
    assert!(std::fs::symlink_metadata(&path).unwrap().ino() != first_ino);
    assert!(second > 0 && first > 0);
    let parent = dir.path().join("state-parent");
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = parent.join("detector-state.json");
    save_state(&path, &snap, 1).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o500)).unwrap();
    let mut value = example(dir.path());
    value["state"] = json!(path);
    value["state_interval_secs"] = json!(30);
    let cfg = ServiceConfig::load(&write_config(dir.path(), &value)).unwrap();
    let clk = ManualClock::default();
    clk.mono.set(0);
    clk.wall.set(START_UNIX * 1_000_000_000);
    let stop = AtomicBool::new(false);
    let outcome = service::run_with(
        &cfg,
        ScriptedSource::new(learn_mac_datagrams([2, 0, 0, 0, 0, 2], 0).into_iter().map(|d| (d, peer()))),
        clk,
        &stop,
    )
    .unwrap();
    assert!(!outcome.ok());
    let health = read_health(dir.path());
    assert!(health["state_save_failures"].as_u64().unwrap() >= 1);
    assert_eq!(health["last_error"], "state_save_failed");
}

fn many_flow_datagrams(count: usize) -> Vec<Vec<u8>> {
    let mut out = vec![canonical_message(0)];
    for i in 0..count {
        let src = [192, 0, 2, (i % 120) as u8 + 10];
        let rec = canonical_record(src, [203, 0, 113, 5], 4000, 443, 6, 100, 1, [2, 0, 0, (i % 256) as u8, 0, 1]);
        out.push(canonical_data(i as u32 + 1, std::slice::from_ref(&rec)));
    }
    out
}

#[test]
fn record_rotation_keeps_lines_whole_and_reports_health() {
    let dir = private_dir();
    let records = dir.path().join("records.jsonl");
    const CAP: u64 = MIN_MAX_RECORD_FILE_BYTES;
    let mut value = example(dir.path());
    value["records"] = json!(records);
    value["max_record_file_bytes"] = json!(CAP);
    value["keep_rotated_files"] = json!(2);
    value["site"] = learning_site(dir.path())["site"].clone();
    value["flow"]["limits"] = json!({
        "output_queue_records": 20_000,
        "output_queue_bytes": 32 * 1024 * 1024,
        "exporter_rate": 100_000,
        "exporter_burst": 100_000,
        "global_rate": 100_000,
        "global_burst": 100_000
    });
    let cfg = ServiceConfig::load(&write_config(dir.path(), &value)).unwrap();
    let stop = AtomicBool::new(false);
    let outcome = service::run_with(
        &cfg,
        ScriptedSource::new(many_flow_datagrams(12_000).into_iter().map(|d| (d, peer()))),
        clock(),
        &stop,
    )
    .unwrap();
    assert!(outcome.ok());
    let health = read_health(dir.path());
    assert!(health["record_rotations"].as_u64().unwrap() >= 1);
    assert!(health["record_bytes_current"].as_u64().unwrap() > 0);
    assert!(dir.path().join("records.jsonl.1").exists());
    for path in std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().path()) {
        if path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("records.jsonl")) {
            assert_eq!(mode_of(&path), 0o600);
        }
    }
    let text = std::fs::read_to_string(&records).unwrap();
    assert!(text.ends_with('\n'));
    for line in text.lines() {
        assert!(line.starts_with('{') && line.ends_with('}'));
    }
}

#[test]
fn state_envelope_carries_format_version_and_digest() {
    let dir = private_dir();
    let path = dir.path().join("detector-state.json");
    let snap = spud_flow::detector::DetectorState { started: 3.0, device_started: 4.0, known_macs: vec!["02:00:00:00:00:01".into()], admin_paths: Vec::new() };
    save_state(&path, &snap, 99).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(value["format"], STATE_FORMAT);
    assert_eq!(value["version"], STATE_VERSION);
    assert!(value["digest"].as_str().is_some_and(|d| d.len() == 64));
    let load = state_file::load_state(&path, service::DEFAULT_STATE_MAX_AGE_SECS, 100);
    assert_eq!(load.loaded.label(), "loaded");
}

/// Loopback only. The cargo sandbox gives the test a private network namespace whose `lo` may be
/// down; binding then fails with EADDRNOTAVAIL and the test reports that instead of failing.
#[test]
fn loopback_udp_reaches_the_service_and_a_stop_ends_it() {
    use std::net::UdpSocket;
    let dir = private_dir();
    let dir_path = dir.path().to_path_buf();
    let mut value = example(&dir_path);
    value["flow"]["allowed_exporters"] = json!(["127.0.0.0/8"]);
    let cfg = ServiceConfig::load(&write_config(&dir_path, &value)).unwrap();
    let source = match UdpSource::bind(&cfg.flow, Duration::from_millis(200)) {
        Ok(source) => source,
        Err(e) => {
            eprintln!(
                "SKIPPED loopback_udp_reaches_the_service_and_a_stop_ends_it: cannot bind loopback ({})",
                e.code()
            );
            return;
        }
    };
    let dest = source.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let remote_stop = Arc::clone(&stop);
    let run = std::thread::spawn(move || service::run_with(&cfg, source, SystemClock::new(), remote_stop.as_ref()));
    let tx = match UdpSocket::bind("127.0.0.1:0") {
        Ok(tx) => tx,
        Err(_) => {
            stop.store(true, Ordering::Relaxed);
            let _ = run.join();
            eprintln!("SKIPPED loopback_udp_reaches_the_service_and_a_stop_ends_it: no loopback sender");
            return;
        }
    };
    let message = canonical_message(0);
    if tx.send_to(&message, dest).is_err() {
        stop.store(true, Ordering::Relaxed);
        let _ = run.join();
        eprintln!("SKIPPED loopback_udp_reaches_the_service_and_a_stop_ends_it: cannot send on loopback");
        return;
    }
    let records = dir_path.join("records.jsonl");
    let mut seen = false;
    for _ in 0..150 {
        if std::fs::read_to_string(&records).is_ok_and(|s| s.contains("src_addr")) {
            seen = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    stop.store(true, Ordering::Relaxed);
    let outcome = run.join().unwrap().unwrap();
    assert!(seen, "the datagram reached the record file within three seconds");
    assert_eq!(outcome.ended, EndReason::Stopped);
    assert!(outcome.ok());
    assert_eq!((outcome.received, outcome.records), (1, 1));
    let health = read_health(&dir_path);
    assert_eq!(health["stopped"], true);
    assert_eq!(health["datagrams_accepted"], 1);
}

// ---- Optional shared output directory (`shared_output_dir`) ----

/// A directory set up as the install guide says: owned by this account, mode exactly `2750`. Its
/// group is this account's own group here (a test cannot give it another account's group); the
/// service only ever checks that files carry the directory's group.
fn shared_dir(root: &Path) -> PathBuf {
    let dir = root.join("out");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o2750)).unwrap();
    assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o7777, 0o2750, "set-group-id must stick");
    dir
}

fn shared_example(private: &Path, shared: &Path) -> serde_json::Value {
    let mut value = example(private);
    value["alerts"] = json!(shared.join("alerts.jsonl"));
    value["shared_output_dir"] = json!(shared);
    value
}

fn gid_of(path: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).unwrap().gid()
}

fn identity(path: &Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).unwrap();
    (meta.dev(), meta.ino())
}

fn run_once(cfg: &ServiceConfig) -> Result<service::RunOutcome, &'static str> {
    let source = ScriptedSource::new(one_alert_datagrams().into_iter().map(|d| (d, peer())));
    service::run_with(cfg, source, clock(), &AtomicBool::new(false)).map_err(|e| e.code())
}

#[test]
fn without_the_setting_every_file_stays_owner_only() {
    let dir = private_dir();
    let cfg = ServiceConfig::load(&write_config(dir.path(), &example(dir.path()))).unwrap();
    assert!(cfg.shared_output_dir.is_none());
    assert!(cfg.check_shared_output().unwrap().is_none());
    assert!(run_once(&cfg).unwrap().ok());
    for name in ["alerts.jsonl", "records.jsonl", "health.json"] {
        assert_eq!(mode_of(&dir.path().join(name)), 0o600, "{name} must stay owner-only");
    }
}

#[test]
fn with_the_setting_alerts_are_group_readable_and_the_rest_stays_private() {
    let private = private_dir();
    let root = private_dir();
    let shared = shared_dir(root.path());
    let cfg = ServiceConfig::load(&write_config(private.path(), &shared_example(private.path(), &shared))).unwrap();
    assert!(run_once(&cfg).unwrap().ok());
    let alerts = shared.join("alerts.jsonl");
    let meta = std::fs::symlink_metadata(&alerts).unwrap();
    assert_eq!(meta.permissions().mode() & 0o7777, 0o640);
    assert_eq!(gid_of(&alerts), gid_of(&shared), "the file has the directory's group");
    for name in ["records.jsonl", "health.json"] {
        assert_eq!(mode_of(&private.path().join(name)), 0o600, "{name} stays owner-only");
    }
    assert!(!private.path().join("alerts.jsonl").exists());

    // The manager's follower: a restart appends to the same file (same identity), which stays
    // readable through the manager's own reader.
    let before = identity(&alerts);
    assert!(run_once(&cfg).unwrap().ok());
    assert_eq!(identity(&alerts), before);
    assert_eq!(mode_of(&alerts), 0o640);
    let mut text = String::new();
    std::io::Read::read_to_string(&mut spud_store::fs::open_regular_reader(&alerts).unwrap(), &mut text).unwrap();
    assert_eq!(text.lines().count(), 2);

    // --check reports what it found and opens nothing.
    let path = write_config(private.path(), &shared_example(private.path(), &shared));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_spud-flowd"))
        .arg("--config")
        .arg(&path)
        .arg("--check")
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("shared_output_dir path="));
    assert!(lines[0].ends_with(&format!(" group_gid={} mode=2750", gid_of(&shared))), "{}", lines[0]);
    assert_eq!(lines[1], CONFIG_OK);
}

#[test]
fn the_shared_directory_is_refused_when_looser_or_not_ours() {
    let private = private_dir();
    let root = private_dir();
    let shared = shared_dir(root.path());
    let cfg = ServiceConfig::load(&write_config(private.path(), &shared_example(private.path(), &shared))).unwrap();
    let check = |cfg: &ServiceConfig| cfg.check_shared_output().map(|_| ()).map_err(|e| e.code());

    for (mode, code) in [
        (0o750, "shared_output_dir_mode"),
        (0o2700, "shared_output_dir_mode"),
        (0o2755, "shared_output_dir_mode"),
        (0o2770, "shared_output_dir_group_writable"),
        (0o2752, "shared_output_dir_group_writable"),
    ] {
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(check(&cfg).unwrap_err(), code, "mode {mode:o}");
        assert_eq!(run_once(&cfg).unwrap_err(), code, "the service refuses to start on mode {mode:o}");
    }
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o2750)).unwrap();
    check(&cfg).unwrap();

    // A symbolic link to a good directory is refused.
    let link = root.path().join("link");
    std::os::unix::fs::symlink(&shared, &link).unwrap();
    let linked = ServiceConfig::load(&write_config(private.path(), &shared_example(private.path(), &link))).unwrap();
    assert_eq!(check(&linked).unwrap_err(), "shared_output_dir_symlink");

    // Missing, or not a directory.
    let missing = root.path().join("missing");
    let gone = ServiceConfig::load(&write_config(private.path(), &shared_example(private.path(), &missing))).unwrap();
    assert_eq!(check(&gone).unwrap_err(), "shared_output_dir_missing");
    let plain = root.path().join("plain");
    std::fs::write(&plain, b"").unwrap();
    let not_dir = ServiceConfig::load(&write_config(private.path(), &shared_example(private.path(), &plain))).unwrap();
    assert_eq!(check(&not_dir).unwrap_err(), "shared_output_dir_not_directory");

    // A directory this account does not own: the first system directory owned by another account
    // (none may exist inside a test sandbox that maps every file to this account).
    use std::os::unix::fs::MetadataExt;
    let foreign = ["/", "/proc", "/usr", "/etc", "/dev"].into_iter().map(Path::new).find(|p| {
        std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && m.uid() != spud_store::fs::current_uid())
    });
    if let Some(foreign) = foreign {
        assert_eq!(spud_flow::output::check_shared_output_dir(foreign).unwrap_err().code(), "shared_output_dir_wrong_owner");
    }
}

#[test]
fn the_shared_directory_may_not_be_or_hold_the_private_files() {
    let private = private_dir();
    let root = private_dir();
    let shared = shared_dir(root.path());

    // Lexically inside the private directory of health and records.
    let inner = private.path().join("out");
    let value = shared_example(private.path(), &inner);
    assert_eq!(load(&value).unwrap_err(), "shared_output_dir_inside_state_dir");

    // Inside it through a differently spelled path: caught by device and inode.
    std::fs::create_dir(&inner).unwrap();
    std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o2750)).unwrap();
    let alias = root.path().join("alias");
    std::os::unix::fs::symlink(private.path(), &alias).unwrap();
    let cfg = ServiceConfig::load(&write_config(private.path(), &shared_example(private.path(), &alias.join("out")))).unwrap();
    assert_eq!(cfg.check_shared_output().unwrap_err().code(), "shared_output_dir_inside_state_dir");

    // The alert file must be directly in the directory; health, records and state may not be.
    let mut value = shared_example(private.path(), &shared);
    value["alerts"] = json!(private.path().join("alerts.jsonl"));
    assert_eq!(load(&value).unwrap_err(), "alerts_not_in_shared_output_dir");
    for key in ["health", "records", "state"] {
        let mut value = shared_example(private.path(), &shared);
        value[key] = json!(shared.join(format!("{key}.file")));
        assert_eq!(load(&value).unwrap_err(), "private_file_in_shared_output_dir", "{key}");
    }
    for bad in ["out", "/", "/srv/../out"] {
        let mut value = shared_example(private.path(), &shared);
        value["shared_output_dir"] = json!(bad);
        assert_eq!(load(&value).unwrap_err(), "shared_output_dir_invalid", "{bad}");
    }
}

#[test]
fn an_existing_alert_file_that_is_looser_or_unsafe_is_refused() {
    let private = private_dir();
    let root = private_dir();
    let shared = shared_dir(root.path());
    let cfg = ServiceConfig::load(&write_config(private.path(), &shared_example(private.path(), &shared))).unwrap();
    let alerts = shared.join("alerts.jsonl");
    std::fs::write(&alerts, b"").unwrap();
    for (mode, code) in [
        (0o660, "shared_output_file_group_writable"),
        (0o662, "shared_output_file_group_writable"),
        (0o644, "shared_output_file_mode"),
        (0o600, "shared_output_file_mode"),
    ] {
        std::fs::set_permissions(&alerts, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(cfg.check_shared_output().unwrap_err().code(), code, "mode {mode:o}");
        assert_eq!(run_once(&cfg).unwrap_err(), code);
    }
    std::fs::set_permissions(&alerts, std::fs::Permissions::from_mode(0o640)).unwrap();
    cfg.check_shared_output().unwrap();
    std::fs::remove_file(&alerts).unwrap();
    std::os::unix::fs::symlink(private.path().join("elsewhere"), &alerts).unwrap();
    assert_eq!(run_once(&cfg).unwrap_err(), "shared_output_file_unsafe");
    assert!(!private.path().join("elsewhere").exists(), "a symbolic link is never followed");
}

// ---- one-shot import from an older detector ----

fn run_flowd(args: &[&std::ffi::OsStr]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_spud-flowd")).args(args).output().unwrap()
}

fn private_file(dir: &Path, name: &str, body: &serde_json::Value) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, body.to_string()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn old_detector_state() -> serde_json::Value {
    let started = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() - 200_000) as f64;
    json!({
        "started": started,
        "device_started": started,
        "known_macs": ["02:00:5E:10:53:01", "02:00:5e:10:53:02"],
        "admin_paths": [["192.0.2.10", "198.51.100.5", 22]]
    })
}

#[test]
fn import_writes_a_state_the_service_loads_and_prints_only_counts() {
    let dir = private_dir();
    let mut value = learning_site(dir.path());
    let state_path = dir.path().join("detector-state.json");
    value["state"] = json!(state_path);
    let cfg_path = write_config(dir.path(), &value);
    let old = private_file(dir.path(), "old.json", &old_detector_state());
    let known = private_file(
        dir.path(),
        "known.json",
        &json!({"client_macs": ["02:00:5e:10:53:03"], "unifi_device_macs": [], "source": "controller"}),
    );

    let out = run_flowd(&[
        "--config".as_ref(),
        cfg_path.as_os_str(),
        "--import-state".as_ref(),
        old.as_os_str(),
        "--import-known-macs".as_ref(),
        known.as_os_str(),
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(
        stdout.trim(),
        "state_imported known_macs=3 admin_paths=1 device_learning_done=true admin_learning_done=true"
    );
    for secret in ["00:00:5e", "00:00:5E", "192.0.2", "198.51.100"] {
        assert!(!stdout.contains(secret) && !String::from_utf8_lossy(&out.stderr).contains(secret));
    }
    assert_eq!(mode_of(&state_path), 0o600);
    assert!(!dir.path().join("alerts.jsonl").exists() && !dir.path().join("health.json").exists());

    // The next start loads it.
    let cfg = ServiceConfig::load(&cfg_path).unwrap();
    let stop = AtomicBool::new(false);
    let clk = clock();
    clk.wall.set(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() * 1_000_000_000,
    );
    let outcome = service::run_with(&cfg, ScriptedSource::new(std::iter::empty()), clk, &stop).unwrap();
    assert!(outcome.ok());
    assert_eq!(read_health(dir.path())["state_loaded"], "loaded");
}

#[test]
fn import_refusals_print_a_fixed_code_and_write_nothing() {
    let dir = private_dir();
    let mut value = learning_site(dir.path());
    let state_path = dir.path().join("detector-state.json");
    value["state"] = json!(state_path);
    let cfg_path = write_config(dir.path(), &value);
    let old = private_file(dir.path(), "old.json", &old_detector_state());
    let flag = |s: &'static str| std::ffi::OsStr::new(s);

    // Usage errors.
    let out = run_flowd(&[flag("--config"), cfg_path.as_os_str(), flag("--import-state"), old.as_os_str(), flag("--check")]);
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "flowd_argument_invalid");
    let out = run_flowd(&[flag("--config"), cfg_path.as_os_str(), flag("--import-known-macs"), old.as_os_str()]);
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "flowd_argument_invalid");
    assert!(!out.status.success());

    // A bad MAC: the code is fixed and carries no input text.
    let mut bad = old_detector_state();
    bad["known_macs"] = json!(["02:00:5e:10:53:zz"]);
    let bad = private_file(dir.path(), "bad.json", &bad);
    let out = run_flowd(&[flag("--config"), cfg_path.as_os_str(), flag("--import-state"), bad.as_os_str()]);
    assert!(!out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "import_state_rejected");
    assert!(out.stdout.is_empty());
    assert!(!state_path.exists());

    // An existing state file stays as it is.
    std::fs::write(&state_path, "existing").unwrap();
    std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = run_flowd(&[flag("--config"), cfg_path.as_os_str(), flag("--import-state"), old.as_os_str()]);
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "import_state_exists");
    assert_eq!(std::fs::read_to_string(&state_path).unwrap(), "existing");

    // No `state` in the configuration.
    let no_state = dir.path().join("no-state.json");
    std::fs::write(&no_state, learning_site(dir.path()).to_string()).unwrap();
    std::fs::set_permissions(&no_state, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = run_flowd(&[flag("--config"), no_state.as_os_str(), flag("--import-state"), old.as_os_str()]);
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "import_no_state_configured");
}

#[test]
fn a_config_without_the_summary_section_writes_the_same_files_and_health_keys() {
    let dir = private_dir();
    let dir_path = dir.path().to_path_buf();
    let cfg = ServiceConfig::load(&write_config(&dir_path, &example(&dir_path))).unwrap();
    assert!(cfg.conversation_summary.is_none());
    let source = ScriptedSource::new(one_alert_datagrams().into_iter().map(|d| (d, peer())));
    let stop = AtomicBool::new(false);
    assert!(service::run_with(&cfg, source, clock(), &stop).unwrap().ok());
    let health = read_health(&dir_path);
    let keys: Vec<&str> = health.as_object().unwrap().keys().map(String::as_str).collect();
    assert!(!keys.contains(&"conversation_summary"), "no new health key without the section");
    // 33 earlier keys plus the three socket keys (review F2), `exporters_evicted` (F9) and
    // `state_relearn_until_unix` (F10).
    assert_eq!(keys.len(), 38, "the health record has exactly its earlier keys: {keys:?}");
    let mut files: Vec<String> =
        std::fs::read_dir(&dir_path).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    files.sort();
    assert_eq!(files, ["alerts.jsonl", "flowd.json", "health.json", "records.jsonl"]);
}

#[test]
fn the_summary_section_writes_a_private_summary_and_reports_it_in_health() {
    use spud_flow::conversation::{SummaryLine, parse_summary_line};
    let dir = private_dir();
    let dir_path = dir.path().to_path_buf();
    let optional_dir = optional_filesystem();
    let optional = optional_dir.path();
    let mut value = example(&dir_path);
    value["site"]["gateway_subnets"] = json!(["192.0.2.128/26", "198.51.100.0/25"]);
    value["conversation_summary"] = json!({"path": optional.join("conversations.jsonl")});
    let cfg = ServiceConfig::load(&write_config(&dir_path, &value)).unwrap();
    let source = ScriptedSource::new(one_alert_datagrams().into_iter().map(|d| (d, peer())));
    let stop = AtomicBool::new(false);
    let outcome = service::run_with(&cfg, source, clock(), &stop).unwrap();
    assert!(outcome.ok());
    assert_eq!(outcome.alerts_written, 1, "the detector is unchanged");

    let path = optional.join("conversations.jsonl");
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let text = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<SummaryLine> = text.lines().map(|l| parse_summary_line(l.as_bytes()).unwrap()).collect();
    assert_eq!(lines.len(), 4, "the start line, two pair lines (the template message carries a record too) and the trailer");
    let SummaryLine::Start(start) = &lines[0] else { panic!("the start line first") };
    assert_eq!((start.previous_tail.label(), start.previous_last_slot_start_unix), ("new_file", None));
    let pair = lines
        .iter()
        .find_map(|l| match l {
            SummaryLine::Pair(p) if p.key.dst_port == 22 => Some(p),
            _ => None,
        })
        .expect("the admin-port pair");
    assert_eq!(pair.key.src.to_string(), "192.0.2.148");
    assert_eq!(pair.key.dst.to_string(), "198.51.100.11");
    assert_eq!((pair.key.dst_port, pair.key.proto), (22, 6));
    assert_eq!((pair.counts.flows, pair.counts.bytes, pair.counts.packets), (1, 100, 1));
    assert_eq!(pair.vantage.label(), "crosses_gateway");
    assert_eq!(pair.slot_start_unix, START_UNIX - START_UNIX % 300);
    let SummaryLine::Slot(trailer) = &lines[3] else { panic!("trailer last") };
    assert!(!trailer.complete, "cut short at shutdown");
    let block = trailer.block.unwrap();
    assert_eq!(Some(block.segment), start.segment);
    assert_eq!((block.sequence, block.segment.pid), (1, std::process::id()));
    assert_eq!((trailer.pair_lines, trailer.flows, trailer.flows_folded), (2, 2, 0));

    let health = read_health(&dir_path);
    let summary = &health["conversation_summary"];
    assert_eq!(summary["enabled"], true);
    assert_eq!(summary["slot_secs"], 300);
    assert_eq!(summary["slots_written"], 1);
    assert_eq!(summary["lines_written"], 4);
    assert_eq!(summary["last_slot_start_unix"], START_UNIX - START_UNIX % 300);
    assert_eq!(summary["bytes_written"], text.len() as u64);
    assert_eq!(summary["flows_folded"], 0);
    assert_eq!(summary["rotations"], 0);
    assert_eq!(summary["slots_lost"], 0);
    assert_eq!(summary["last_error"], serde_json::Value::Null);
}

#[test]
fn the_doors_section_is_off_by_default_and_changes_no_alert_line_when_on() {
    // The same records through a configuration without and with the `doors` section (its alert file
    // set): the alert files are byte-for-byte the same, door alerts never go to the alert file, the
    // health file gains only the `doors` and `optional_outputs` objects, and the door table is
    // written owner-only.
    let run = |doors: Option<&dyn Fn(&Path) -> serde_json::Value>| {
        let dir = private_dir();
        let dir_path = dir.path().to_path_buf();
        let mut value = example(&dir_path);
        let optional = doors.map(|d| {
            let disk = optional_filesystem();
            value["doors"] = d(disk.path());
            disk
        });
        let cfg = ServiceConfig::load(&write_config(&dir_path, &value)).unwrap();
        let source = ScriptedSource::new(one_alert_datagrams().into_iter().map(|d| (d, peer())));
        let stop = AtomicBool::new(false);
        let outcome = service::run_with(&cfg, source, clock(), &stop).unwrap();
        assert!(outcome.ok());
        (optional, std::fs::read(dir_path.join("alerts.jsonl")).unwrap(), read_health(&dir_path))
    };
    let (_off_dir, off_alerts, off_health) = run(None);
    assert!(off_health.get("doors").is_none(), "no new health key without the section");
    assert!(off_health.get("optional_outputs").is_none());
    let alert_file = |d: &Path| json!({"alert_file": d.join("door-alerts.jsonl")});
    let (on_dir, on_alerts, on_health) = run(Some(&alert_file));
    assert_eq!(off_alerts, on_alerts);
    let doors = &on_health["doors"];
    assert_eq!(doors["alert_enabled"], true);
    assert_eq!(doors["doors_known"], 0);
    assert_eq!(doors["learning"], true, "seven days of silent learning by default");
    assert_eq!(doors["state_configured"], false);
    assert_eq!(doors["state_loaded"], "none");
    assert_eq!((doors["alerts_written"].as_u64(), doors["alerts_dropped"].as_u64()), (Some(0), Some(0)));
    assert_eq!(doors["alert_file"], "off");
    assert!(on_dir.unwrap().path().join("door-alerts.jsonl").exists());
    let handoff = &on_health["optional_outputs"];
    assert_eq!((handoff["flows_dropped"].as_u64(), handoff["writer"].as_str()), (Some(0), Some("stopped")));

    // with a door-table file
    let state = |d: &Path| json!({"state": d.join("doors.json")});
    let (dir, _, health) = run(Some(&state));
    let dir = dir.unwrap();
    let path = dir.path().join("doors.json");
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let (_, table) = spud_flow::doors::parse_door_file(&std::fs::read(&path).unwrap()).unwrap();
    assert!(table.doors.is_empty());
    assert!(health["doors"]["state_saves"].as_u64().unwrap() >= 1, "saved at least at shutdown");
    assert_eq!(health["doors"]["state_save_failures"], 0);
    assert_eq!(health["doors"]["alert_enabled"], false, "the alert is off unless asked for");
}

#[test]
fn doors_section_refusals() {
    let dir = private_dir();
    let mut cfg = example(dir.path());
    cfg["doors"] = json!({"bogus": 1});
    assert_eq!(load(&cfg).unwrap_err(), "config_parse_failed");
    cfg["doors"] = json!({"min_outside_addresses": 1});
    assert_eq!(load(&cfg).unwrap_err(), "doors_min_outside_out_of_range");
    cfg["doors"] = json!({"state": "doors.json"});
    assert_eq!(load(&cfg).unwrap_err(), "doors_path_invalid");
    cfg["doors"] = json!({"alert_file": "door-alerts.jsonl"});
    assert_eq!(load(&cfg).unwrap_err(), "doors_path_invalid");
    cfg["doors"] = json!({"alert": true});
    assert_eq!(load(&cfg).unwrap_err(), "config_parse_failed", "the earlier switch is gone: an alert needs its own file");
    cfg["doors"] = json!({"state": dir.path().join("health.json")});
    assert_eq!(load(&cfg).unwrap().check_optional_paths().unwrap_err().code(), "doors_state_path_conflict");
    cfg["doors"] = json!({});
    assert!(load(&cfg).is_ok(), "every value has a default");
}

#[test]
fn summary_section_refusals() {
    let dir = private_dir();
    let mut cfg = example(dir.path());
    cfg["conversation_summary"] = json!({"path": dir.path().join("records.jsonl")});
    assert_eq!(load(&cfg).unwrap().check_optional_paths().unwrap_err().code(), "summary_path_conflict");
    cfg["conversation_summary"] = json!({"path": dir.path().join("health.json.0")});
    cfg["health"] = json!(dir.path().join("health.json.0.1"));
    assert_eq!(load(&cfg).unwrap().check_optional_paths().unwrap_err().code(), "summary_path_conflict", "the rotated file is checked too");
    let mut cfg = example(dir.path());
    cfg["conversation_summary"] = json!({"path": dir.path().join("c.jsonl"), "slot_secs": 30});
    assert_eq!(load(&cfg).unwrap_err(), "summary_slot_out_of_range");
    cfg["conversation_summary"] = json!({"path": "c.jsonl"});
    assert_eq!(load(&cfg).unwrap_err(), "summary_path_invalid");
    cfg["conversation_summary"] = json!({"path": dir.path().join("c.jsonl"), "bogus": 1});
    assert_eq!(load(&cfg).unwrap_err(), "config_parse_failed");
}
