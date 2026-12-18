//! `spud-netsensord`: configuration, end-to-end assembly, rotation, failure and health tests.
//!
//! Nothing here needs `CAP_NET_RAW` or a real interface: the loop is driven with the in-memory
//! source, a manual clock and the deterministic UID source, through the same `service::run_with`
//! the binary uses. Addresses are documentation ranges and MACs are locally administered.

use serde_json::json;
use spud_netsensor::SensorError;
use spud_netsensor::clock::ManualClock;
use spud_netsensor::decode::MacAddr;
use spud_netsensor::fixtures::{Eth, Pkt};
use spud_netsensor::record::Record;
use spud_netsensor::sensor::{RecordSink, SinkError};
use spud_netsensor::service::{
    self, CONFIG_OK, EndReason, HealthRecord, HealthWriter, RecordOutput, RotatingRecordFile, ServiceConfig,
};
use spud_netsensor::source::{MAX_FRAME_BYTES, MemorySource, SourceStats};
use spud_netsensor::uid::SequentialUidSource;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

const OWN: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
const CLIENT: [u8; 4] = [192, 0, 2, 10];
const SERVER: [u8; 4] = [192, 0, 2, 1];
const T0: u64 = 1_700_000_000 * 1_000_000_000;
const WALL: f64 = 1_700_000_500.0;
const MAX_RECORD_FILE_BYTES: u64 = service::MIN_MAX_RECORD_FILE_BYTES;

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

/// One accepted example configuration. Addresses are documentation ranges only.
fn example(dir: &Path) -> serde_json::Value {
    json!({
        "interface": "eth0",
        "records": dir.join("records.jsonl"),
        "health": dir.join("health.json")
    })
}

fn write_config(dir: &Path, value: &serde_json::Value) -> PathBuf {
    let path = dir.join("netsensord.json");
    std::fs::write(&path, value.to_string()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn load(value: &serde_json::Value) -> Result<ServiceConfig, &'static str> {
    let dir = private_dir();
    let path = write_config(dir.path(), value);
    ServiceConfig::load(&path).map_err(|e| e.code())
}

fn clock() -> ManualClock {
    let clock = ManualClock::new(WALL);
    clock.set_mono(10_000);
    clock
}

fn two_udp_frames() -> MemorySource {
    let mut source = MemorySource::new();
    source.push(T0, Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 40_002, 5_000).build());
    source.push(T0 + 1_000_000, Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 40_003, 5_001).build());
    source
}

fn read_health(dir: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(dir.join("health.json")).unwrap()).unwrap()
}

fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

// ---- configuration ---------------------------------------------------------------------------

#[test]
fn example_configuration_is_accepted_and_defaults_apply() {
    let dir = private_dir();
    let cfg = ServiceConfig::load(&write_config(dir.path(), &example(dir.path()))).unwrap();
    assert_eq!(cfg.interface, "eth0");
    assert_eq!(cfg.health_interval_secs, service::DEFAULT_HEALTH_INTERVAL_SECS);
    assert_eq!(cfg.max_record_file_bytes, service::DEFAULT_MAX_RECORD_FILE_BYTES);
    assert_eq!(cfg.keep_rotated_files, service::DEFAULT_KEEP_ROTATED_FILES);
    assert!(cfg.max_flows.is_none() && cfg.parser_budget_bytes.is_none() && cfg.max_pending_app.is_none());
    cfg.validate().unwrap();
    let engine = cfg.sensor_config(OWN);
    assert_eq!(engine.max_flows, 8_192, "the engine default is unchanged");
    assert_eq!(engine.interface, spud_netsensor::source::interface_label("eth0"));
}

#[test]
fn unknown_duplicate_and_malformed_keys_are_refused() {
    let mut value = example(Path::new("/nonexistent"));
    value["bogus"] = json!(1);
    assert_eq!(load(&value).unwrap_err(), "config_parse_failed");

    let dir = private_dir();
    let path = dir.path().join("netsensord.json");
    let duplicate = r#"{"interface":"eth0","interface":"eth1",
        "records":"/var/lib/spud-netsensor/records.jsonl","health":"/var/lib/spud-netsensor/health.json"}"#;
    std::fs::write(&path, duplicate).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(ServiceConfig::load(&path).unwrap_err().code(), "config_parse_failed");

    std::fs::write(&path, b"{not json").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(ServiceConfig::load(&path).unwrap_err().code(), "config_parse_failed");

    let mut missing = example(Path::new("/nonexistent"));
    missing.as_object_mut().unwrap().remove("interface");
    assert_eq!(load(&missing).unwrap_err(), "config_parse_failed");
    let mut missing = example(Path::new("/nonexistent"));
    missing.as_object_mut().unwrap().remove("records");
    assert_eq!(load(&missing).unwrap_err(), "config_parse_failed");
}

#[test]
fn bad_interface_names_are_refused() {
    for name in ["", "any", "eth 0", "eth/0", "eth0:1", "abcdefghijklmnop", "a\nb"] {
        let mut value = example(Path::new("/nonexistent"));
        value["interface"] = json!(name);
        assert_eq!(load(&value).unwrap_err(), "interface_invalid", "{name:?} must be refused");
    }
    // Fifteen bytes is the interface-name limit and is accepted.
    let mut value = example(Path::new("/nonexistent"));
    value["interface"] = json!("abcdefghijklmno");
    assert!(load(&value).is_ok());
    let mut value = example(Path::new("/nonexistent"));
    value["interface"] = json!("br-1.20_x");
    assert!(load(&value).is_ok());
}

#[test]
fn relative_and_identical_output_paths_are_refused() {
    let mut value = example(Path::new("/nonexistent"));
    value["records"] = json!("records.jsonl");
    assert_eq!(load(&value).unwrap_err(), "output_path_not_absolute");

    let mut value = example(Path::new("/nonexistent"));
    value["health"] = json!("health.json");
    assert_eq!(load(&value).unwrap_err(), "output_path_not_absolute");

    let mut value = example(Path::new("/nonexistent"));
    value["records"] = json!("/var/lib/spud-netsensor/health.json");
    value["health"] = json!("/var/lib/spud-netsensor/health.json");
    assert_eq!(load(&value).unwrap_err(), "output_paths_not_distinct");
}

#[test]
fn out_of_range_limits_are_refused() {
    for interval in [0u64, 3_601] {
        let mut value = example(Path::new("/nonexistent"));
        value["health_interval_secs"] = json!(interval);
        assert_eq!(load(&value).unwrap_err(), "health_interval_out_of_range");
    }
    for limit in [0u64, 1024 * 1024 - 1, 4 * 1024 * 1024 * 1024 + 1] {
        let mut value = example(Path::new("/nonexistent"));
        value["max_record_file_bytes"] = json!(limit);
        assert_eq!(load(&value).unwrap_err(), "record_file_limit_out_of_range");
    }
    for keep in [0usize, 17] {
        let mut value = example(Path::new("/nonexistent"));
        value["keep_rotated_files"] = json!(keep);
        assert_eq!(load(&value).unwrap_err(), "keep_rotated_files_out_of_range");
    }
    for field in ["max_flows", "parser_budget_bytes", "max_pending_app"] {
        let mut value = example(Path::new("/nonexistent"));
        value[field] = json!(0);
        assert_eq!(load(&value).unwrap_err(), "engine_limit_out_of_range", "{field}");
    }
    // The edges of every accepted range are accepted.
    let mut value = example(Path::new("/nonexistent"));
    value["health_interval_secs"] = json!(3_600);
    value["max_record_file_bytes"] = json!(4u64 * 1024 * 1024 * 1024);
    value["keep_rotated_files"] = json!(16);
    value["max_flows"] = json!(64);
    value["parser_budget_bytes"] = json!(65_536);
    value["max_pending_app"] = json!(8);
    let cfg = load(&value).unwrap();
    assert_eq!(cfg.max_flows, Some(64));
    assert_eq!(cfg.sensor_config(OWN).max_flows, 64);
}

#[test]
fn check_validates_prints_config_ok_and_opens_nothing() {
    let dir = private_dir();
    let path = write_config(dir.path(), &example(dir.path()));
    let bin = env!("CARGO_BIN_EXE_spud-netsensord");
    let out = std::process::Command::new(bin).arg("--config").arg(&path).arg("--check").output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), CONFIG_OK);
    for name in ["records.jsonl", "health.json"] {
        assert!(!dir.path().join(name).exists(), "--check must not open outputs");
    }

    let out = std::process::Command::new(bin).arg("--config").arg(&path).arg("--bogus").output().unwrap();
    assert!(!out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "netsensord_argument_invalid");

    let out = std::process::Command::new(bin).arg("--config").arg("netsensord.json").output().unwrap();
    assert!(!out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "netsensord_path_not_absolute");

    let mut bad = example(dir.path());
    bad["interface"] = json!("any");
    let path = write_config(dir.path(), &bad);
    let out = std::process::Command::new(bin).arg("--config").arg(&path).arg("--check").output().unwrap();
    assert!(!out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "interface_invalid");
    assert!(!dir.path().join("records.jsonl").exists());
}

// ---- end to end ------------------------------------------------------------------------------

#[test]
fn the_service_writes_records_and_health_without_a_device() {
    let dir = private_dir();
    let cfg = ServiceConfig::load(&write_config(dir.path(), &example(dir.path()))).unwrap();
    let mut source = two_udp_frames();
    let stop = AtomicBool::new(false);
    let outcome = service::run_with(&cfg, &mut source, OWN, Box::new(SequentialUidSource::new()), &clock(), &stop).unwrap();
    assert_eq!(outcome.ended, EndReason::SourceClosed);
    assert!(outcome.ok(), "a clean source close is not a failure: {:?}", outcome.last_error);
    assert_eq!((outcome.frames, outcome.records, outcome.record_lines_written), (2, 2, 2));
    assert_eq!(outcome.rotations, 0);

    let records_path = dir.path().join("records.jsonl");
    assert_eq!(mode_of(&records_path), 0o600, "the record file is owner-only");
    let text = std::fs::read_to_string(&records_path).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    for line in &lines {
        let value: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(value["kind"], "conn");
        assert_eq!(value["schema_version"], 1);
    }

    let health = read_health(dir.path());
    assert_eq!(health["interface"], "eth0");
    assert_eq!(health["stopped"], true);
    assert_eq!(health["generated_at_unix"], WALL as u64);
    assert_eq!(health["started_at_unix"], WALL as u64);
    assert!(health["pid"].as_u64().unwrap() > 0);
    assert_eq!(health["frames_seen"], 2);
    assert_eq!(health["records_conn"], 2);
    assert_eq!(health["records_dns"], 0);
    assert_eq!(health["records_tls"], 0);
    assert_eq!(health["records_http"], 0);
    assert_eq!(health["records_emitted"], 2);
    assert_eq!(health["record_lines_written"], 2);
    assert!(health["record_bytes_current"].as_u64().unwrap() > 0);
    assert_eq!(health["rotations"], 0);
    assert_eq!(health["seconds_since_last_frame"], 0);
    assert_eq!(health["degraded"], false);
    assert_eq!(health["fault"], serde_json::Value::Null);
    assert_eq!(health["last_error"], serde_json::Value::Null);
    assert_eq!(health["capture_loss_observable"], false, "an in-memory source cannot observe loss");
    let indicators = health["loss_indicators"].as_object().unwrap();
    assert!(indicators.contains_key("records_lost_sink") && indicators.contains_key("flows_evicted"));
    assert!(indicators.values().all(|count| count.as_u64() == Some(0)));

    // No address, MAC or packet content in the health file.
    let health_text = std::fs::read_to_string(dir.path().join("health.json")).unwrap();
    for needle in ["192.0.2.10", "192.0.2.1", "02:00:00:00:00:01"] {
        assert!(!health_text.contains(needle), "{needle} leaked into health");
    }
}

#[test]
fn a_stop_request_ends_the_run_cleanly() {
    let dir = private_dir();
    let cfg = ServiceConfig::load(&write_config(dir.path(), &example(dir.path()))).unwrap();
    let mut source = two_udp_frames();
    let stop = AtomicBool::new(true);
    let outcome = service::run_with(&cfg, &mut source, OWN, Box::new(SequentialUidSource::new()), &clock(), &stop).unwrap();
    assert_eq!(outcome.ended, EndReason::Stopped);
    assert!(outcome.ok());
    assert_eq!(outcome.frames, 0, "a stop set before the first read admits nothing");
    let health = read_health(dir.path());
    assert_eq!(health["stopped"], true);
    assert_eq!(health["frames_seen"], 0);
    assert_eq!(health["last_error"], serde_json::Value::Null);
}

// ---- rotation --------------------------------------------------------------------------------

/// 4,096-byte lines with a zero-padded sequence number, so a split line is unmistakable.
fn marker_line(index: usize) -> Vec<u8> {
    let mut line = format!("{index:08}").into_bytes();
    line.resize(4_096, b'.');
    line
}

#[test]
fn rotation_keeps_lines_whole_honours_the_keep_count_and_stays_private() {
    let dir = private_dir();
    let records = dir.path().join("records.jsonl");
    let mut sink = RotatingRecordFile::open(&records, MAX_RECORD_FILE_BYTES, 2).unwrap();
    let written = 800;
    for index in 0..written {
        sink.append_line(&marker_line(index)).unwrap();
    }
    drop(sink);

    // The unsuffixed file plus exactly `keep` rotated files, and nothing older.
    assert!(records.exists());
    assert!(dir.path().join("records.jsonl.1").exists());
    assert!(dir.path().join("records.jsonl.2").exists());
    assert!(!dir.path().join("records.jsonl.3").exists(), "the keep count is honoured");
    let mut files = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    files.sort();
    assert_eq!(files.len(), 3);
    for path in &files {
        assert_eq!(mode_of(path), 0o600, "{path:?} must stay owner-only");
    }

    // Oldest rotated first, the current file last. Every line is whole and in order.
    let order = [dir.path().join("records.jsonl.2"), dir.path().join("records.jsonl.1"), records.clone()];
    let mut indexes: Vec<usize> = Vec::new();
    let mut per_file: Vec<usize> = Vec::new();
    for path in &order {
        let text = std::fs::read_to_string(path).unwrap();
        assert!(text.ends_with('\n'), "every file ends on a line boundary");
        let lines = text.lines().count();
        per_file.push(lines);
        for line in text.lines() {
            assert_eq!(line.len(), 4_096, "a line is never split across files");
            indexes.push(line.get(..8).unwrap().parse::<usize>().unwrap());
        }
    }
    assert_eq!(indexes.last().copied(), Some(written - 1), "the newest data is in the unsuffixed file");
    assert!(indexes.first().copied().unwrap_or(0) > 0, "old data is dropped, not duplicated");
    assert!(indexes.windows(2).all(|pair| pair[0] + 1 == pair[1]), "retained files join without gaps or repeats");
    // A full file holds the most whole lines that fit under the cap; the current one is shorter.
    assert_eq!(per_file.first().copied(), Some(255));
    assert_eq!(per_file.get(1).copied(), Some(255));
    assert!(per_file.get(2).copied().unwrap_or(usize::MAX) < 255);
    for path in &files {
        assert!(std::fs::metadata(path).unwrap().len() <= MAX_RECORD_FILE_BYTES);
    }
}

/// Rotation removes the oldest file whether or not its records were read. What it
/// removes is counted: files, records (lines) and bytes, including a file left from before start.
#[test]
fn rotation_counts_the_files_and_records_it_removes() {
    let dir = private_dir();
    let records = dir.path().join("records.jsonl");
    // A rotated file from an earlier run, with 3 lines, is already there.
    let old = dir.path().join("records.jsonl.1");
    std::fs::write(&old, "a\nb\nc\n").unwrap();
    std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut sink = RotatingRecordFile::open(&records, MAX_RECORD_FILE_BYTES, 1).unwrap();
    assert_eq!(sink.removed(), service::RemovedRecords::default());
    // 255 lines fill a file; line 256 rotates (the earlier .1, 3 lines, is removed).
    for index in 0..256 {
        sink.append_line(&marker_line(index)).unwrap();
    }
    let removed = sink.removed();
    assert_eq!((removed.files, removed.records, removed.bytes, removed.uncounted_files), (1, 3, 6, 0));
    // Two more full files: each rotation now removes one of this run's own 255-line files.
    for index in 256..(256 + 2 * 255) {
        sink.append_line(&marker_line(index)).unwrap();
    }
    let removed = sink.removed();
    assert_eq!(removed.files, 3);
    assert_eq!(removed.records, 3 + 2 * 255);
    assert_eq!(removed.bytes, 6 + 2 * 255 * 4_097);
    assert_eq!(sink.rotations(), 3);
}

#[test]
fn rotation_refuses_a_line_larger_than_the_whole_file_budget() {
    let dir = private_dir();
    let records = dir.path().join("records.jsonl");
    let mut sink = RotatingRecordFile::open(&records, MAX_RECORD_FILE_BYTES, 1).unwrap();
    // The service config never allows this combination, but the sink must still never split.
    sink.append_line(&vec![b'x'; MAX_RECORD_FILE_BYTES as usize + 1]).unwrap_err();
    assert_eq!(sink.append_line(b"{}").unwrap_err(), SinkError::Failed, "a failed sink stays failed");
    assert_eq!(std::fs::metadata(&records).unwrap().len(), 0);
}

/// A full disk or a crash leaves the file ending in the middle of a line. The next run's first
/// record must not be joined to that fragment, where the reader would refuse both.
#[test]
fn a_line_cut_short_by_an_earlier_run_does_not_swallow_the_next_record() {
    let private = private_dir();
    let root = private_dir();
    let shared = shared_dir(root.path());
    let cfg = ServiceConfig::load(&write_config(private.path(), &shared_example(private.path(), &shared))).unwrap();
    let dir = shared_of(&cfg);
    for (records, mode, out) in
        [(private.path().join("records.jsonl"), 0o600, None), (shared.join("records.jsonl"), 0o640, Some(&dir))]
    {
        let open = || match out {
            None => RotatingRecordFile::open(&records, MAX_RECORD_FILE_BYTES, 1).unwrap(),
            Some(dir) => RotatingRecordFile::open_shared(&records, MAX_RECORD_FILE_BYTES, 1, dir).unwrap(),
        };
        std::fs::write(&records, "{\"whole\":1}\n{\"cut\":\"sho").unwrap();
        std::fs::set_permissions(&records, std::fs::Permissions::from_mode(mode)).unwrap();
        let mut sink = open();
        assert_eq!(service::RecordOutput::bytes_current(&sink), std::fs::metadata(&records).unwrap().len());
        sink.append_line(b"{\"next\":2}").unwrap();
        drop(sink);
        let expected = "{\"whole\":1}\n{\"cut\":\"sho\n{\"next\":2}\n";
        assert_eq!(std::fs::read_to_string(&records).unwrap(), expected);
        // A file that ends as it should is left as it is.
        drop(open());
        assert_eq!(std::fs::read_to_string(&records).unwrap(), expected);
        assert_eq!(std::fs::metadata(&records).unwrap().permissions().mode() & 0o777, mode);
    }
}

// ---- failures --------------------------------------------------------------------------------

struct FailingSink;

impl RecordSink for FailingSink {
    fn accept(&mut self, _record: &Record, _canonical_json: &[u8]) -> Result<(), SinkError> {
        Err(SinkError::Failed)
    }
}

impl RecordOutput for FailingSink {}

#[test]
fn a_failing_sink_ends_the_run_as_a_store_failure() {
    let dir = private_dir();
    let cfg = ServiceConfig::load(&write_config(dir.path(), &example(dir.path()))).unwrap();
    let mut source = two_udp_frames();
    let stop = AtomicBool::new(false);
    let mut sink = FailingSink;
    let outcome =
        service::run_with_sink(&cfg, &mut source, OWN, Box::new(SequentialUidSource::new()), &clock(), &stop, &mut sink)
            .unwrap();
    assert!(!outcome.ok(), "a refused record is a service failure");
    assert_eq!(outcome.ended, EndReason::SinkFailed);
    assert_eq!(outcome.last_error, Some("store_failure"));
    assert!(!dir.path().join("records.jsonl").exists());

    let health = read_health(dir.path());
    assert_eq!(health["stopped"], true);
    assert_eq!(health["fault"], "store_failure", "the health file names the fault");
    assert_eq!(health["last_error"], "store_failure");
    assert_eq!(health["degraded"], true);
    assert_eq!(health["frames_seen"], 2);
    assert_eq!(health["records_emitted"], 0);
}

#[test]
fn a_capture_fault_ends_the_run_as_a_source_failure() {
    let dir = private_dir();
    let cfg = ServiceConfig::load(&write_config(dir.path(), &example(dir.path()))).unwrap();
    let mut source = MemorySource::new();
    source.push(T0, vec![0u8; MAX_FRAME_BYTES + 1]);
    let stop = AtomicBool::new(false);
    let outcome = service::run_with(&cfg, &mut source, OWN, Box::new(SequentialUidSource::new()), &clock(), &stop).unwrap();
    assert!(!outcome.ok(), "a failed read is a service failure");
    assert_eq!(outcome.ended, EndReason::SourceFailed);
    assert_eq!(outcome.last_error, Some("source_failure"));
    assert_eq!(outcome.frames, 0);

    let health = read_health(dir.path());
    assert_eq!(health["stopped"], true);
    assert_eq!(health["fault"], "source_failure");
    assert_eq!(health["capture_dropped_total"], 0);
    assert_eq!(health["records_emitted"], 0);
    assert_eq!(std::fs::read_to_string(dir.path().join("records.jsonl")).unwrap(), "");
}

/// Seen on a running system: every drop report stopped the service (`capture_packet_loss`, exit 1,
/// restart 15 s later), losing the flow state and 15 s of traffic each time. Loss is now counted
/// and reported, and capture goes on.
#[test]
fn reported_packet_loss_is_counted_and_capture_continues() {
    let dir = private_dir();
    let cfg = ServiceConfig::load(&write_config(dir.path(), &example(dir.path()))).unwrap();
    let mut source = MemorySource::new();
    for i in 0..300u16 {
        source.push(T0 + u64::from(i) * 1_000_000, Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 40_000 + i, 5_000).build());
    }
    // The in-memory source is polled every 256 frames: the report arrives mid-stream.
    source.set_stats(SourceStats { received: 300, dropped: 4, link: 300 });
    let stop = AtomicBool::new(false);
    let outcome = service::run_with(&cfg, &mut source, OWN, Box::new(SequentialUidSource::new()), &clock(), &stop).unwrap();
    assert!(outcome.ok(), "loss is not a failure: {:?}", outcome.last_error);
    assert_eq!(outcome.ended, EndReason::SourceClosed);
    assert_eq!(outcome.frames, 300, "every frame after the loss report was still read");
    let health = read_health(dir.path());
    assert_eq!(health["fault"], serde_json::Value::Null);
    assert_eq!(health["capture_loss_observable"], true);
    assert_eq!(health["capture_dropped_total"], 4);
    assert_eq!(health["capture_loss_events"], 1);
    assert_eq!(health["last_capture_loss_at_unix"], WALL as u64);
    assert_eq!(health["capture_loss_recent"], true);
    assert_eq!(health["capture_loss_log_lines"], 1);
}

#[test]
fn the_capture_loss_log_is_bounded() {
    let mut log = service::LossLog::default();
    assert!(log.line(0, 0, 0).is_none(), "no loss, no line");
    let first = log.line(1_000, 1, 4).unwrap();
    assert_eq!(first, "netsensord_capture_loss dropped_total=4 loss_events=1 capture=continuing");
    assert!(log.line(2_000, 5, 40).is_none(), "at most one line per ten minutes");
    assert!(log.line(1_000 + service::LOSS_LOG_EVERY_MS, 5, 40).is_some());
    assert!(log.line(1_000 + 3 * service::LOSS_LOG_EVERY_MS, 5, 40).is_none(), "nothing new, nothing logged");
    assert_eq!(log.lines(), 2);
}

#[test]
fn an_assembly_fault_is_a_fixed_code() {
    let dir = private_dir();
    let cfg = ServiceConfig::load(&write_config(dir.path(), &example(dir.path()))).unwrap();
    let stop = AtomicBool::new(false);
    let mut source = MemorySource::new();
    // A path whose parent directory does not exist cannot be opened; the code is fixed and
    // contains no path.
    let mut broken = cfg.clone();
    broken.records = dir.path().join("missing-dir").join("records.jsonl");
    let error = service::run_with(&broken, &mut source, OWN, Box::new(SequentialUidSource::new()), &clock(), &stop)
        .unwrap_err();
    assert_eq!(error.code(), "record_file_open_failed");
    assert_eq!(error, SensorError::Service("record_file_open_failed"));
    assert!(!dir.path().join("health.json").exists(), "a failed assembly writes no health file");
}

// ---- health file -----------------------------------------------------------------------------

fn health_record() -> HealthRecord {
    HealthRecord {
        generated_at_unix: 1,
        started_at_unix: 1,
        pid: 2,
        interface: "eth0".to_owned(),
        stopped: false,
        frames_seen: 0,
        records_conn: 0,
        records_dns: 0,
        records_tls: 0,
        records_http: 0,
        records_emitted: 0,
        capture_loss_observable: false,
        capture_dropped_total: 0,
        capture_loss_events: 0,
        last_capture_loss_at_unix: None,
        capture_loss_recent: false,
        capture_loss_log_lines: 0,
        loss_indicators: BTreeMap::new(),
        degraded: false,
        fault: None,
        seconds_since_last_frame: None,
        record_lines_written: 0,
        record_bytes_current: 0,
        rotations: 0,
        last_error: None,
        capture_state: "running",
        link_state: "not_checked",
        seconds_since_capture_stats: None,
        status_write_failures: 0,
        fragment_bytes: 0,
        ipv4_mapped_frames: 0,
        rotated_files_removed: 0,
        rotated_records_removed: 0,
        rotated_bytes_removed: 0,
        extended: None,
    }
}

#[test]
fn the_health_file_is_replaced_atomically_and_stays_private() {
    use std::os::unix::fs::MetadataExt;
    let dir = private_dir();
    let path = dir.path().join("health.json");
    let writer = HealthWriter::new(path.clone(), 1, "eth0".to_owned());
    let mut health = health_record();
    writer.write(&health).unwrap();
    let first = std::fs::symlink_metadata(&path).unwrap();
    assert_eq!(first.permissions().mode() & 0o777, 0o600);
    assert_eq!(first.nlink(), 1);

    health.generated_at_unix = 2;
    health.records_emitted = 7;
    health.frames_seen = 9;
    writer.write(&health).unwrap();
    let second = std::fs::symlink_metadata(&path).unwrap();
    assert_ne!(second.ino(), first.ino(), "replaced by rename, never truncated in place");
    assert_eq!(second.permissions().mode() & 0o777, 0o600);
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(value["generated_at_unix"], 2);
    assert_eq!(value["records_emitted"], 7);
    assert_eq!(value["frames_seen"], 9);

    let mut names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, vec!["health.json".to_owned()], "no temporary file is left behind");
}

// ---- optional shared output directory (`shared_output_dir`) ----------------------------------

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
    value["records"] = json!(shared.join("records.jsonl"));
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
    let mut source = two_udp_frames();
    service::run_with(cfg, &mut source, OWN, Box::new(SequentialUidSource::new()), &clock(), &AtomicBool::new(false))
        .map_err(|e| e.code())
}

fn shared_of(cfg: &ServiceConfig) -> service::SharedOutputDir {
    cfg.check_shared_output().unwrap().unwrap()
}

#[test]
fn without_the_setting_records_and_health_stay_owner_only() {
    let dir = private_dir();
    let cfg = ServiceConfig::load(&write_config(dir.path(), &example(dir.path()))).unwrap();
    assert!(cfg.shared_output_dir.is_none());
    assert!(cfg.check_shared_output().unwrap().is_none());
    assert!(run_once(&cfg).unwrap().ok());
    for name in ["records.jsonl", "health.json"] {
        assert_eq!(mode_of(&dir.path().join(name)), 0o600, "{name} must stay owner-only");
    }
}

#[test]
fn with_the_setting_records_are_group_readable_and_health_stays_private() {
    let private = private_dir();
    let root = private_dir();
    let shared = shared_dir(root.path());
    let cfg = ServiceConfig::load(&write_config(private.path(), &shared_example(private.path(), &shared))).unwrap();
    assert!(run_once(&cfg).unwrap().ok());
    let records = shared.join("records.jsonl");
    assert_eq!(std::fs::symlink_metadata(&records).unwrap().permissions().mode() & 0o7777, 0o640);
    assert_eq!(gid_of(&records), gid_of(&shared));
    assert_eq!(mode_of(&private.path().join("health.json")), 0o600, "health stays owner-only");
    assert!(!private.path().join("records.jsonl").exists());

    let path = write_config(private.path(), &shared_example(private.path(), &shared));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_spud-netsensord"))
        .arg("--config")
        .arg(&path)
        .arg("--check")
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines.first().unwrap().starts_with("shared_output_dir path="));
    assert!(lines.first().unwrap().ends_with(&format!(" group_gid={} mode=2750", gid_of(&shared))));
    assert_eq!(lines.get(1).copied(), Some(CONFIG_OK));
}

#[test]
fn shared_rotation_keeps_mode_group_and_identity_for_the_follower() {
    let private = private_dir();
    let root = private_dir();
    let shared = shared_dir(root.path());
    let cfg = ServiceConfig::load(&write_config(private.path(), &shared_example(private.path(), &shared))).unwrap();
    let dir = shared_of(&cfg);
    let records = shared.join("records.jsonl");
    let mut sink = RotatingRecordFile::open_shared(&records, MAX_RECORD_FILE_BYTES, 2, &dir).unwrap();
    sink.append_line(&marker_line(0)).unwrap();
    let first = identity(&records);
    // 255 lines fill one file; the 256th starts a new one.
    for index in 1..300 {
        sink.append_line(&marker_line(index)).unwrap();
    }
    // The follower finds the file it was reading by identity under its rotated name, and it is
    // still readable with the manager's own reader.
    let rotated = shared.join("records.jsonl.1");
    assert_eq!(identity(&rotated), first, "rotation renames: same inode");
    let mut text = String::new();
    std::io::Read::read_to_string(&mut spud_store::fs::open_regular_reader(&rotated).unwrap(), &mut text).unwrap();
    assert_eq!(text.lines().next().map(|l| l.get(..8).unwrap()), Some("00000000"));
    for index in 300..800 {
        sink.append_line(&marker_line(index)).unwrap();
    }
    drop(sink);
    assert!(!shared.join("records.jsonl.3").exists());
    for name in ["records.jsonl", "records.jsonl.1", "records.jsonl.2"] {
        let path = shared.join(name);
        assert_eq!(std::fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o7777, 0o640, "{name}");
        assert_eq!(gid_of(&path), gid_of(&shared), "{name}");
    }
    // A restart accepts what it left behind.
    shared_of(&cfg);
    assert!(run_once(&cfg).unwrap().ok());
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

    let link = root.path().join("link");
    std::os::unix::fs::symlink(&shared, &link).unwrap();
    let linked = ServiceConfig::load(&write_config(private.path(), &shared_example(private.path(), &link))).unwrap();
    assert_eq!(check(&linked).unwrap_err(), "shared_output_dir_symlink");
    let missing = root.path().join("missing");
    let gone = ServiceConfig::load(&write_config(private.path(), &shared_example(private.path(), &missing))).unwrap();
    assert_eq!(check(&gone).unwrap_err(), "shared_output_dir_missing");

    // A directory this account does not own: the first system directory owned by another account
    // (none may exist inside a test sandbox that maps every file to this account).
    use std::os::unix::fs::MetadataExt;
    let foreign = ["/", "/proc", "/usr", "/etc", "/dev"].into_iter().map(Path::new).find(|p| {
        std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && m.uid() != spud_store::fs::current_uid())
    });
    if let Some(foreign) = foreign {
        assert_eq!(service::check_shared_output_dir(foreign).unwrap_err().code(), "shared_output_dir_wrong_owner");
    }
}

#[test]
fn the_shared_directory_may_not_be_or_hold_the_health_file() {
    let private = private_dir();
    let root = private_dir();
    let shared = shared_dir(root.path());
    let inner = private.path().join("out");
    assert_eq!(load(&shared_example(private.path(), &inner)).unwrap_err(), "shared_output_dir_inside_state_dir");
    assert_eq!(load(&shared_example(private.path(), private.path())).unwrap_err(), "private_file_in_shared_output_dir");

    std::fs::create_dir(&inner).unwrap();
    std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o2750)).unwrap();
    let alias = root.path().join("alias");
    std::os::unix::fs::symlink(private.path(), &alias).unwrap();
    let cfg = ServiceConfig::load(&write_config(private.path(), &shared_example(private.path(), &alias.join("out")))).unwrap();
    assert_eq!(cfg.check_shared_output().unwrap_err().code(), "shared_output_dir_inside_state_dir");

    let mut value = shared_example(private.path(), &shared);
    value["records"] = json!(private.path().join("records.jsonl"));
    assert_eq!(load(&value).unwrap_err(), "records_not_in_shared_output_dir");
    let mut value = shared_example(private.path(), &shared);
    value["health"] = json!(shared.join("health.json"));
    assert_eq!(load(&value).unwrap_err(), "private_file_in_shared_output_dir");
    for bad in ["out", "/", "/srv/../out"] {
        let mut value = shared_example(private.path(), &shared);
        value["shared_output_dir"] = json!(bad);
        assert_eq!(load(&value).unwrap_err(), "shared_output_dir_invalid", "{bad}");
    }
}

#[test]
fn existing_record_files_that_are_looser_or_unsafe_are_refused() {
    let private = private_dir();
    let root = private_dir();
    let shared = shared_dir(root.path());
    let cfg = ServiceConfig::load(&write_config(private.path(), &shared_example(private.path(), &shared))).unwrap();
    for name in ["records.jsonl", "records.jsonl.1", "records.jsonl.4"] {
        let path = shared.join(name);
        std::fs::write(&path, b"").unwrap();
        for (mode, code) in [
            (0o660, "shared_output_file_group_writable"),
            (0o644, "shared_output_file_mode"),
            (0o600, "shared_output_file_mode"),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(cfg.check_shared_output().unwrap_err().code(), code, "{name} mode {mode:o}");
            assert_eq!(run_once(&cfg).unwrap_err(), code, "{name}");
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        shared_of(&cfg);
    }
    let rotated = shared.join("records.jsonl.2");
    std::os::unix::fs::symlink(private.path().join("elsewhere"), &rotated).unwrap();
    assert_eq!(run_once(&cfg).unwrap_err(), "shared_output_file_unsafe");
    std::fs::remove_file(&rotated).unwrap();
    std::fs::remove_file(shared.join("records.jsonl")).unwrap();
    std::os::unix::fs::symlink(private.path().join("elsewhere"), shared.join("records.jsonl")).unwrap();
    assert_eq!(run_once(&cfg).unwrap_err(), "shared_output_file_unsafe");
    assert!(!private.path().join("elsewhere").exists(), "a symbolic link is never followed");
}

// ---- status record ---------------------------------------------------------------

fn read_status(dir: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(dir.join(service::STATUS_FILE_NAME)).unwrap()).unwrap()
}

/// The status record sits beside the record file with the same access, and holds the keys a
/// watcher needs to tell quiet from blind from dead.
#[test]
fn a_status_record_is_written_beside_the_records_with_their_access() {
    let dir = private_dir();
    let cfg = ServiceConfig::load(&write_config(dir.path(), &example(dir.path()))).unwrap();
    assert_eq!(service::status_path(&cfg.records), dir.path().join("netsensor-status.json"));
    assert!(run_once(&cfg).unwrap().ok());
    let path = dir.path().join(service::STATUS_FILE_NAME);
    assert_eq!(mode_of(&path), 0o600, "private records, private status");
    let status = read_status(dir.path());
    let keys: Vec<&str> = status.as_object().unwrap().keys().map(String::as_str).collect();
    for key in [
        "schema", "generated_at_unix", "started_at_unix", "interval_secs", "interface", "state", "link_state",
        "frames_seen", "last_frame_at_unix", "seconds_since_last_frame", "quiet_after_secs",
        "capture_loss_observable", "seconds_since_capture_stats", "capture_dropped_total", "capture_loss_events",
        "last_capture_loss_at_unix", "capture_loss_recent", "fault",
    ] {
        assert!(keys.contains(&key), "{key} missing: {keys:?}");
    }
    assert_eq!(status["schema"], "spudguard.netsensor-status.v1");
    assert_eq!(status["state"], "stopped");
    assert_eq!(status["frames_seen"], 2);
    assert_eq!(status["last_frame_at_unix"], WALL as u64);
    assert_eq!(status["interval_secs"], service::DEFAULT_HEALTH_INTERVAL_SECS);
    assert_eq!(status["link_state"], "not_checked");
    let text = std::fs::read_to_string(&path).unwrap();
    for needle in ["192.0.2.10", "192.0.2.1\"", "02:00:00:00:00:01"] {
        assert!(!text.contains(needle), "{needle} leaked into the status record");
    }

    // Shared records: the status record is 0640 with the directory's group, like them.
    let private = private_dir();
    let root = private_dir();
    let shared = shared_dir(root.path());
    let cfg = ServiceConfig::load(&write_config(private.path(), &shared_example(private.path(), &shared))).unwrap();
    assert!(run_once(&cfg).unwrap().ok());
    assert!(run_once(&cfg).unwrap().ok(), "a second run replaces the shared status record");
    let path = shared.join(service::STATUS_FILE_NAME);
    assert_eq!(std::fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o7777, 0o640);
    assert_eq!(gid_of(&path), gid_of(&shared));
    assert!(!private.path().join(service::STATUS_FILE_NAME).exists());
    assert!(!shared.join(".netsensor-status.json.tmp").exists(), "no temporary file is left");

    // The status file may not take the place of another output.
    let mut value = example(dir.path());
    value["health"] = json!(dir.path().join(service::STATUS_FILE_NAME));
    assert_eq!(load(&value).unwrap_err(), "output_paths_not_distinct");
    let mut value = example(dir.path());
    value["quiet_after_secs"] = json!(9);
    assert_eq!(load(&value).unwrap_err(), "quiet_after_out_of_range");
}

/// A live-like source that is idle, reports clean statistics, moves the clock 100 s per read, and
/// reads the status record the service wrote before each read.
struct IdleLive<'a> {
    clock: &'a ManualClock,
    dir: PathBuf,
    reads: u32,
    until: u32,
    seen: Vec<String>,
    dropped: u64,
}

impl spud_netsensor::source::PacketSource for IdleLive<'_> {
    fn next_frame(&mut self, buf: &mut Vec<u8>) -> Result<Option<spud_netsensor::source::FrameMeta>, SensorError> {
        buf.clear();
        if let Ok(bytes) = std::fs::read(self.dir.join(service::STATUS_FILE_NAME)) {
            let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            self.seen.push(v["state"].as_str().unwrap().to_owned());
        }
        self.reads += 1;
        if self.reads == 2 {
            self.dropped = 3;
        }
        self.clock.set_mono(10_000 + u64::from(self.reads) * 100_000);
        self.clock.set_wall(WALL + f64::from(self.reads) * 100.0);
        Ok(None)
    }
    fn idle(&self) -> bool {
        self.reads < self.until
    }
    fn poll_each_frame(&self) -> bool {
        true
    }
    fn stats(&self) -> Option<SourceStats> {
        Some(SourceStats { received: 0, dropped: self.dropped, link: 0 })
    }
}

struct FixedLink(service::LinkState);

impl service::LinkProbe for FixedLink {
    fn link_state(&self) -> service::LinkState {
        self.0
    }
}

/// With no frame, a running sensor first shows recent loss as `degraded`, then `quiet`
/// once nothing was seen for `quiet_after_secs`; a link that is down shows `blind`.
#[test]
fn quiet_degraded_and_blind_are_told_apart() {
    let dir = private_dir();
    let mut value = example(dir.path());
    value["health_interval_secs"] = json!(1);
    value["quiet_after_secs"] = json!(250);
    let cfg = ServiceConfig::load(&write_config(dir.path(), &value)).unwrap();
    let clk = clock();
    let mut source = IdleLive { clock: &clk, dir: dir.path().to_path_buf(), reads: 0, until: 9, seen: Vec::new(), dropped: 0 };
    let up = FixedLink(service::LinkState::Up);
    let outcome = service::run_with_probe(
        &cfg, &mut source, OWN, Box::new(SequentialUidSource::new()), &clk, &AtomicBool::new(false), Some(&up),
    )
    .unwrap();
    assert!(outcome.ok(), "{:?}", outcome.last_error);
    // Loss is reported on the second read (t = 200 s) and is recent for five minutes; nothing is
    // seen at all, so after it the sensor is quiet.
    assert_eq!(source.seen.first().map(String::as_str), Some("running"));
    assert!(source.seen.contains(&"degraded".to_owned()), "{:?}", source.seen);
    assert_eq!(source.seen.last().map(String::as_str), Some("quiet"), "{:?}", source.seen);
    assert_eq!(read_status(dir.path())["state"], "stopped");
    let health = read_health(dir.path());
    assert_eq!(health["capture_state"], "stopped");
    assert_eq!(health["link_state"], "up");

    let mut source = IdleLive { clock: &clk, dir: dir.path().to_path_buf(), reads: 0, until: 3, seen: Vec::new(), dropped: 0 };
    let down = FixedLink(service::LinkState::Down);
    service::run_with_probe(&cfg, &mut source, OWN, Box::new(SequentialUidSource::new()), &clk, &AtomicBool::new(false), Some(&down))
        .unwrap();
    assert_eq!(source.seen.last().map(String::as_str), Some("blind"), "{:?}", source.seen);
    assert_eq!(read_status(dir.path())["link_state"], "down");
}

#[test]
fn capture_state_precedence() {
    use service::{CaptureFacts, capture_state};
    let base = CaptureFacts { stopped: false, faulted: false, link_blind: false, loss_recent: false, quiet: false };
    assert_eq!(capture_state(&base), "running");
    assert_eq!(capture_state(&CaptureFacts { quiet: true, ..base }), "quiet");
    assert_eq!(capture_state(&CaptureFacts { quiet: true, loss_recent: true, ..base }), "degraded");
    assert_eq!(capture_state(&CaptureFacts { loss_recent: true, link_blind: true, ..base }), "blind");
    assert_eq!(capture_state(&CaptureFacts { link_blind: true, faulted: true, ..base }), "faulted");
    assert_eq!(capture_state(&CaptureFacts { stopped: true, ..base }), "stopped");
    assert_eq!(capture_state(&CaptureFacts { stopped: true, faulted: true, ..base }), "faulted");
    for (text, label) in [("up\n", "up"), ("down\n", "down"), ("lowerlayerdown", "lowerlayerdown"), ("weird", "unrecognized")] {
        assert_eq!(service::LinkState::from_operstate(text).label(), label);
    }
    assert!(service::LinkState::Down.is_blind() && service::LinkState::NotPresent.is_blind());
    assert!(!service::LinkState::Unknown.is_blind() && !service::LinkState::Unreadable.is_blind());
}

/// Fragments are not reassembled, but how many and how many bytes are said in the status
/// record and in health, with the time they were last seen.
#[test]
fn fragments_are_counted_in_the_status_record() {
    let dir = private_dir();
    let cfg = ServiceConfig::load(&write_config(dir.path(), &example(dir.path()))).unwrap();
    let mut frag = Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 1, 2).payload(b"zz").build();
    frag[20] = 0x20; // IPv4 "more fragments"
    let frag_len = frag.len() as u64;
    let mut source = two_udp_frames();
    source.push(T0 + 2_000_000, frag);
    let stop = AtomicBool::new(false);
    assert!(service::run_with(&cfg, &mut source, OWN, Box::new(SequentialUidSource::new()), &clock(), &stop).unwrap().ok());
    let status = read_status(dir.path());
    assert_eq!(status["fragments_seen"], 1);
    assert_eq!(status["fragment_bytes"], frag_len);
    assert_eq!(status["last_fragment_at_unix"], WALL as u64);
    let health = read_health(dir.path());
    assert_eq!(health["fragment_bytes"], frag_len);
    assert_eq!(health["loss_indicators"]["decode_fragments"], 1);
}

#[test]
fn extended_sidecar_wires_tls_ja4_cert_flags_quic_and_l2_anomaly_when_opted_in() {
    use spud_netsensor::fixtures::Tcp;

    // 1. Validation refusals: enabling any extended collector without extended_records fails closed.
    let dir = private_dir();
    for flag in ["emit_tls_ja4", "emit_quic"] {
        let mut bad = example(dir.path());
        bad[flag] = json!(true);
        assert_eq!(load(&bad).unwrap_err(), "extended_records_required");
    }
    let mut bad_l2_no_sink = example(dir.path());
    bad_l2_no_sink["l2_anomaly"] = json!({ "gateway_ips": ["192.0.2.1"] });
    assert_eq!(load(&bad_l2_no_sink).unwrap_err(), "extended_records_required");

    let mut bad_ip = example(dir.path());
    bad_ip["extended_records"] = json!(dir.path().join("extended.jsonl"));
    bad_ip["l2_anomaly"] = json!({ "gateway_ips": ["not-an-ip"] });
    assert_eq!(load(&bad_ip).unwrap_err(), "l2_gateway_ip_invalid");

    let mut bad_mac = example(dir.path());
    bad_mac["extended_records"] = json!(dir.path().join("extended.jsonl"));
    bad_mac["l2_anomaly"] = json!({
        "authorized_dhcp_servers": [{ "ip": "192.0.2.1", "mac": "00:00:5E:00:53:10" }]
    });
    assert_eq!(load(&bad_mac).unwrap_err(), "l2_mac_invalid");

    let mut collide = example(dir.path());
    collide["extended_records"] = json!(dir.path().join("records.jsonl.1"));
    collide["emit_quic"] = json!(true);
    assert_eq!(load(&collide).unwrap_err(), "output_paths_not_distinct");

    // Colliding with status temporary sibling (.netsensor-status.json.tmp) must also be refused.
    let mut collide_tmp = example(dir.path());
    collide_tmp["extended_records"] = json!(dir.path().join(".netsensor-status.json.tmp"));
    collide_tmp["emit_quic"] = json!(true);
    assert_eq!(load(&collide_tmp).unwrap_err(), "output_paths_not_distinct");

    // 2. End-to-end opt-in run with TLS 1.2 (JA4 + self-signed short-lived cert), QUIC v1 Initial, and gateway ARP flip.
    let ext_path = dir.path().join("extended.jsonl");
    let mut value = example(dir.path());
    value["extended_records"] = json!(&ext_path);
    value["emit_tls_ja4"] = json!(true);
    value["emit_quic"] = json!(true);
    value["l2_anomaly"] = json!({
        "gateway_ips": ["192.0.2.1"],
        "arp_ttl_secs": 3600,
        "cooldown_secs": 60
    });
    let cfg = ServiceConfig::load(&write_config(dir.path(), &value)).unwrap();

    // Build synthetic QUIC v1 Initial (padded to 1200 bytes).
    let mut quic_payload = vec![0xc3, 0x00, 0x00, 0x00, 0x01, 8];
    quic_payload.extend_from_slice(&[0x11; 8]); // dcid
    quic_payload.push(0); // scid len 0
    quic_payload.push(0); // token len 0
    quic_payload.extend_from_slice(&[0x40, 0x20]); // payload len = 32
    quic_payload.resize(1200, 0);

    // Build synthetic TLS 1.2 handshake (ClientHello with SNI + ServerHello + self-signed 3-day Certificate + CCS).
    let tls_rec = |content_type: u8, body: &[u8]| -> Vec<u8> {
        let mut out = vec![content_type, 3, 3, (body.len() >> 8) as u8, body.len() as u8];
        out.extend_from_slice(body);
        out
    };
    let tls_hs = |hs_type: u8, body: &[u8]| -> Vec<u8> {
        let mut out = vec![hs_type, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
        out.extend_from_slice(body);
        out
    };
    let sni_host = b"sentinel-ja4.example.test";
    let mut sni_list = vec![0u8];
    sni_list.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
    sni_list.extend_from_slice(sni_host);
    let mut sni_ext = vec![0, 0];
    let sni_data_len = 2 + sni_list.len();
    sni_ext.extend_from_slice(&(sni_data_len as u16).to_be_bytes());
    sni_ext.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(&sni_list);
    let mut ch_body = vec![3, 3];
    ch_body.extend_from_slice(&[0x42; 32]); // random
    ch_body.push(0); // sid len
    ch_body.extend_from_slice(&2u16.to_be_bytes()); // cipher len
    ch_body.extend_from_slice(&0xc02fu16.to_be_bytes()); // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    ch_body.extend_from_slice(&[1, 0]); // compression
    ch_body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&sni_ext);
    let ch_rec = tls_rec(22, &tls_hs(1, &ch_body));

    let mut sh_body = vec![3, 3];
    sh_body.extend_from_slice(&[0x24; 32]);
    sh_body.push(0); // sid len
    sh_body.extend_from_slice(&0xc02fu16.to_be_bytes());
    sh_body.push(0); // compression
    let sh_rec = tls_rec(22, &tls_hs(2, &sh_body));

    let der_wrap = |tag: u8, body: &[u8]| -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.push((body.len() >> 8) as u8);
            out.push(body.len() as u8);
        }
        out.extend_from_slice(body);
        out
    };
    let mut tbs = Vec::new();
    tbs.extend_from_slice(&der_wrap(0xa0, &der_wrap(0x02, &[2])));
    tbs.extend_from_slice(&der_wrap(0x02, &[1]));
    tbs.extend_from_slice(&der_wrap(0x30, &[0x06, 0x01, 0x00]));
    let cn = der_wrap(0x30, b"CN=sentinel-cert.example.test");
    tbs.extend_from_slice(&cn);
    let mut val = Vec::new();
    val.extend_from_slice(&der_wrap(0x17, b"261201000000Z"));
    val.extend_from_slice(&der_wrap(0x17, b"261204000000Z"));
    tbs.extend_from_slice(&der_wrap(0x30, &val));
    tbs.extend_from_slice(&cn);
    let leaf = der_wrap(0x30, &der_wrap(0x30, &tbs));
    let mut cert_body = Vec::new();
    let chain_len = 3 + leaf.len();
    cert_body.extend_from_slice(&[(chain_len >> 16) as u8, (chain_len >> 8) as u8, chain_len as u8]);
    cert_body.extend_from_slice(&[(leaf.len() >> 16) as u8, (leaf.len() >> 8) as u8, leaf.len() as u8]);
    cert_body.extend_from_slice(&leaf);
    let cert_rec = tls_rec(22, &tls_hs(11, &cert_body));
    let ccs_rec = tls_rec(20, &[1]);

    // Build two ARP reply frames flipping gateway 192.0.2.1 MAC.
    let arp_frame = |mac: [u8; 6], ip: [u8; 4]| -> Vec<u8> {
        let mut f = Vec::with_capacity(42);
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&mac);
        f.extend_from_slice(&0x0806u16.to_be_bytes());
        f.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]); // Ethernet/IPv4 reply
        f.extend_from_slice(&mac);
        f.extend_from_slice(&ip);
        f.extend_from_slice(&OWN.0);
        f.extend_from_slice(&CLIENT);
        f
    };

    let mut source = MemorySource::new();
    source.push(T0, Pkt::udp_v4(Eth::from(OWN), CLIENT, SERVER, 40_002, 443).payload(&quic_payload).build());
    // TCP handshake + TLS 1.2 + CCS.
    source.push(T0 + 1_000_000, Pkt::tcp_v4(Eth::from(OWN), CLIENT, SERVER, Tcp::new(50_001, 443, 100, 0, "S")).build());
    source.push(T0 + 2_000_000, Pkt::tcp_v4(Eth::to(OWN), SERVER, CLIENT, Tcp::new(443, 50_001, 500, 101, "SA")).build());
    source.push(T0 + 3_000_000, Pkt::tcp_v4(Eth::from(OWN), CLIENT, SERVER, Tcp::new(50_001, 443, 101, 501, "A")).payload(&ch_rec).build());
    let mut s_bytes = Vec::new();
    s_bytes.extend_from_slice(&sh_rec);
    s_bytes.extend_from_slice(&cert_rec);
    s_bytes.extend_from_slice(&ccs_rec);
    source.push(
        T0 + 4_000_000,
        Pkt::tcp_v4(Eth::to(OWN), SERVER, CLIENT, Tcp::new(443, 50_001, 501, 101 + ch_rec.len() as u32, "A"))
            .payload(&s_bytes)
            .build(),
    );
    source.push(
        T0 + 5_000_000,
        Pkt::tcp_v4(Eth::from(OWN), CLIENT, SERVER, Tcp::new(50_001, 443, 101 + ch_rec.len() as u32, 501 + s_bytes.len() as u32, "A"))
            .payload(&ccs_rec)
            .build(),
    );
    source.push(T0 + 6_000_000, arp_frame([0x00, 0x00, 0x5e, 0x00, 0x53, 0x10], SERVER));
    source.push(T0 + 7_000_000, arp_frame([0x00, 0x00, 0x5e, 0x00, 0x53, 0x20], SERVER));

    let outcome = service::run_with(&cfg, &mut source, OWN, Box::new(SequentialUidSource::new()), &clock(), &AtomicBool::new(false)).unwrap();
    assert!(outcome.ok(), "{:?}", outcome.last_error);

    let ext_raw = std::fs::read_to_string(&ext_path).unwrap();
    assert!(!ext_raw.contains("sentinel-ja4.example.test"), "SNI must never leak into extended sidecar");
    assert!(!ext_raw.contains("sentinel-cert.example.test"), "cert CN must never leak into extended sidecar");
    let rows: Vec<serde_json::Value> = ext_raw.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(rows.len(), 3, "expected quic_initial, tls_meta, l2_arp_spoof: {rows:?}");
    assert!(rows.iter().all(|r| r["schema"] == "spudguard.netsensor-extended.v1"));

    let quic_row = rows.iter().find(|r| r["kind"] == "quic_initial").expect("quic_initial row");
    assert_eq!(quic_row["version"], "quic-v1");
    assert_eq!(quic_row["padded_to_min_mtu"], true);
    assert_eq!(quic_row["orig_p"], 40_002);
    assert_eq!(quic_row["resp_p"], 443);

    let tls_row = rows.iter().find(|r| r["kind"] == "tls_meta").expect("tls_meta row");
    assert!(tls_row["ja4"].as_str().unwrap().starts_with("t12d"), "ja4={}", tls_row["ja4"]);
    assert_eq!(tls_row["established"], true);
    assert_eq!(tls_row["cert_flags"]["self_issued"], true);
    assert_eq!(tls_row["cert_flags"]["short_lived"], true);
    assert_eq!(tls_row["cert_flags"]["validity_days"], 3);

    let l2_row = rows.iter().find(|r| r["kind"] == "l2_arp_spoof").expect("l2_arp_spoof row");
    assert_eq!(l2_row["ip"], "192.0.2.1");
    assert_eq!(l2_row["is_gateway"], true);
    assert_eq!(l2_row["prev_mac"], "00:00:5e:00:53:10");
    assert_eq!(l2_row["src_mac"], "00:00:5e:00:53:20");

    // Primary records.jsonl stays strictly projected-v1 and opt-in health.extended reports written/degraded.
    let primary_raw = std::fs::read_to_string(dir.path().join("records.jsonl")).unwrap();
    assert!(!primary_raw.contains("netsensor-extended"));
    let health = read_health(dir.path());
    assert_eq!(health["degraded"], false);
    assert_eq!(health["extended"]["written"], 3);
    assert_eq!(health["extended"]["dropped"], 0);
    assert_eq!(health["extended"]["write_failures"], 0);
    assert_eq!(health["extended"]["sync_failures"], 0);
    assert_eq!(health["extended"]["degraded"], false);
}

struct DiscardRecords;

impl RecordSink for DiscardRecords {
    fn accept(&mut self, _record: &Record, _bytes: &[u8]) -> Result<(), SinkError> {
        Ok(())
    }
}

impl RecordOutput for DiscardRecords {}

struct FailingExtendedSink {
    append_calls: u64,
    sync_calls: u64,
}

impl service::ExtendedSink for FailingExtendedSink {
    fn append_extended(&mut self, _canonical_json: &[u8]) -> Result<(), SinkError> {
        self.append_calls += 1;
        Err(SinkError::Failed)
    }

    fn sync_extended(&mut self) -> Result<(), SinkError> {
        self.sync_calls += 1;
        Err(SinkError::Failed)
    }
}

struct CountingExtendedSink {
    lines: u64,
}

impl service::ExtendedSink for CountingExtendedSink {
    fn append_extended(&mut self, _canonical_json: &[u8]) -> Result<(), SinkError> {
        self.lines += 1;
        Ok(())
    }
}

#[test]
fn extended_sidecar_large_batch_failures_default_off_health_and_alias_containment() {
    // 1. Default-off health.json is byte-identical to a HealthRecord without `extended`.
    let default_dir = private_dir();
    let default_cfg = ServiceConfig::load(&write_config(default_dir.path(), &example(default_dir.path()))).unwrap();
    let mut default_src = two_udp_frames();
    let out = service::run_with(
        &default_cfg,
        &mut default_src,
        OWN,
        Box::new(SequentialUidSource::new()),
        &clock(),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert!(out.ok());
    let default_health_bytes = std::fs::read(default_dir.path().join("health.json")).unwrap();
    let default_health_str = std::str::from_utf8(&default_health_bytes).unwrap();
    assert!(!default_health_str.contains("\"extended\""), "default-off health must omit extended: {default_health_str}");

    // 2. Alternate-path / symlinked containment & alias refusal.
    let parent_root = private_dir();
    let priv_dir = parent_root.path().join("state");
    std::fs::create_dir(&priv_dir).unwrap();
    std::fs::set_permissions(&priv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let shared = shared_dir(parent_root.path());
    let shared_sub = shared.join("sub");
    std::fs::create_dir(&shared_sub).unwrap();
    let link_into_shared = parent_root.path().join("link-shared-sub");
    std::os::unix::fs::symlink(&shared_sub, &link_into_shared).unwrap();
    let link_to_priv = parent_root.path().join("link-priv");
    std::os::unix::fs::symlink(&priv_dir, &link_to_priv).unwrap();

    // 2a. Parent traversal (`..`) and interior `.` segment refused in extended_records.
    for bad_rel in [priv_dir.join("sub/../extended.jsonl"), priv_dir.join("./extended.jsonl")] {
        let mut bad_p = example(&priv_dir);
        bad_p["extended_records"] = json!(bad_rel);
        bad_p["emit_quic"] = json!(true);
        assert_eq!(load(&bad_p).unwrap_err(), "output_path_invalid", "{bad_rel:?}");
    }

    // 2b. Symlinked alternate path aliasing health.json or records.jsonl.1 refused at validate().
    let mut alias_rec = example(&priv_dir);
    alias_rec["extended_records"] = json!(link_to_priv.join("records.jsonl.1"));
    alias_rec["emit_quic"] = json!(true);
    assert_eq!(load(&alias_rec).unwrap_err(), "output_paths_not_distinct");

    let mut alias_htmp = example(&priv_dir);
    alias_htmp["extended_records"] = json!(link_to_priv.join(".health.json.tmp.1"));
    alias_htmp["emit_quic"] = json!(true);
    assert_eq!(load(&alias_htmp).unwrap_err(), "output_paths_not_distinct");

    // 2c. Symlinked alternate path resolving inside shared_output_dir/sub refused by check_shared_output().
    let mut shared_alias = shared_example(&priv_dir, &shared);
    shared_alias["extended_records"] = json!(link_into_shared.join("extended.jsonl"));
    shared_alias["emit_quic"] = json!(true);
    let shared_cfg = ServiceConfig::load(&write_config(&priv_dir, &shared_alias)).unwrap();
    assert_eq!(shared_cfg.check_shared_output().unwrap_err().code(), "private_file_in_shared_output_dir");

    // 2d. Symmetric direction: shared_output_dir reached via a 2-level intermediate symlink
    //     (alias-to-mid -> priv_dir/mid; shared = alias-to-mid/inner-shared) whose lexical
    //     ancestors never touch priv_dir, so ONLY canonical ancestor resolution catches it.
    let priv_mid = priv_dir.join("mid");
    std::fs::create_dir(&priv_mid).unwrap();
    let priv_nested_shared = priv_mid.join("inner-shared");
    std::fs::create_dir(&priv_nested_shared).unwrap();
    std::fs::set_permissions(&priv_nested_shared, std::fs::Permissions::from_mode(0o2750)).unwrap();
    let sym_mid = parent_root.path().join("alias-to-mid");
    std::os::unix::fs::symlink(&priv_mid, &sym_mid).unwrap();
    let aliased_shared = sym_mid.join("inner-shared");
    let mut sym_shared_val = shared_example(&priv_dir, &aliased_shared);
    sym_shared_val["extended_records"] = json!(priv_dir.join("extended.jsonl"));
    sym_shared_val["emit_quic"] = json!(true);
    let sym_shared_cfg = ServiceConfig::load(&write_config(&priv_dir, &sym_shared_val)).unwrap();
    assert_eq!(sym_shared_cfg.check_shared_output().unwrap_err().code(), "shared_output_dir_inside_state_dir");

    // 3. Large batch (> 256 FINALIZE_BATCH_RECORDS and > 2,048 MAX_EXTENDED_OUTBOX) drains ALL 2,100 QUIC extended records.
    let mut quic_payload = vec![0xc3, 0x00, 0x00, 0x00, 0x01, 8];
    quic_payload.extend_from_slice(&[0x11; 8]); // dcid
    quic_payload.push(0); // scid len 0
    quic_payload.push(0); // token len 0
    quic_payload.extend_from_slice(&[0x40, 0x20]); // payload len = 32
    quic_payload.resize(1200, 0);

    let batch_dir = private_dir();
    let mut batch_val = example(batch_dir.path());
    batch_val["extended_records"] = json!(batch_dir.path().join("ext.jsonl"));
    batch_val["emit_quic"] = json!(true);
    let batch_cfg = ServiceConfig::load(&write_config(batch_dir.path(), &batch_val)).unwrap();
    let mut big_src = MemorySource::new();
    for i in 0u16..2_100 {
        let sport = 10_000 + i;
        big_src.push(
            T0 + u64::from(i) * 1_000,
            Pkt::udp_v4(Eth::from(OWN), CLIENT, SERVER, sport, 443).payload(&quic_payload).build(),
        );
    }
    let mut rec_discard = DiscardRecords;
    let mut ext_count = CountingExtendedSink { lines: 0 };
    let batch_out = service::run_with_sinks(
        &batch_cfg,
        &mut big_src,
        OWN,
        Box::new(SequentialUidSource::new()),
        &clock(),
        &AtomicBool::new(false),
        &mut rec_discard,
        Some(&mut ext_count),
    )
    .unwrap();
    assert!(batch_out.ok());
    assert_eq!(ext_count.lines, 2_100, "all 2,100 extended records must drain across batch boundaries");
    let bh = read_health(batch_dir.path());
    assert_eq!(bh["degraded"], false);
    assert_eq!(bh["extended"]["written"], 2_100);
    assert_eq!(bh["extended"]["dropped"], 0);
    assert_eq!(bh["extended"]["degraded"], false);

    // 4. Failing ExtendedSink records write_failures + sync_failures and folds into top-level health.degraded.
    let fail_dir = private_dir();
    let mut fail_val = example(fail_dir.path());
    fail_val["extended_records"] = json!(fail_dir.path().join("ext.jsonl"));
    fail_val["emit_quic"] = json!(true);
    let fail_cfg = ServiceConfig::load(&write_config(fail_dir.path(), &fail_val)).unwrap();
    let mut fail_src = MemorySource::new();
    fail_src.push(T0, Pkt::udp_v4(Eth::from(OWN), CLIENT, SERVER, 40_002, 443).payload(&quic_payload).build());
    let mut fail_rec = DiscardRecords;
    let mut fail_ext = FailingExtendedSink { append_calls: 0, sync_calls: 0 };
    let fail_out = service::run_with_sinks(
        &fail_cfg,
        &mut fail_src,
        OWN,
        Box::new(SequentialUidSource::new()),
        &clock(),
        &AtomicBool::new(false),
        &mut fail_rec,
        Some(&mut fail_ext),
    )
    .unwrap();
    assert!(fail_out.ok(), "primary capture stays operational when optional extended sink fails");
    assert_eq!(fail_ext.append_calls, 1);
    assert_eq!(fail_ext.sync_calls, 1);
    let fh = read_health(fail_dir.path());
    assert_eq!(fh["degraded"], true, "extended failure must fold into top-level health.degraded");
    assert_eq!(fh["extended"]["written"], 0);
    assert_eq!(fh["extended"]["write_failures"], 1);
    assert_eq!(fh["extended"]["sync_failures"], 1);
    assert_eq!(fh["extended"]["degraded"], true);
}
