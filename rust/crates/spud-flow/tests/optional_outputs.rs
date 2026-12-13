//! The optional outputs (conversation summary, door table, door alerts) never change, delay or stop
//! the existing outputs.
//!
//! `off_mode_outputs_match_the_previous_build` compares the alert, record, state and health files of
//! a configuration without any optional section against fixtures made by the build before the
//! optional outputs existed, plus the exact triggering-flow fields now emitted on alerts.
//! The receipt records the generation command and revision.

mod support;

use serde_json::json;
use spud_flow::ingress::{ManualClock, ScriptedSource};
use spud_flow::service::{self, ServiceConfig};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use support::*;

const START_UNIX: u64 = 1_793_580_000;

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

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
        "health": dir.join("health.json"),
        "state": dir.join("state.json")
    })
}

fn write_config(dir: &Path, value: &serde_json::Value) -> PathBuf {
    let path = dir.join("flowd.json");
    std::fs::write(&path, value.to_string()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn clock() -> ManualClock {
    let clock = ManualClock::default();
    clock.mono.set(10_000);
    clock.wall.set(START_UNIX * 1_000_000_000);
    clock
}

/// One flow to an admin port (one detector alert), and three outside addresses reaching one inside
/// port with the replies: a door once learning is over.
fn datagrams() -> Vec<Vec<u8>> {
    let mut recs = vec![canonical_record([192, 0, 2, 148], [198, 51, 100, 11], 5555, 22, 6, 100, 1, [2, 0, 0, 0, 0, 1])];
    for (i, last) in [5u8, 6, 7].into_iter().enumerate() {
        let port = 40_000 + i as u16;
        recs.push(canonical_record([203, 0, 113, last], [192, 0, 2, 150], port, 8443, 6, 500, 3, [2, 0, 0, 0, 0, 2]));
        recs.push(canonical_record([192, 0, 2, 150], [203, 0, 113, last], 8443, port, 6, 900, 3, [2, 0, 0, 0, 0, 2]));
    }
    vec![canonical_message(0), canonical_data(1, &recs)]
}

struct Run {
    dir: tempfile::TempDir,
    optional: tempfile::TempDir,
    alerts: Vec<u8>,
    records: Vec<u8>,
    state: Vec<u8>,
    health: serde_json::Value,
    health_bytes: Vec<u8>,
}

fn run(extra: &dyn Fn(&Path, &Path, &mut serde_json::Value)) -> Run {
    let dir = private_dir();
    let d = dir.path().to_path_buf();
    let mut value = example(&d);
    let optional = optional_filesystem();
    extra(&d, optional.path(), &mut value);
    let cfg = ServiceConfig::load(&write_config(&d, &value)).unwrap();
    let source = ScriptedSource::new(datagrams().into_iter().map(|g| (g, peer())));
    let stop = AtomicBool::new(false);
    let outcome = service::run_with(&cfg, source, clock(), &stop).unwrap();
    assert!(outcome.ok(), "the collector ran to the end of its input");
    let read = |n: &str| std::fs::read(d.join(n)).unwrap();
    let health_bytes = read("health.json");
    let health = serde_json::from_slice(&health_bytes).unwrap();
    Run { alerts: read("alerts.jsonl"), records: read("records.jsonl"), state: read("state.json"), health, health_bytes, dir, optional }
}

/// The health record with the fields a run cannot repeat (the process id) and the optional
/// outputs' own keys taken out.
fn comparable(health: &serde_json::Value) -> serde_json::Value {
    let mut h = health.clone();
    let o = h.as_object_mut().unwrap();
    o.insert("pid".into(), json!(0));
    for k in ["conversation_summary", "doors", "optional_outputs"] {
        o.remove(k);
    }
    h
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/off_mode")
}

#[test]
fn off_mode_outputs_match_the_previous_build() {
    let r = run(&|_, _, _| {});
    let mut health = r.health_bytes;
    let marker = b",\"pid\":";
    let pid_start = health.windows(marker.len()).position(|bytes| bytes == marker).unwrap() + marker.len();
    let pid = std::process::id().to_string();
    let pid_end = pid_start + pid.len();
    assert_eq!(&health[pid_start..pid_end], pid.as_bytes());
    assert_eq!(health[pid_end], b',');
    health.splice(pid_start..pid_end, *b"0");
    let dir = fixtures();
    // Keep the historical fixture intact. Require exactly the extra fields present in the
    // admin-port record above, with the same sorted, compact JSON and trailing newline.
    let previous = std::fs::read_to_string(dir.join("alerts.jsonl")).unwrap();
    let mut expected: serde_json::Value = serde_json::from_str(&previous).unwrap();
    assert_eq!(format!("{expected}\n"), previous);
    expected["bytes"] = json!(100);
    expected["packets"] = json!(1);
    expected["proto"] = json!("tcp");
    expected["proto_num"] = json!(6);
    expected["srcport"] = json!(5555);
    assert_eq!(r.alerts, format!("{expected}\n").as_bytes());
    let files = [("records.jsonl", &r.records), ("state.json", &r.state), ("health.json", &health)];
    for (name, bytes) in files {
        assert_eq!(&std::fs::read(dir.join(name)).unwrap(), bytes, "{name} differs from the previous build's bytes");
    }
    assert!(r.health.get("optional_outputs").is_none() && r.health.get("doors").is_none());
    assert!(r.health.get("conversation_summary").is_none());
}

// The named outside address satisfies both descriptions. The detector's existing outside-first
// source check must still account for it once. Run through the normal config and health writer.
#[test]
fn rule_flow_counts_partition_the_presented_flows() {
    let mixed = |cfg: &mut serde_json::Value| {
        cfg["site"]["gateway_addresses"] = json!(["198.51.100.10", "203.0.113.5"]);
    };
    let off = run(&|_, _, cfg| mixed(cfg));
    let r = run(&|_, _, cfg| {
        mixed(cfg);
        cfg["health_rule_flow_counts"] = json!(true);
    });
    let detector = &r.health["detector"];
    assert_eq!(detector["flows"], 8);
    assert_eq!(detector["rule_flow_counts"], json!({
        "reached_rules": 4, "excluded_outside_site": 3, "excluded_named_gateway": 1
    }));
    let old: serde_json::Value = serde_json::from_slice(&std::fs::read(fixtures().join("health.json")).unwrap()).unwrap();
    assert!(old["detector"].get("rule_flow_counts").is_none());
    assert_eq!(r.health["network_pairs"], old["network_pairs"]);
    assert_eq!(r.health["alerts_written"], 1);
    // Compare bytes, including field order. Get the on-wire member from typed health
    // (JSON Value's map order is not its serialization order).
    let on = std::str::from_utf8(&r.health_bytes).unwrap();
    let (before, rest) = on.split_once(",\"rule_flow_counts\":").unwrap();
    let (value, after) = rest.split_once('}').unwrap();
    assert_eq!(serde_json::from_str::<serde_json::Value>(&format!("{value}}}")).unwrap(), detector["rule_flow_counts"]);
    assert_eq!([before, after].concat().as_bytes(), off.health_bytes);
    assert_eq!((r.alerts, r.records, r.state), (off.alerts, off.records, off.state));
}

#[test]
fn template_only_datagram_crossing_the_boundary_reaches_the_real_summary_writer() {
    use spud_flow::conversation::{Gaps, SummaryLine, parse_summary_line};
    use spud_flow::ingress::{Clock, DatagramSource, Recv};
    use std::cell::Cell;
    use std::rc::Rc;
    let boundary = (START_UNIX / 300 + 1) * 300 * 1_000_000_000;
    struct ReceiptClock { high: Rc<Cell<bool>>, boundary: u64 }
    impl Clock for ReceiptClock {
        fn mono_ms(&self) -> u64 { 1_000 }
        fn wall_ns(&self) -> u64 {
            if self.high.replace(false) { self.boundary + 5_000_000 } else { self.boundary - 5_000_000 }
        }
    }
    struct TemplateSource { high: Rc<Cell<bool>>, inner: ScriptedSource }
    impl DatagramSource for TemplateSource {
        fn recv(&mut self, buf: &mut [u8]) -> std::io::Result<Recv> {
            let result = self.inner.recv(buf)?;
            self.high.set(matches!(result, Recv::Datagram { .. }));
            Ok(result)
        }
    }
    let required = private_dir();
    let optional = optional_filesystem();
    let path = optional.path().join("summary");
    let mut value = example(required.path());
    value["conversation_summary"] = json!({"path":path});
    let cfg = ServiceConfig::load(&write_config(required.path(), &value)).unwrap();
    let high = Rc::new(Cell::new(false));
    let clock = ReceiptClock { high: Rc::clone(&high), boundary };
    let source = TemplateSource { high, inner: ScriptedSource::new([
        (ipfix(0, 1, &[ipfix_tpl_set(256, &canonical_fields())]), peer())
    ]) };
    let outcome = service::run_with(&cfg, source, clock, &AtomicBool::new(false)).unwrap();
    assert!(outcome.ok());
    assert_eq!((outcome.received, outcome.records), (1, 0));
    let bytes = std::fs::read(path).unwrap();
    let slots: Vec<_> = bytes.split(|b| *b == b'\n').filter_map(|line| match parse_summary_line(line) {
        Ok(SummaryLine::Slot(slot)) => Some(slot),
        _ => None,
    }).collect();
    assert_eq!(slots.len(), 2);
    assert!(slots.iter().all(|slot| slot.gaps.contains(Gaps::CLOCK_STEP_BACKWARD)));
}

#[test]
fn actual_kernel_polls_bound_the_slots_a_successor_can_certify() {
    use spud_flow::ingress::{Clock, DatagramSource, KernelDrops, Recv};
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    /// Each poll's second, and the count it read.
    type Polls = Rc<RefCell<Vec<(u64, Option<u64>)>>>;
    #[derive(Clone, Copy)]
    enum SourceCase { Healthy, Lost, Stale, Unsupported, LateBaseline, Wrapped, FinalLoss }
    struct TimedSource { second: Rc<Cell<u64>>, polls: Polls, case: SourceCase }
    impl DatagramSource for TimedSource {
        fn recv(&mut self, _: &mut [u8]) -> std::io::Result<Recv> {
            let t = self.second.get();
            if t >= 429 { return Ok(Recv::Closed); }
            self.second.set(t + 1);
            Ok(Recv::Idle)
        }
        fn kernel_drops(&mut self) -> KernelDrops {
            let t = self.second.get();
            let value = match self.case {
                SourceCase::Healthy => Some(0),
                SourceCase::Lost if t == 303 => None,
                SourceCase::Lost => Some(u64::from(t >= 308)),
                SourceCase::Stale => (t < 303).then_some(0),
                SourceCase::Unsupported => None,
                SourceCase::LateBaseline => (t >= 308).then_some(0),
                SourceCase::Wrapped if t < 303 => Some(u64::from(u32::MAX)),
                SourceCase::Wrapped => Some(u64::from(t >= 308)),
                SourceCase::FinalLoss if (303..429).contains(&t) => None,
                SourceCase::FinalLoss => Some(u64::from(t == 429)),
            };
            self.polls.borrow_mut().push((t, value));
            value.map_or(KernelDrops::Unknown, |drops| KernelDrops::Counted { drops, queued_bytes: 0 })
        }
    }
    struct Wall(Rc<Cell<u64>>);
    impl Clock for Wall {
        fn mono_ms(&self) -> u64 { self.0.get() * 1000 }
        fn wall_ns(&self) -> u64 { (START_UNIX + self.0.get()) * 1_000_000_000 }
    }
    for case in [SourceCase::Healthy, SourceCase::Lost, SourceCase::Stale, SourceCase::Unsupported,
        SourceCase::LateBaseline, SourceCase::Wrapped, SourceCase::FinalLoss] {
        let required = private_dir();
        let optional = optional_filesystem();
        let mut cfg = example(required.path());
        cfg["health_interval_secs"] = json!(3600);
        cfg["conversation_summary"] = json!({"path":optional.path().join("slots"), "slot_secs":60});
        // Avoid unrelated timed state writes in this synthetic 426-second receive trace.
        cfg.as_object_mut().unwrap().remove("state");
        let config_path = write_config(required.path(), &cfg);
        let config = ServiceConfig::load(&config_path).unwrap();
        let t = Rc::new(Cell::new(3));
        let polls = Rc::new(RefCell::new(Vec::new()));
        let source = TimedSource { second: Rc::clone(&t), polls: Rc::clone(&polls), case };
        let run = service::run_with(&config, source, Wall(t), &AtomicBool::new(false)).unwrap();
        assert!(run.ok());
        if matches!(case, SourceCase::Lost) {
            let polls = polls.borrow();
            assert!(polls.windows(3).any(|p| p == [(298, Some(0)), (303, None), (308, Some(1))]));
        }
        assert_eq!(polls.borrow().last().unwrap().0, 429, "shutdown performed a final real poll");
        let output = required.path().join("report");
        let cmd = std::process::Command::new(env!("CARGO_BIN_EXE_spud-network-summary"))
            .arg("--flowd-config").arg(&config_path)
            .arg("--from").arg((START_UNIX + 240).to_string()).arg("--to").arg((START_UNIX + 360).to_string())
            .arg("--output").arg(&output).output().unwrap();
        assert!(cmd.status.success(), "daily reader rejected synthetic writer output");
        let report: serde_json::Value = serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
        let c = &report["coverage"];
        let healthy = matches!(case, SourceCase::Healthy);
        assert_eq!(c["slots_complete"], if healthy { 2 } else { 0 });
        assert_eq!(c["slots_partial"], if healthy { 0 } else { 2 });
        assert_eq!(c["slots_without_verified_coverage"], 0);
        if matches!(case, SourceCase::Lost | SourceCase::FinalLoss) { assert_eq!(c["partial_reasons"]["upstream_loss"], 2); }
        if matches!(case, SourceCase::Wrapped) { assert_eq!(c["partial_reasons"]["upstream_loss"], 1); }
    }
}

#[test]
fn the_previous_builds_detector_state_loads_and_is_written_back_unchanged() {
    // The fixture state file was written by the previous build; this build loads it at start.
    let prev = std::fs::read(fixtures().join("state.json")).unwrap();
    let r = run(&|d, _, _| {
        std::fs::write(d.join("state.json"), &prev).unwrap();
        std::fs::set_permissions(d.join("state.json"), std::fs::Permissions::from_mode(0o600)).unwrap();
    });
    assert_eq!(r.health["state_loaded"], "loaded");
    assert_eq!(r.health["state_reject_reason"], serde_json::Value::Null);
    assert_eq!(r.state, prev, "and this build writes the same snapshot back, byte for byte");
}

#[test]
fn with_every_optional_output_on_the_existing_outputs_are_the_same_bytes() {
    let off = run(&|_, _, _| {});
    let on = run(&|_, optional, v| {
        v["site"]["gateway_subnets"] = json!(["192.0.2.128/26", "198.51.100.0/25"]);
        v["conversation_summary"] = json!({"path": optional.join("conversations.jsonl")});
        v["doors"] = json!({
            "learn_secs": 0,
            "min_outside_addresses": 2,
            "state": optional.join("doors.json"),
            "alert_file": optional.join("door-alerts.jsonl")
        });
    });
    assert_eq!((off.alerts == on.alerts, off.records == on.records, off.state == on.state), (true, true, true));
    assert_eq!(comparable(&off.health), comparable(&on.health));
    let doors = &on.health["doors"];
    assert_eq!((doors["alerts_generated"].as_u64(), doors["alerts_written"].as_u64()), (Some(1), Some(1)));
    let door_alerts = std::fs::read_to_string(on.optional.path().join("door-alerts.jsonl")).unwrap();
    assert_eq!(door_alerts.lines().count(), 1);
    assert!(door_alerts.contains("\"defense_flow_type\":\"new_inbound_service\""));
    assert!(door_alerts.contains("\"dstip\":\"192.0.2.150\"") && door_alerts.contains("\"dstport\":8443"));
    assert!(!String::from_utf8_lossy(&on.alerts).contains("new_inbound_service"), "never in the alert file");
    assert_eq!(on.health["optional_outputs"]["flows_dropped"], 0);
}

#[test]
fn a_failing_door_output_never_stops_or_changes_the_existing_outputs() {
    let off = run(&|_, _, _| {});
    // The door alert file cannot be opened (a directory holds its name).
    let on = run(&|_, optional, v| {
        std::fs::create_dir(optional.join("door-alerts.jsonl")).unwrap();
        v["doors"] = json!({"learn_secs": 0, "min_outside_addresses": 2, "alert_file": optional.join("door-alerts.jsonl")});
    });
    assert_eq!((off.alerts == on.alerts, off.records == on.records, off.state == on.state), (true, true, true));
    assert_eq!(comparable(&off.health), comparable(&on.health));
    assert_eq!(on.health["last_error"], serde_json::Value::Null, "the collector's own error is untouched");
    let doors = &on.health["doors"];
    assert_eq!((doors["alert_file"].as_str(), doors["alert_file_error"].as_str()), (Some("off"), Some("doors_alert_open_failed")));
    assert_eq!((doors["alerts_generated"].as_u64(), doors["alerts_written"].as_u64(), doors["alerts_dropped"].as_u64()), (Some(1), Some(0), Some(1)));
}

#[test]
fn a_failing_summary_at_start_or_stop_never_costs_the_detectors_last_save() {
    let off = run(&|_, _, _| {});
    let on = run(&|_, optional, v| {
        std::fs::create_dir(optional.join("conversations.jsonl")).unwrap();
        v["conversation_summary"] = json!({"path": optional.join("conversations.jsonl")});
    });
    assert_eq!(off.state, on.state, "the detector state is saved before the optional outputs stop");
    assert_eq!(comparable(&off.health), comparable(&on.health));
    let s = &on.health["conversation_summary"];
    assert_eq!(s["state"], "off");
    assert!(s["last_error"].is_string());
    assert_eq!(on.health["optional_outputs"]["writer"], "stopped");
}

#[test]
fn an_optional_output_that_names_another_file_is_switched_off_and_that_file_kept() {
    let off = run(&|_, _, _| {});
    let on = run(&|d, _, v| {
        std::os::unix::fs::symlink(d, d.join("alias")).unwrap();
        std::fs::write(d.join("records.jsonl.1"), b"kept\n").unwrap();
        std::fs::set_permissions(d.join("records.jsonl.1"), std::fs::Permissions::from_mode(0o600)).unwrap();
        v["conversation_summary"] = json!({"path": d.join("alias/records.jsonl.1")});
        v["doors"] = json!({"state": d.join("alias/flowd.json"), "alert_file": d.join("alias/./alerts.jsonl")});
    });
    let d = on.dir.path();
    assert_eq!(std::fs::read(d.join("records.jsonl.1")).unwrap(), b"kept\n");
    let cfg: serde_json::Value = serde_json::from_slice(&std::fs::read(d.join("flowd.json")).unwrap()).unwrap();
    assert!(cfg.get("doors").is_some(), "the configuration file is untouched");
    assert_eq!(off.alerts, on.alerts);
    assert_eq!(on.health["conversation_summary"]["last_error"], "summary_path_conflict");
    assert_eq!(on.health["doors"]["state_reject_reason"], "doors_state_path_conflict");
    assert_eq!(on.health["doors"]["alert_file_error"], "doors_alert_path_conflict");
    assert_eq!(comparable(&off.health), comparable(&on.health));
    // `--check` refuses the same configuration
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_spud-flowd"))
        .args(["--config".as_ref(), d.join("flowd.json").as_os_str(), "--check".as_ref()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "summary_path_conflict");
}

// The driver runs the sender in a separate process so its allocations and CPU
// are excluded from the collector's /proc measurements. Only loopback UDP is used.

fn synthetic_datagram(base: u32, per: u32) -> Vec<u8> {
    let recs: Vec<Vec<u8>> = (base..base + per)
        .map(|i| {
            let outside = [203, 0, 113, 1 + (i % 250) as u8];
            let (inside, port) = if i % 8 == 1 {
                ([192, 0, 2, 128 + ((i / 8) % 64) as u8], 2_000 + ((i / 512) % 256) as u16)
            } else {
                ([192, 0, 2, 128 + (i % 64) as u8], 1_024 + ((i / 64) % 60_000) as u16)
            };
            if i % 4 == 3 {
                canonical_record(inside, outside, port, 40_000 + (i % 20_000) as u16, 6, 900, 3, [2, 0, 0, 0, 1, (i % 64) as u8])
            } else {
                canonical_record(outside, inside, 40_000 + (i % 20_000) as u16, port, 6, 500, 3, [2, 0, 0, 0, 1, (i % 64) as u8])
            }
        })
        .collect();
    canonical_data(1 + base, &recs)
}

fn proc_status(key: &str) -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = s.lines().find(|l| l.starts_with(key)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

fn cpu_ticks() -> u64 {
    let s = std::fs::read_to_string("/proc/self/stat").unwrap();
    let rest = &s[s.rfind(')').unwrap() + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap()
}

#[test]
#[ignore = "measurement sender subprocess"]
fn measure_udp_sender() {
    let target = std::env::var("SPUD_FLOW_MEASURE_UDP").unwrap();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(target).unwrap();
    socket.send(&canonical_message(0)).unwrap();
    let epoch = std::time::Instant::now();
    for burst in 0..600u32 {
        let due = epoch + std::time::Duration::from_millis(u64::from(burst) * 100);
        std::thread::sleep(due.saturating_duration_since(std::time::Instant::now()));
        for packet in 0..20 {
            let datagram = synthetic_datagram((burst * 20 + packet) * 100, 100);
            assert_eq!(socket.send(&datagram).unwrap(), datagram.len());
        }
    }
}

struct MeasurementClock(spud_flow::ingress::SystemClock);

impl spud_flow::ingress::Clock for MeasurementClock {
    fn mono_ms(&self) -> u64 {
        self.0.mono_ms()
    }

    fn wall_ns(&self) -> u64 {
        // Cross a default slot boundary half way through and allow its settling time.
        (START_UNIX + 270) * 1_000_000_000 + self.mono_ms() * 1_000_000
    }
}

struct MeasurementStop(std::time::Instant);

impl spud_flow::ingress::StopSignal for MeasurementStop {
    fn should_stop(&self) -> bool {
        self.0.elapsed() >= std::time::Duration::from_secs(60)
    }
}

#[test]
#[ignore = "60-second synthetic UDP measurement"]
fn measure_combined_defaults_udp() {
    use spud_flow::ingress::UdpSource;
    use std::time::{Duration, Instant};

    let dir = private_dir();
    let d = dir.path();
    let optional_dir = optional_filesystem();
    let optional = optional_dir.path();
    let mut value = example(d);
    value["flow"]["allowed_exporters"] = json!(["127.0.0.1/32"]);
    value["conversation_summary"] = json!({"path": optional.join("conversations.jsonl")});
    value["doors"] = json!({"state": optional.join("doors.json")});
    let cfg = ServiceConfig::load(&write_config(d, &value)).unwrap();
    // The sender's test is ignored unless invoked as this driver's explicit child.
    let source = UdpSource::bind(&cfg.flow, Duration::from_millis(20)).unwrap();
    let mut sender = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "measure_udp_sender"])
        .env("SPUD_FLOW_MEASURE_UDP", source.local_addr().unwrap().to_string())
        .spawn()
        .unwrap();
    let hz: f64 = String::from_utf8(std::process::Command::new("/usr/bin/getconf")
        .arg("CLK_TCK").output().unwrap().stdout).unwrap().trim().parse().unwrap();
    let clock = MeasurementClock(spud_flow::ingress::SystemClock::new());
    let (t0, c0) = (Instant::now(), cpu_ticks());
    let stop = MeasurementStop(t0);
    let outcome = service::run_with(&cfg, source, clock, &stop).unwrap();
    let (secs, ticks) = (t0.elapsed().as_secs_f64(), cpu_ticks() - c0);
    assert!(sender.wait().unwrap().success());
    assert!(outcome.ok());
    assert!(outcome.record_lines_written > 0);
    let health: serde_json::Value = serde_json::from_slice(&std::fs::read(d.join("health.json")).unwrap()).unwrap();
    assert_eq!(health["conversation_summary"]["state"], "off");
    assert_eq!(health["conversation_summary"]["last_error"], serde_json::Value::Null);
    assert_eq!(health["records"], 1_200_001);
    assert_eq!(health["record_lines_written"], health["records"]);
    assert_eq!(health["socket_drops"], 0);
    assert_eq!(health["datagrams_refused"], 0);
    assert_eq!(health["optional_outputs"]["flows_dropped"], 0);
    assert_eq!(health["doors"]["alert_file"], "not_configured");
    assert_eq!(health["optional_outputs"]["writer"], "stopped");
    println!(
        "measure combined-defaults-udp records={} records_written={} datagrams={} refused={} socket_drop_status={} socket_drops={} wall_secs={secs:.2} avg_cores={:.3} peak_rss_bytes={} handoff={} summary_slots={}",
        health["records"], health["record_lines_written"], health["datagrams"], health["datagrams_refused"],
        health["socket_drops_status"], health["socket_drops"],
        ticks as f64 / hz / secs, proc_status("VmHWM:") * 1024, health["optional_outputs"],
        health["conversation_summary"]["slots_written"],
    );
}

#[test]
fn exact_derived_paths_and_reserved_names_are_checked_by_owner() {
    let dir = private_dir();
    let d = dir.path();
    let optional = optional_filesystem();
    let summary = optional.path().join("summary.jsonl");
    let config_path = optional.path().join("summary.jsonl.1");
    let mut config = example(d);
    config["conversation_summary"] = json!({"path": summary});
    let bytes = config.to_string();
    std::fs::write(&config_path, &bytes).unwrap();
    let cfg = ServiceConfig::load(&config_path).unwrap();
    assert_eq!(cfg.check_optional_paths().unwrap_err().code(), "summary_path_conflict");
    let stop = AtomicBool::new(false);
    let source = ScriptedSource::new(datagrams().into_iter().map(|g| (g, peer())));
    assert!(service::run_with(&cfg, source, clock(), &stop).unwrap().ok());
    assert_eq!(std::fs::read(&config_path).unwrap(), bytes.as_bytes());
    assert!(!summary.exists());
    let health: serde_json::Value = serde_json::from_slice(&std::fs::read(d.join("health.json")).unwrap()).unwrap();
    assert_eq!(health["conversation_summary"]["last_error"], "summary_path_conflict");

    let mut config = example(d);
    let state = optional.path().join("doors.json");
    config["doors"] = json!({"state": state});
    let cfg = ServiceConfig::load(&write_config(d, &config)).unwrap();
    for name in ["doors.json.rejected", "doors.json.rejected.1793580000-2", ".doors.json.tmp-123-456", ".doors.json.tmp"] {
        assert!(cfg.protects_path(&optional.path().join(name)), "{name} is reserved");
        config["intel"] = json!(optional.path().join(name));
        let with_intel = ServiceConfig::load(&write_config(d, &config)).unwrap();
        assert_eq!(with_intel.check_optional_paths().unwrap_err().code(), "doors_state_path_conflict");
    }
    assert!(!cfg.protects_path(&optional.path().join("doors.json.rejected.notes")));
}

#[test]
fn directories_and_optional_budgets_are_admitted_before_collection() {
    let dir = private_dir();
    let d = dir.path();
    let optional = optional_filesystem();
    let mut config = example(d);
    config["conversation_summary"] = json!({"path": d.join("summary.jsonl")});
    let cfg = ServiceConfig::load(&write_config(d, &config)).unwrap();
    assert_eq!(cfg.check_optional_paths().unwrap_err().code(), "optional_output_on_required_filesystem");
    let source = ScriptedSource::new(datagrams().into_iter().map(|g| (g, peer())));
    assert!(service::run_with(&cfg, source, clock(), &AtomicBool::new(false)).unwrap().ok());
    assert!(d.join("alerts.jsonl").is_file());
    let health: serde_json::Value = serde_json::from_slice(&std::fs::read(d.join("health.json")).unwrap()).unwrap();
    assert_eq!(health["conversation_summary"]["state"], "off");
    assert_eq!(health["conversation_summary"]["last_error"], "optional_output_on_required_filesystem");
    assert!(!d.join("summary.jsonl").exists());

    config["conversation_summary"]["path"] = json!(optional.path().join("summary.jsonl"));
    config["doors"] = json!({"state": optional.path().join("doors.json")});
    let cfg = ServiceConfig::load(&write_config(d, &config)).unwrap();
    assert_eq!(cfg.optional_disk_bound_bytes(), 88 * 1024 * 1024);
    assert!(cfg.optional_memory_estimate_bytes() < 24_000_000);
    config["optional_disk_ceiling_bytes"] = json!(cfg.optional_disk_bound_bytes() - 1);
    assert_eq!(ServiceConfig::load(&write_config(d, &config)).unwrap_err().code(), "optional_disk_ceiling_exceeded");
    config.as_object_mut().unwrap().remove("optional_disk_ceiling_bytes");
    config["doors"]["max_doors"] = json!(4_096);
    assert_eq!(ServiceConfig::load(&write_config(d, &config)).unwrap_err().code(),
        "optional_memory_estimate_exceeds_24000000_estimate_is_not_measurement");
}

#[test]
fn off_mode_starts_with_base_required_rotation_names() {
    for wide_retained in [false, true] {
        let dir = private_dir();
        let d = dir.path();
        let mut config = example(d);
        let retained = d.join("records.jsonl.1");
        if wide_retained {
            std::fs::write(&retained, b"retained\n").unwrap();
            std::fs::set_permissions(&retained, std::fs::Permissions::from_mode(0o644)).unwrap();
        } else {
            config["health"] = json!(retained);
        }
        let cfg = ServiceConfig::load(&write_config(d, &config)).unwrap();
        if !wide_retained {
            assert_eq!(cfg.check_optional_paths().unwrap_err().code(), "output_paths_not_distinct");
        }
        let source = ScriptedSource::new(datagrams().into_iter().map(|g| (g, peer())));
        assert!(service::run_with(&cfg, source, clock(), &AtomicBool::new(false)).unwrap().ok());
        assert!(retained.is_file());
        if wide_retained {
            assert_eq!(std::fs::read(&retained).unwrap(), b"retained\n");
        }
    }
}

#[test]
fn required_rollover_tolerates_a_retained_file_disappearing() {
    use spud_flow::output::{LineSink, MIN_MAX_RECORD_FILE_BYTES, RotatingRecordFile};
    let dir = private_dir();
    let active = dir.path().join("records.jsonl");
    let retained = dir.path().join("records.jsonl.1");
    std::fs::write(&retained, b"old retained\n").unwrap();
    std::fs::set_permissions(&retained, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut sink = RotatingRecordFile::open(&active, MIN_MAX_RECORD_FILE_BYTES, 1).unwrap();
    let previous = vec![b'x'; MIN_MAX_RECORD_FILE_BYTES as usize];
    sink.write_line(&previous).unwrap();
    std::fs::remove_file(&retained).unwrap();
    sink.write_line(b"new\n").unwrap();
    assert_eq!(std::fs::read(&retained).unwrap(), previous);
    assert_eq!(std::fs::read(&active).unwrap(), b"new\n");
}
