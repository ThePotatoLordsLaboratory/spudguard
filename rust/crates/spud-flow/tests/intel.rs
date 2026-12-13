//! The threat-list file of `spud-flowd`: loading at start, reload on an interval, refusals that keep
//! the last good list, `--check`, and what health says about the detector and the list.
//!
//! The service tests drive `service::run_with` over a scripted timeline: one flow datagram per step,
//! with the injectable clock advanced and the list file changed between steps, so no test sleeps.
//! Addresses are documentation ranges only.

mod support;

use serde_json::{Value, json};
use spud_flow::detector::MAX_INTEL_BYTES;
use spud_flow::ingress::{Clock, DatagramSource, ManualClock, Recv};
use spud_flow::intel_feed::{IntelCheck, IntelSettings, IntelTracker};
use spud_flow::service::{self, ServiceConfig};
use std::collections::VecDeque;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::AtomicBool;
use support::*;

const START_UNIX: u64 = 1_793_580_000;
const C2: [u8; 4] = [203, 0, 113, 9];
const OTHER: [u8; 4] = [203, 0, 113, 10];
const IN_NET: [u8; 4] = [203, 0, 113, 200];
const QUIET: [u8; 4] = [203, 0, 113, 50];

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

/// A folder for the list: not writable by anyone else, like the fetcher's output folder.
fn list_dir(root: &Path) -> PathBuf {
    let dir = root.join("lists");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// Replace the file by rename, mode `0644`, as a separate fetcher account would.
fn put(path: &Path, body: &str) {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, body).unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::rename(&tmp, path).unwrap();
}

fn list_of(ips: &[&str], nets: &[&str], fetched: Option<Value>) -> String {
    let mut v = json!({"ips": ips, "networks": nets});
    if let Some(f) = fetched {
        v["fetched_at"] = f;
    }
    v.to_string()
}

fn config(dir: &Path, intel: Option<&Path>, reload: Option<u64>) -> ServiceConfig {
    let mut v = json!({
        "flow": {"bind": "127.0.0.1:0", "allowed_exporters": ["192.0.2.0/24", "198.51.100.0/24"], "listener_id": 1},
        "site": {
            "network": [
                {"cidr": "192.0.2.128/26", "name": "IoT", "untrusted": true},
                {"cidr": "198.51.100.0/25", "name": "Servers", "server": true}
            ],
            "admins": [],
            "gateway_mac_prefix": "02:00:5e:00:53"
        },
        "alerts": dir.join("alerts.jsonl"),
        "health": dir.join("health.json")
    });
    if let Some(p) = intel {
        v["intel"] = json!(p);
    }
    if let Some(r) = reload {
        v["intel_reload_secs"] = json!(r);
    }
    let path = dir.join("flowd.json");
    std::fs::write(&path, v.to_string()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    ServiceConfig::load(&path).unwrap()
}

#[derive(Clone)]
struct SharedClock(Rc<ManualClock>);

impl Clock for SharedClock {
    fn mono_ms(&self) -> u64 {
        self.0.mono_ms()
    }
    fn wall_ns(&self) -> u64 {
        self.0.wall_ns()
    }
}

fn new_clock() -> SharedClock {
    let c = ManualClock::default();
    c.mono.set(10_000);
    c.wall.set(START_UNIX * 1_000_000_000);
    SharedClock(Rc::new(c))
}

struct Step {
    advance_secs: u64,
    dst: [u8; 4],
    before: Box<dyn FnOnce()>,
}

fn step(advance_secs: u64, dst: [u8; 4]) -> Step {
    Step { advance_secs, dst, before: Box::new(|| {}) }
}

fn step_with(advance_secs: u64, dst: [u8; 4], before: impl FnOnce() + 'static) -> Step {
    Step { advance_secs, dst, before: Box::new(before) }
}

/// Template first, then one flow per step from its own IoT address (`192.0.2.130 + index`), after
/// running the step's `before` and advancing the clock.
struct Timeline {
    clock: SharedClock,
    steps: VecDeque<Step>,
    template_sent: bool,
    index: u8,
}

impl DatagramSource for Timeline {
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<Recv> {
        let data = if !self.template_sent {
            self.template_sent = true;
            canonical_message(0)
        } else {
            let Some(step) = self.steps.pop_front() else { return Ok(Recv::Closed) };
            (step.before)();
            self.clock.0.mono.set(self.clock.0.mono.get() + step.advance_secs * 1000);
            self.clock.0.wall.set(self.clock.0.wall.get() + step.advance_secs * 1_000_000_000);
            let rec = canonical_record(
                [192, 0, 2, 130 + self.index],
                step.dst,
                5555,
                443,
                6,
                100,
                1,
                [2, 0, 0, 0, 0, self.index + 1],
            );
            let seq = 1 + u32::from(self.index);
            self.index += 1;
            canonical_data(seq, std::slice::from_ref(&rec))
        };
        buf[..data.len()].copy_from_slice(&data);
        Ok(Recv::Datagram { len: data.len(), peer: peer() })
    }
}

struct Ran {
    /// Per step: the `list` member of the threat-list alert it raised, if any.
    hits: Vec<Option<String>>,
    health: Value,
}

fn run(cfg: &ServiceConfig, steps: Vec<Step>) -> Ran {
    let clock = new_clock();
    let count = steps.len();
    let source = Timeline { clock: clock.clone(), steps: steps.into(), template_sent: false, index: 0 };
    let out = service::run_with(cfg, source, clock, &AtomicBool::new(false)).unwrap();
    assert!(out.ok(), "{:?}", out.last_error);
    let dir = cfg.health.parent().unwrap();
    let mut hits = vec![None; count];
    for line in std::fs::read_to_string(dir.join("alerts.jsonl")).unwrap().lines() {
        let v: Value = serde_json::from_str(line).unwrap();
        if v["defense_flow_type"] == "threat_intel_contact" {
            let src = v["srcip"].as_str().unwrap();
            let idx = usize::from(src.rsplit('.').next().unwrap().parse::<u8>().unwrap() - 130);
            hits[idx] = Some(v["list"].as_str().unwrap().to_owned());
        }
    }
    let health = serde_json::from_slice(&std::fs::read(&cfg.health).unwrap()).unwrap();
    Ran { hits, health }
}

fn some(list: &str) -> Option<String> {
    Some(list.to_owned())
}

#[test]
fn a_list_loaded_at_start_fires_for_an_address_and_for_an_address_in_a_network() {
    let root = private_dir();
    let dir = list_dir(root.path());
    let file = dir.join("intel.json");
    put(&file, &list_of(&["203.0.113.9"], &["203.0.113.128/25"], Some(json!(START_UNIX - 100))));
    let cfg = config(root.path(), Some(&file), None);
    let ran = run(&cfg, vec![step(0, C2), step(1, IN_NET), step(1, QUIET)]);
    assert_eq!(ran.hits, vec![some("c2_ip"), some("drop_network"), None]);
    let intel = &ran.health["intel"];
    assert_eq!(intel["configured"], true);
    assert_eq!(intel["loaded"], true);
    assert_eq!((intel["addresses"].clone(), intel["networks"].clone()), (json!(1), json!(1)));
    assert_eq!(intel["fetched_at"], (START_UNIX - 100).to_string());
    assert_eq!(intel["age_basis"], "fetched_at");
    assert_eq!(intel["age_secs"], 102);
    assert_eq!(intel["loaded_at_unix"], START_UNIX);
    assert_eq!((intel["reloads"].clone(), intel["failures"].clone()), (json!(0), json!(0)));
    assert_eq!(intel["last_error"], Value::Null);
    assert_eq!(intel["stale"], false);
    assert_eq!(intel["reload_interval_secs"], 600);
    assert_eq!(ran.health["detector"]["alerts_by_kind"]["threat_intel_contact"], 2);
}

#[test]
fn without_a_list_configured_nothing_fires_and_health_says_so() {
    let root = private_dir();
    let cfg = config(root.path(), None, None);
    let ran = run(&cfg, vec![step(0, C2), step(1, IN_NET)]);
    assert_eq!(ran.hits, vec![None, None]);
    assert_eq!(
        ran.health["intel"],
        json!({
            "configured": false, "loaded": false, "addresses": 0, "networks": 0, "fetched_at": null,
            "loaded_at_unix": null, "age_secs": null, "age_basis": null, "reloads": 0, "failures": 0,
            "last_error": null, "stale": false, "reload_interval_secs": null, "max_age_secs": null
        })
    );
    // Every member the health file had before is still there.
    for key in ["datagrams", "alerts_written", "last_error", "state_loaded", "record_rotations", "listener"] {
        assert!(ran.health.get(key).is_some(), "{key}");
    }
}

#[test]
fn a_missing_list_is_visible_and_one_that_appears_is_picked_up_at_the_next_reload() {
    let root = private_dir();
    let dir = list_dir(root.path());
    let file = dir.join("intel.json");
    let cfg = config(root.path(), Some(&file), Some(60));
    // Only the start-up look: nothing is loaded, and health says why.
    let ran = run(&cfg, vec![step(0, C2)]);
    assert_eq!(ran.hits, vec![None]);
    let intel = &ran.health["intel"];
    assert_eq!((intel["configured"].clone(), intel["loaded"].clone()), (json!(true), json!(false)));
    assert_eq!((intel["failures"].clone(), intel["last_error"].clone()), (json!(1), json!("intel_missing")));
    assert_eq!((intel["age_secs"].clone(), intel["stale"].clone()), (Value::Null, json!(false)));

    // The file appears after start: the flow before the reload is not matched, the one after is.
    let f = file.clone();
    let ran = run(
        &cfg,
        vec![
            step(0, C2),
            step_with(10, C2, move || put(&f, &list_of(&["203.0.113.9"], &[], None))),
            step(60, C2),
            step(1, C2),
        ],
    );
    assert_eq!(ran.hits, vec![None, None, None, some("c2_ip")]);
    let intel = &ran.health["intel"];
    assert_eq!((intel["loaded"].clone(), intel["reloads"].clone()), (json!(true), json!(1)));
    assert_eq!((intel["failures"].clone(), intel["last_error"].clone()), (json!(1), Value::Null));
    assert_eq!(intel["age_basis"], "file_time");
}

#[test]
fn a_changed_list_replaces_the_old_one() {
    let root = private_dir();
    let dir = list_dir(root.path());
    let file = dir.join("intel.json");
    put(&file, &list_of(&["203.0.113.9"], &[], None));
    let cfg = config(root.path(), Some(&file), Some(60));
    let f = file.clone();
    let ran = run(
        &cfg,
        vec![
            step(0, C2),
            step_with(1, C2, move || put(&f, &list_of(&["203.0.113.10"], &[], None))),
            step(60, OTHER),
            step(1, OTHER),
            step(1, C2),
        ],
    );
    assert_eq!(ran.hits, vec![some("c2_ip"), some("c2_ip"), None, some("c2_ip"), None]);
    assert_eq!(ran.health["intel"]["reloads"], 1);
    assert_eq!(ran.health["intel"]["addresses"], 1);
}

#[test]
fn the_file_is_not_looked_at_more_often_than_the_interval() {
    let root = private_dir();
    let dir = list_dir(root.path());
    let file = dir.join("intel.json");
    put(&file, &list_of(&["203.0.113.9"], &[], None));
    let cfg = config(root.path(), Some(&file), Some(60));
    let f = file.clone();
    let mut steps = vec![step(0, OTHER), step_with(10, OTHER, move || put(&f, &list_of(&["203.0.113.10"], &[], None)))];
    steps.extend((2..12).map(|_| step(10, OTHER)));
    let ran = run(&cfg, steps);
    // Start at t=0; steps at t=0,10,..,110. The change is made at t=10 and seen after the step at
    // t=60 (index 6), so the first match is the flow at index 7.
    let expected: Vec<Option<String>> = (0..12).map(|i| if i >= 7 { some("c2_ip") } else { None }).collect();
    assert_eq!(ran.hits, expected);
    assert_eq!(ran.health["intel"]["reloads"], 1, "one change, one reload, no extra looks counted");
}

fn mutate_and_expect(name: &str, code: &str, mutate: impl FnOnce(&Path, &Path) + 'static) {
    let root = private_dir();
    let dir = list_dir(root.path());
    let file = dir.join("intel.json");
    put(&file, &list_of(&["203.0.113.9"], &[], None));
    let cfg = config(root.path(), Some(&file), Some(60));
    let (f, d) = (file.clone(), dir.clone());
    let ran = run(
        &cfg,
        vec![step(0, C2), step_with(10, C2, move || mutate(&f, &d)), step(60, C2), step(1, C2)],
    );
    assert_eq!(ran.hits, vec![some("c2_ip"); 4], "{name}: the last good list stays in force");
    let intel = &ran.health["intel"];
    assert_eq!(intel["loaded"], true, "{name}");
    assert_eq!(intel["addresses"], 1, "{name}");
    assert_eq!(intel["failures"], 1, "{name}");
    assert_eq!(intel["last_error"], code, "{name}");
    assert_eq!(intel["reloads"], 0, "{name}");
}

#[test]
fn a_refused_or_broken_file_keeps_the_last_good_list_counts_the_failure_and_names_the_code() {
    mutate_and_expect("symlink", "intel_symlink", |f, d| {
        let real = d.join("real.json");
        put(&real, &list_of(&["203.0.113.77"], &[], None));
        std::fs::remove_file(f).unwrap();
        std::os::unix::fs::symlink(&real, f).unwrap();
    });
    mutate_and_expect("group-writable", "intel_mode_unsafe", |f, _| {
        std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o664)).unwrap();
    });
    mutate_and_expect("world-writable", "intel_mode_unsafe", |f, _| {
        std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o646)).unwrap();
    });
    mutate_and_expect("hard link", "intel_hard_linked", |f, d| {
        std::fs::hard_link(f, d.join("second.json")).unwrap();
    });
    mutate_and_expect("too large", "intel_too_large", |f, _| {
        let file = std::fs::OpenOptions::new().write(true).open(f).unwrap();
        file.set_len(MAX_INTEL_BYTES as u64 + 1).unwrap();
    });
    mutate_and_expect("malformed", "intel_invalid", |f, _| put(f, "{not json"));
    mutate_and_expect("duplicate key", "intel_invalid", |f, _| put(f, r#"{"ips":[],"ips":[]}"#));
    mutate_and_expect("bad address", "intel_bad_ip", |f, _| put(f, r#"{"ips":["not-an-ip"]}"#));
    mutate_and_expect("host bits", "intel_host_bits_set", |f, _| put(f, r#"{"networks":["203.0.113.1/24"]}"#));
    mutate_and_expect("removed", "intel_missing", |f, _| std::fs::remove_file(f).unwrap());
    mutate_and_expect("folder writable by others", "intel_dir_unsafe", |_, d| {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o777)).unwrap();
    });
    if spud_store::fs::current_uid() != 0 {
        mutate_and_expect("unreadable", "intel_unreadable", |f, _| {
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o000)).unwrap();
        });
    }
}

#[test]
fn a_fixed_file_clears_the_error_and_is_loaded_again() {
    let root = private_dir();
    let dir = list_dir(root.path());
    let file = dir.join("intel.json");
    put(&file, &list_of(&["203.0.113.9"], &[], None));
    let cfg = config(root.path(), Some(&file), Some(60));
    let (f1, f2) = (file.clone(), file.clone());
    let ran = run(
        &cfg,
        vec![
            step_with(0, OTHER, move || put(&f1, "{not json")),
            step(60, OTHER),
            step_with(1, OTHER, move || put(&f2, &list_of(&["203.0.113.10"], &[], None))),
            step(60, OTHER),
            step(1, OTHER),
        ],
    );
    assert_eq!(ran.hits, vec![None, None, None, None, some("c2_ip")]);
    let intel = &ran.health["intel"];
    assert_eq!((intel["failures"].clone(), intel["last_error"].clone(), intel["reloads"].clone()), (json!(1), Value::Null, json!(1)));
}

#[test]
fn a_file_that_stays_unparsable_is_counted_once_and_a_refused_one_at_every_look() {
    let root = private_dir();
    let dir = list_dir(root.path());
    let file = dir.join("intel.json");
    put(&file, &list_of(&["203.0.113.9"], &[], None));
    let cfg = config(root.path(), Some(&file), Some(60));
    let f = file.clone();
    let ran = run(&cfg, vec![step_with(0, C2, move || put(&f, "{not json")), step(60, C2), step(60, C2), step(60, C2)]);
    assert_eq!(ran.health["intel"]["failures"], 1);
    std::fs::remove_file(&file).unwrap();
    put(&file, &list_of(&["203.0.113.9"], &[], None));
    let f = file.clone();
    let ran = run(
        &cfg,
        vec![step_with(0, C2, move || std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap()), step(60, C2), step(60, C2), step(60, C2)],
    );
    assert_eq!(ran.health["intel"]["failures"], 3);
    assert_eq!(ran.hits, vec![some("c2_ip"); 4]);
}

fn tracker_for(file: &Path, max_age: u64) -> IntelTracker {
    IntelTracker::new(IntelSettings { path: file.to_owned(), reload_secs: 600, max_age_secs: max_age })
}

#[test]
fn a_list_older_than_the_bound_is_flagged_stale_and_stays_in_force() {
    let root = private_dir();
    let dir = list_dir(root.path());
    let file = dir.join("intel.json");
    let now = START_UNIX;
    put(&file, &list_of(&["203.0.113.9"], &[], Some(json!(now - 4 * 86_400))));
    let mut installed = 0;
    let mut t = tracker_for(&file, 3 * 86_400);
    t.start(0, now, &mut |l| {
        installed += 1;
        assert_eq!(l.ip_count(), 1);
    });
    assert_eq!(installed, 1, "a stale list is still put in force");
    let f = t.facts(now, 1, 0);
    assert!(f.stale && f.loaded);
    assert_eq!((f.age_secs, f.age_basis), (Some(4 * 86_400), Some("fetched_at")));
    // The same list is fresh under a longer bound, and exactly at the bound it is not stale yet.
    let mut t = tracker_for(&file, 5 * 86_400);
    t.start(0, now, &mut |_| {});
    assert!(!t.facts(now, 1, 0).stale);
    let mut t = tracker_for(&file, 4 * 86_400);
    t.start(0, now, &mut |_| {});
    assert!(!t.facts(now, 1, 0).stale);
    assert!(t.facts(now + 1, 1, 0).stale);
}

#[test]
fn the_fetch_time_is_read_as_a_number_or_a_date_and_anything_else_is_not_repeated() {
    let root = private_dir();
    let dir = list_dir(root.path());
    let file = dir.join("intel.json");
    let now = START_UNIX;
    let cases = [
        (json!(1_793_000_000.5), Some("1793000000.5"), "fetched_at", Some(now - 1_793_000_000)),
        (json!("2026-10-01T00:00:00Z"), Some("2026-10-01T00:00:00Z"), "fetched_at", Some(now - 1_790_812_800)),
        (json!({"a": 1}), None, "file_time", None),
        (json!("not a date \u{1b}[31m"), None, "file_time", None),
        (json!("x".repeat(65)), None, "file_time", None),
    ];
    for (fetched, text, basis, age) in cases {
        put(&file, &list_of(&[], &[], Some(fetched.clone())));
        let mut t = tracker_for(&file, 3 * 86_400);
        t.start(0, now, &mut |_| {});
        let f = t.facts(now, 0, 0);
        assert_eq!(f.fetched_at.as_deref(), text, "{fetched}");
        assert_eq!(f.age_basis, Some(basis), "{fetched}");
        if let Some(age) = age {
            assert_eq!(f.age_secs, Some(age), "{fetched}");
        }
    }
}

#[test]
fn the_health_record_carries_the_new_members() {
    let root = private_dir();
    let dir = list_dir(root.path());
    let file = dir.join("intel.json");
    put(&file, &list_of(&["203.0.113.9"], &["198.51.100.0/24"], Some(json!(START_UNIX - 5))));
    let cfg = config(root.path(), Some(&file), None);
    let ran = run(&cfg, vec![step(0, C2), step(1, QUIET)]);
    let d = &ran.health["detector"];
    assert_eq!(d["flows"], 3);
    assert_eq!(d["known_devices"], 2, "the template record and the first flow share a device; the second is new");
    assert_eq!(d["admin_paths"], 0);
    assert_eq!((d["learning_admin_paths"].clone(), d["learning_new_devices"].clone()), (json!(true), json!(true)));
    assert_eq!((d["evictions"].clone(), d["learn_refused"].clone()), (json!(0), json!(0)));
    let pairs = ran.health["network_pairs"].as_object().unwrap();
    assert_eq!(pairs["IoT -> internet"], 2);
    assert_eq!(pairs["Servers -> internet"], 1);
    assert_eq!(pairs.len(), 2);
    // Nothing learned or listed leaks into the record.
    let text = ran.health.to_string();
    for needle in ["203.0.113", "198.51.100", "192.0.2.", "02:00", "intel.json", "lists"] {
        assert!(!text.contains(needle), "{needle} must not appear in health");
    }
}

// ---- configuration and --check ----

fn config_value(dir: &Path) -> Value {
    json!({
        "flow": {"bind": "127.0.0.1:0", "allowed_exporters": ["192.0.2.0/24"], "listener_id": 1},
        "site": {"network": [{"cidr": "192.0.2.128/26", "name": "IoT"}], "admins": []},
        "alerts": dir.join("alerts.jsonl"),
        "health": dir.join("health.json")
    })
}

fn load_value(dir: &Path, value: &Value) -> Result<ServiceConfig, &'static str> {
    let path = dir.join("flowd.json");
    std::fs::write(&path, value.to_string()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    ServiceConfig::load(&path).map_err(|e| e.code())
}

#[test]
fn the_three_settings_are_validated_and_default() {
    let root = private_dir();
    let dir = root.path();
    let base = config_value(dir);
    let cfg = load_value(dir, &base).unwrap();
    assert!(cfg.intel.is_none() && cfg.intel_settings().is_none());
    assert!(cfg.check_intel().unwrap().is_none());

    let mut v = base.clone();
    v["intel"] = json!(dir.join("lists/intel.json"));
    let s = load_value(dir, &v).unwrap().intel_settings().unwrap();
    assert_eq!((s.reload_secs, s.max_age_secs), (600, 3 * 86_400));

    for (key, value, code) in [
        ("intel_reload_secs", 59, "intel_reload_out_of_range"),
        ("intel_reload_secs", 86_401, "intel_reload_out_of_range"),
        ("intel_max_age_secs", 3_599, "intel_max_age_out_of_range"),
        ("intel_max_age_secs", 90 * 86_400 + 1, "intel_max_age_out_of_range"),
    ] {
        let mut v = base.clone();
        v["intel"] = json!(dir.join("intel.json"));
        v[key] = json!(value);
        assert_eq!(load_value(dir, &v).unwrap_err(), code, "{key}={value}");
    }
    let mut v = base.clone();
    v["intel"] = json!(dir.join("intel.json"));
    v["intel_reload_secs"] = json!(60);
    v["intel_max_age_secs"] = json!(90 * 86_400);
    assert!(load_value(dir, &v).is_ok(), "both ends of the ranges are accepted");

    let mut v = base.clone();
    v["intel_reload_secs"] = json!(60);
    assert_eq!(load_value(dir, &v).unwrap_err(), "intel_setting_without_intel");
    for bad in ["intel.json", "/var/lib/../intel.json", "/"] {
        let mut v = base.clone();
        v["intel"] = json!(bad);
        assert_eq!(load_value(dir, &v).unwrap_err(), "intel_path_invalid", "{bad}");
    }
    let mut v = base.clone();
    v["intel"] = json!(dir.join("health.json"));
    assert_eq!(load_value(dir, &v).unwrap_err(), "output_paths_not_distinct");
    let mut v = base;
    v["intel_unknown"] = json!(1);
    assert_eq!(load_value(dir, &v).unwrap_err(), "config_parse_failed", "unknown keys stay refused");
}

fn run_flowd(args: &[&std::ffi::OsStr]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_spud-flowd")).args(args).output().unwrap()
}

#[test]
fn check_accepts_an_absent_or_good_list_and_refuses_a_bad_one_without_printing_from_it() {
    let root = private_dir();
    let dir = list_dir(root.path());
    let file = dir.join("intel.json");
    let mut v = config_value(root.path());
    v["intel"] = json!(file);
    let cfg = load_value(root.path(), &v).unwrap();
    let cfg_path = root.path().join("flowd.json");
    let check = |expect_ok: bool| -> (String, String) {
        let out = run_flowd(&["--config".as_ref(), cfg_path.as_os_str(), "--check".as_ref()]);
        assert_eq!(out.status.success(), expect_ok);
        (String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
    };

    assert_eq!(cfg.check_intel().unwrap(), Some(IntelCheck::Absent));
    assert_eq!(check(true).0, "intel_file absent\nconfig_ok\n");

    put(&file, &list_of(&["203.0.113.9"], &["198.51.100.0/24"], Some(json!(1))));
    assert_eq!(cfg.check_intel().unwrap(), Some(IntelCheck::Accepted));
    let (out, err) = check(true);
    assert_eq!(out, "intel_file accepted\nconfig_ok\n");
    assert!(err.is_empty());

    put(&file, r#"{"ips":["203.0.113.999"]}"#);
    assert_eq!(cfg.check_intel().unwrap_err().code(), "intel_bad_ip");
    let (out, err) = check(false);
    assert!(out.is_empty());
    assert_eq!(err, "intel_bad_ip\n");

    put(&file, &list_of(&[], &[], None));
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(check(false).1, "intel_mode_unsafe\n");
    std::fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(root.path().join("elsewhere"), &file).unwrap();
    assert_eq!(check(false).1, "intel_symlink\n");
}

#[test]
fn detector_facts_are_counts_and_flags_from_the_detectors_own_counters() {
    use spud_flow::detector::DetectorHealth;
    let h = DetectorHealth {
        flows: 1234,
        rule_flow_counts: None,
        alerts: 7,
        known_macs: 41,
        admin_paths: 9,
        intel_ips: 5,
        intel_networks: 2,
        intel_fetched_at: None,
        network_pairs: vec![("IoT -> internet".to_owned(), 90), ("Servers -> IoT".to_owned(), 3)],
        evictions: 2,
        learn_refused: 1,
        learning_admin_paths: false,
        learning_new_devices: true,
        windows_complete: true,
        alerts_by_kind: vec![("new_device", 3), ("threat_intel_contact", 4)],
        upload_gap_sources: 0,
        upload_gap_flows: 0,
        upload_gap_evidence_dropped: 0,
        sampled_flows: 6,
    };
    let facts = serde_json::to_value(service::DetectorFacts::from_health(&h)).unwrap();
    assert_eq!(
        facts,
        json!({
            "flows": 1234, "known_devices": 41, "admin_paths": 9, "learning_admin_paths": false,
            "learning_new_devices": true, "evictions": 2, "learn_refused": 1,
            "alerts_by_kind": {"new_device": 3, "threat_intel_contact": 4}, "sampled_flows": 6,
            "windows_complete": true
        })
    );
}
