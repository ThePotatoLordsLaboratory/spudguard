//! Host PSI pause behaviour (fixture directories only).
#![forbid(unsafe_code)]
use spud_proto::types::Timestamp;
use spudd::{
    follow::Start,
    live::{DEFAULT_HEADROOM_EVENTS, Live, LiveOptions, PollReport, health_path},
    pressure::{PressureLimits, PressureSettings, parse_psi_some_avg60},
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

static SITE: std::sync::LazyLock<spudd::site::SiteConfig> = std::sync::LazyLock::new(spudd::site::testing::site);
const T0: i64 = 1_900_000_000;

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}
fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn fixture_lines() -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/shadow/alerts.json");
    fs::read_to_string(path).unwrap().lines().filter(|l| !l.is_empty()).map(str::to_owned).collect()
}
fn append(path: &Path, lines: &[String]) {
    use std::io::Write;
    let mut file = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    for line in lines {
        file.write_all(line.as_bytes()).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.sync_all().unwrap();
}
fn write_psi(dir: &Path, name: &str, avg60: Option<f64>) {
    let body = match avg60 {
        Some(v) => format!("some avg10=0.00 avg60={v:.2} avg300=0.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"),
        None => String::new(),
    };
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
}
struct Setup {
    _root: tempfile::TempDir,
    source: PathBuf,
    state: PathBuf,
    psi: PathBuf,
}
fn setup() -> Setup {
    let root = private_dir();
    let source = root.path().join("alerts.json");
    let state = root.path().join("shadow-manager-pressure");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let psi = root.path().join("psi");
    fs::create_dir(&psi).unwrap();
    fs::set_permissions(&psi, fs::Permissions::from_mode(0o700)).unwrap();
    Setup { source, state, psi, _root: root }
}
fn options(s: &Setup, limits: PressureLimits) -> LiveOptions {
    LiveOptions {
        source: s.source.clone(),
        review: None,
        publication: Default::default(),
        state: s.state.clone(),
        start: Start::Beginning,
        hot_seconds: 21_600,
        headroom_events: DEFAULT_HEADROOM_EVENTS,
        seal_batch_records: 3,
        pressure: Some(PressureSettings { limits, proc_dir: s.psi.clone() }),
    }
}
fn drain(live: &mut Live<'_>, offset: i64, polls: usize) -> PollReport {
    let mut total = PollReport::default();
    for step in 0..polls {
        let t = at(offset + step as i64 * 11);
        let r = live.poll(t).unwrap();
        if r.paused {
            total.paused = true;
        }
        total.lines += r.lines;
        total.admitted += r.admitted;
        total.routine += r.routine;
    }
    total
}

#[test]
fn fixture_psi_text_parses_some_avg60_with_full_lines() {
    let sample = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pressure/cpu.sample")).unwrap();
    assert_eq!(parse_psi_some_avg60(&sample), Some(12.34));
}

#[test]
fn missing_empty_and_garbage_pressure_are_unknown_and_do_not_pause() {
    let s = setup();
    append(&s.source, &fixture_lines());
    write_psi(&s.psi, "cpu", None);
    fs::write(s.psi.join("memory"), b"not psi").unwrap();
    let limits = PressureLimits { cpu: Some(50), memory: Some(50), io: None };
    let mut live = Live::open(options(&s, limits), &SITE, SITE.collector_id(), at(0)).unwrap();
    let r = live.poll(at(100)).unwrap();
    assert!(!r.paused && r.lines > 0);
    let health = live.health(at(100)).unwrap();
    assert_eq!(health["pressure"]["cpu"], serde_json::Value::Null);
    assert_eq!(health["pressure"]["memory"], serde_json::Value::Null);
    assert_eq!(health["pressure"]["paused_now"], false);
}

#[test]
fn at_limit_pauses_just_below_does_not() {
    let s = setup();
    append(&s.source, &fixture_lines());
    write_psi(&s.psi, "cpu", Some(50.0));
    let limits = PressureLimits { cpu: Some(50), memory: None, io: None };
    let mut live = Live::open(options(&s, limits), &SITE, SITE.collector_id(), at(0)).unwrap();
    assert!(live.poll(at(10)).unwrap().paused);
    write_psi(&s.psi, "cpu", Some(49.99));
    let mut live = Live::open(options(&s, limits), &SITE, SITE.collector_id(), at(20)).unwrap();
    let r = live.poll(at(30)).unwrap();
    assert!(!r.paused && r.lines > 0);
}

#[test]
fn resume_requires_every_checked_value_below_eighty_percent_of_limit() {
    let s = setup();
    append(&s.source, &fixture_lines()[..3]);
    write_psi(&s.psi, "cpu", Some(80.0));
    write_psi(&s.psi, "memory", Some(80.0));
    let limits = PressureLimits { cpu: Some(50), memory: Some(50), io: None };
    let mut live = Live::open(options(&s, limits), &SITE, SITE.collector_id(), at(0)).unwrap();
    assert!(live.poll(at(10)).unwrap().paused);
    write_psi(&s.psi, "cpu", Some(39.9));
    write_psi(&s.psi, "memory", Some(50.0));
    assert!(live.poll(at(30)).unwrap().paused);
    write_psi(&s.psi, "memory", Some(39.9));
    let r = live.poll(at(50)).unwrap();
    assert!(!r.paused && r.lines > 0);
}

#[test]
fn while_pressure_paused_nothing_is_read_position_is_still_health_written() {
    let s = setup();
    let lines = fixture_lines();
    append(&s.source, &lines);
    write_psi(&s.psi, "cpu", Some(90.0));
    let limits = PressureLimits { cpu: Some(50), memory: None, io: None };
    let mut live = Live::open(options(&s, limits), &SITE, SITE.collector_id(), at(0)).unwrap();
    let offset_before = live.health(at(0)).unwrap()["source"]["offset"].as_u64().unwrap();
    assert!(live.poll(at(10)).unwrap().paused);
    let health = live.health(at(11)).unwrap();
    assert_eq!(health["source"]["offset"], offset_before);
    assert_eq!(health["pressure"]["paused_now"], true);
    assert!(health["generated_at"].as_f64().unwrap() > 0.0);
    live.upkeep(at(11)).unwrap();
    let disk: serde_json::Value = serde_json::from_slice(&fs::read(health_path(&s.state)).unwrap()).unwrap();
    assert_eq!(disk["pressure"]["paused_now"], true);
}

#[test]
fn after_pressure_pause_every_line_is_read_once_like_an_undisturbed_run() {
    let s = setup();
    let lines = fixture_lines();
    append(&s.source, &lines);
    write_psi(&s.psi, "cpu", Some(90.0));
    let limits = PressureLimits { cpu: Some(50), memory: None, io: None };
    let mut live = Live::open(options(&s, limits), &SITE, SITE.collector_id(), at(0)).unwrap();
    live.poll(at(10)).unwrap();
    write_psi(&s.psi, "cpu", Some(10.0));
    let total = drain(&mut live, 30, 3);
    let plain = setup();
    append(&plain.source, &lines);
    write_psi(&plain.psi, "cpu", Some(10.0));
    let mut reference = Live::open(options(&plain, limits), &SITE, SITE.collector_id(), at(0)).unwrap();
    let expected = drain(&mut reference, 0, 1);
    assert_eq!(total.lines, expected.lines);
    assert_eq!(total.admitted, expected.admitted);
    assert_eq!(total.routine, expected.routine);
}

#[test]
fn a_held_batch_survives_a_pressure_pause() {
    let s = setup();
    let lines = fixture_lines();
    append(&s.source, &lines);
    write_psi(&s.psi, "cpu", Some(5.0));
    let limits = PressureLimits { cpu: Some(50), memory: None, io: None };
    let mut live = Live::open(options(&s, limits), &SITE, SITE.collector_id(), at(0)).unwrap();
    let other = spud_store::rusqlite::Connection::open(s.state.join("shadow-queue.sqlite")).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(live.poll(at(0)).unwrap().paused);
    assert_eq!(live.health(at(0)).unwrap()["holding_batch"], true);
    write_psi(&s.psi, "cpu", Some(90.0));
    assert!(live.poll(at(20)).unwrap().paused);
    assert_eq!(live.health(at(20)).unwrap()["holding_batch"], true);
    write_psi(&s.psi, "cpu", Some(5.0));
    other.execute_batch("COMMIT").unwrap();
    drop(other);
    let total = drain(&mut live, 40, 3);
    assert_eq!(total.lines as usize, lines.len());
}

#[test]
fn pressure_not_configured_never_opens_proc_directory() {
    let s = setup();
    append(&s.source, &fixture_lines()[..2]);
    let missing = s.psi.join("does-not-exist");
    let mut opts = options(&s, PressureLimits { cpu: Some(50), memory: None, io: None });
    opts.pressure = None;
    let mut live = Live::open(opts, &SITE, SITE.collector_id(), at(0)).unwrap();
    let r = live.poll(at(0)).unwrap();
    assert!(!r.paused && r.lines > 0);
    let health = live.health(at(0)).unwrap();
    assert_eq!(health["pressure"]["enabled"], false);
    assert!(!missing.exists());
}
