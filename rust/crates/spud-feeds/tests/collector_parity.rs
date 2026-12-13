//! The collector against the older collector and publisher: the same made-up rows, polled at the
//! same times, must give exactly the same event bytes (and so ids), places, gaps and counters.
//! The expected values were produced by running the earlier Python code (`vectors/generate_collector.py`).
//! Also: catching up after an outage, skipping a long one, the retention check and the back-off,
//! with an in-process source (no network).
#![forbid(unsafe_code)]

use spud_feeds::audit_context;
use spud_feeds::collect::{AuditSource, CollectConfig, Collector, Connector, PollStats, Sink};
use spud_feeds::nas_api::FIELDS;
use spud_feeds::output::Appender;
use spud_ingest::native;
use spud_proto::{Value, strict};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Instant;

type Rows = Arc<Mutex<BTreeMap<(String, String), Vec<Value>>>>;
/// Every query asked: service, start, end, limit.
type Asked = Arc<Mutex<Vec<(String, i64, i64, usize)>>>;

struct FakeSource {
    rows: Rows,
    endpoint: String,
    queries: Asked,
    skew: Option<i64>,
}

impl AuditSource for FakeSource {
    fn query(&mut self, service: &str, start: i64, end: i64, limit: usize) -> Result<Vec<Value>, &'static str> {
        self.queries.lock().unwrap().push((service.to_owned(), start, end, limit));
        let all = self.rows.lock().unwrap();
        let mut rows: Vec<Value> = all
            .get(&(self.endpoint.clone(), service.to_owned()))
            .map(|v| {
                v.iter()
                    .filter(|r| {
                        let t = r.get("message_timestamp").unwrap().as_i64().unwrap();
                        start <= t && t < end
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        rows.sort_by_key(|r| {
            (
                r.get("message_timestamp").unwrap().as_i64().unwrap(),
                r.get("audit_id").and_then(Value::as_str).unwrap_or("").to_owned(),
            )
        });
        rows.truncate(limit);
        // A server answers with the asked-for fields only: the five.
        Ok(rows
            .into_iter()
            .map(|r| {
                let m = r.as_object().unwrap();
                Value::Object(m.iter().filter(|(k, _)| FIELDS.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect())
            })
            .collect())
    }
    fn server_skew(&self) -> Option<i64> {
        self.skew
    }
    fn context(&mut self, service: &str, ids: &[&str], start: i64, end: i64, level: usize, limit: usize) -> Result<Vec<Value>, &'static str> {
        let keep: Vec<&str> = FIELDS
            .iter()
            .copied()
            .chain(audit_context::fields(service, level).iter().map(|(path, label)| label.unwrap_or(path)))
            .collect();
        let all = self.rows.lock().unwrap();
        let mut rows: Vec<Value> = all
            .get(&(self.endpoint.clone(), service.to_owned()))
            .into_iter()
            .flatten()
            .filter(|r| {
                let t = r.get("message_timestamp").unwrap().as_i64().unwrap();
                start <= t && t < end && r.get("audit_id").and_then(Value::as_str).is_some_and(|a| ids.contains(&a))
            })
            .map(|r| {
                let m = r.as_object().unwrap();
                Value::Object(m.iter().filter(|(k, _)| keep.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect())
            })
            .collect();
        rows.truncate(limit);
        Ok(rows)
    }
}

struct FakeConnector {
    rows: Rows,
    queries: Asked,
    fail: Arc<Mutex<Option<&'static str>>>,
    skew: Arc<Mutex<Option<i64>>>,
}

impl Connector for FakeConnector {
    fn open(&mut self, server: &str, _now: i64, _deadline: Instant) -> Result<(Box<dyn AuditSource>, i64), &'static str> {
        if let Some(code) = *self.fail.lock().unwrap() {
            return Err(code);
        }
        let s = FakeSource {
            rows: Arc::clone(&self.rows),
            endpoint: server.to_owned(),
            queries: Arc::clone(&self.queries),
            skew: *self.skew.lock().unwrap(),
        };
        Ok((Box::new(s), 30))
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    state: PathBuf,
    out: PathBuf,
    rows: Rows,
    queries: Asked,
    fail: Arc<Mutex<Option<&'static str>>>,
    skew: Arc<Mutex<Option<i64>>>,
    cfg: CollectConfig,
}

fn config(budget: u32, extra: &str) -> CollectConfig {
    let server = |name: &str, n: u8| {
        format!(
            r#"{{"name": "{name}", "address": "192.0.2.{n}", "sha256": "{}", "credential_file": "/var/lib/spud-feeds/credentials/{name}.json"}}"#,
            "ab".repeat(32)
        )
    };
    let text = format!(r#"{{"query_budget": {budget}{extra}, "servers": [{}, {}]}}"#, server("store-a", 20), server("store-b", 21));
    serde_json::from_str(&text).unwrap()
}

impl Rig {
    fn new(cfg: CollectConfig) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let out = dir.path().join("out");
        std::fs::create_dir(&state).unwrap();
        std::fs::create_dir(&out).unwrap();
        std::fs::set_permissions(&state, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        Rig { _dir: dir, state, out, rows: Arc::default(), queries: Arc::default(), fail: Arc::default(), skew: Arc::default(), cfg }
    }

    fn collector(&self) -> Collector {
        let sink = Box::new(Appender::open(&self.out.join("truenas.jsonl"), 1024 * 1024 * 64, 2).unwrap());
        let connector = Box::new(FakeConnector {
            rows: Arc::clone(&self.rows),
            queries: Arc::clone(&self.queries),
            fail: Arc::clone(&self.fail),
            skew: Arc::clone(&self.skew),
        });
        Collector::open(&self.cfg, "nas-health.json", &self.state, &self.out, sink, connector).unwrap()
    }

    /// A collector whose output refuses appends once `allowed` (when set) reaches zero.
    fn collector_with_flaky_output(&self, allowed: Arc<Mutex<Option<u32>>>) -> Collector {
        let inner = Appender::open(&self.out.join("truenas.jsonl"), 1024 * 1024 * 64, 2).unwrap();
        let connector = Box::new(FakeConnector {
            rows: Arc::clone(&self.rows),
            queries: Arc::clone(&self.queries),
            fail: Arc::clone(&self.fail),
            skew: Arc::clone(&self.skew),
        });
        Collector::open(&self.cfg, "nas-health.json", &self.state, &self.out, Box::new(FlakySink { inner, allowed }), connector).unwrap()
    }

    fn add(&self, endpoint: &str, rows: &[Value]) {
        let mut all = self.rows.lock().unwrap();
        for r in rows {
            let service = r.get("service").and_then(Value::as_str).unwrap().to_owned();
            all.entry((endpoint.to_owned(), service)).or_default().push(r.clone());
        }
    }

    fn lines(&self) -> Vec<String> {
        lines(&self.out.join("truenas.jsonl"))
    }
}

struct FlakySink {
    inner: Appender,
    allowed: Arc<Mutex<Option<u32>>>,
}

impl Sink for FlakySink {
    fn append(&mut self, line: &[u8]) -> Result<(), &'static str> {
        let mut allowed = self.allowed.lock().unwrap();
        match allowed.as_mut() {
            Some(0) => return Err("output_write_failed"),
            Some(n) => *n -= 1,
            None => {}
        }
        Sink::append(&mut self.inner, line)
    }
    fn sync(&mut self) -> Result<(), &'static str> {
        Sink::sync(&mut self.inner)
    }
}

fn lines(path: &Path) -> Vec<String> {
    let data = std::fs::read(path).unwrap_or_default();
    data.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| String::from_utf8(l.to_vec()).unwrap()).collect()
}

fn vectors() -> Value {
    let text = include_str!("vectors/collector.json");
    strict::parse(text.as_bytes(), &strict::Limits::with_max_bytes(4 * 1024 * 1024)).unwrap()
}

fn row(ts: i64, event: &str, success: bool, service: &str, audit_id: Option<&str>) -> Value {
    let mut m = spud_proto::Map::new();
    m.insert("audit_id".into(), audit_id.map_or(Value::Null, Value::from));
    m.insert("message_timestamp".into(), Value::from(ts));
    m.insert("event".into(), event.into());
    m.insert("success".into(), Value::Bool(success));
    m.insert("service".into(), service.into());
    Value::Object(m)
}

#[test]
fn the_same_rows_give_the_older_pairs_exact_events_places_gaps_and_counters() {
    let v = vectors();
    let endpoints: Vec<&str> = v.get("endpoints").unwrap().as_array().unwrap().iter().map(|e| e.as_str().unwrap()).collect();
    assert_eq!(endpoints, ["store-a", "store-b"]);
    let stop = AtomicBool::new(false);
    let mut total_events = 0;
    for scenario in v.get("scenarios").unwrap().as_array().unwrap() {
        let name = scenario.get("name").unwrap().as_str().unwrap();
        let budget = scenario.get("budget").unwrap().as_u64().unwrap() as u32;
        let rig = Rig::new(config(budget, ""));
        let mut collector = rig.collector();
        let mut seen = 0;
        let mut latest = 0;
        for step in scenario.get("steps").unwrap().as_array().unwrap() {
            if let Some(add) = step.get("add") {
                let endpoint = add.get("endpoint").unwrap().as_str().unwrap();
                rig.add(endpoint, add.get("rows").unwrap().as_array().unwrap());
                continue;
            }
            let now = step.get("poll").unwrap().as_i64().unwrap();
            latest = now.max(latest);
            for endpoint in &endpoints {
                let got = collector.poll(endpoint, now, &stop);
                let expected = step.get("results").unwrap().get(endpoint).unwrap();
                match expected.get("error").and_then(Value::as_str) {
                    Some("CURSOR_OR_CLOCK_REVERSAL") => assert_eq!(got, Err("clock_backwards"), "{name} {now}"),
                    Some(other) => panic!("unexpected older error {other}"),
                    None => assert!(got.is_ok(), "{name} {now} {endpoint}: {got:?}"),
                }
            }
            // Events: exactly the older publisher's, byte for byte (so the same ids).
            let all = rig.lines();
            let mut new: Vec<String> = all[seen..].to_vec();
            seen = all.len();
            let mut want: Vec<String> =
                step.get("events").unwrap().as_array().unwrap().iter().map(|e| e.as_str().unwrap().to_owned()).collect();
            for line in &new {
                let e = strict::parse(line.as_bytes(), &strict::Limits::EVENT).unwrap();
                native::validate_nas(&e, &endpoints).unwrap();
            }
            total_events += want.len();
            new.sort();
            want.sort();
            assert_eq!(new, want, "{name} at {now}");
            // Places, counters and the record count, through the health summary. A summary dated
            // before the saved places is refused, so read it at the latest clock.
            if now < latest {
                assert_eq!(collector.summary(now).err(), Some("collector_snapshot_failed"));
            }
            let summary = strict::parse(&collector.summary(latest).unwrap(), &strict::Limits::default()).unwrap();
            let counters = summary.get("counters").unwrap().as_object().unwrap();
            let old = step.get("counters").unwrap().as_object().unwrap();
            for (k, ours) in counters {
                let theirs = old.get(k).and_then(Value::as_i64).unwrap_or(0);
                assert_eq!(ours.as_i64().unwrap(), theirs, "{name} at {now}: counter {k}");
            }
            assert!(old.keys().all(|k| counters.contains_key(k)), "{name}: {old:?}");
            assert_eq!(summary.get("records"), step.get("records"), "{name} at {now}");
            let mut cursors: Vec<Value> = step.get("cursors").unwrap().as_array().unwrap().clone();
            let mut sources: Vec<Value> = summary.get("sources").unwrap().as_array().unwrap().clone();
            let key = |v: &Value| spud_proto::canonical::to_string(v);
            cursors.sort_by_key(key);
            sources.sort_by_key(key);
            assert_eq!(sources, cursors, "{name} at {now}");
            // Gaps.
            let want_gaps: Vec<(String, String, i64, i64)> = step
                .get("gaps")
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|g| {
                    assert_eq!(g.get("reason").unwrap().as_str(), Some("SATURATED_SECOND_COMPLETENESS_UNKNOWN"));
                    (
                        g.get("endpoint").unwrap().as_str().unwrap().to_owned(),
                        g.get("service").unwrap().as_str().unwrap().to_owned(),
                        g.get("start").unwrap().as_i64().unwrap(),
                        g.get("end").unwrap().as_i64().unwrap(),
                    )
                })
                .collect();
            let mut got_gaps = Vec::new();
            for (endpoint, s) in &collector.state().servers {
                for g in &s.gaps {
                    assert_eq!(g.reason, "saturated_second");
                    got_gaps.push((endpoint.clone(), g.service.clone(), g.start, g.end));
                }
            }
            got_gaps.sort();
            assert_eq!(got_gaps, want_gaps, "{name} at {now}");
        }
    }
    assert!(total_events > 300, "the vectors exercise many events: {total_events}");
}

#[test]
fn identical_rows_are_numbered_as_the_older_code_numbers_them() {
    let rig = Rig::new(config(12, ""));
    let mut c = rig.collector();
    let t = 1_800_000_000;
    let r = row(t - 40, "AUTHENTICATION", false, "SYSTEM", None);
    rig.add("store-a", &[r.clone(), r.clone(), r.clone()]);
    c.poll("store-a", t, &AtomicBool::new(false)).unwrap();
    let occ: Vec<i64> = rig
        .lines()
        .iter()
        .map(|l| {
            let e = strict::parse(l.as_bytes(), &strict::Limits::EVENT).unwrap();
            e.get("source_occurrence").unwrap().get("occurrence").unwrap().as_i64().unwrap()
        })
        .collect();
    let mut sorted = occ.clone();
    sorted.sort();
    assert_eq!(sorted, [0, 1, 2]);
    // Each is projected exactly as the receiving side projects it.
    for (i, l) in rig.lines().iter().enumerate() {
        let e = strict::parse(l.as_bytes(), &strict::Limits::EVENT).unwrap();
        let o = e.get("source_occurrence").unwrap().get("occurrence").unwrap().clone();
        let p = spud_feeds::nas::project(&Value::from("store-a"), &r, &o, &["store-a".to_owned()]).unwrap();
        assert_eq!(spud_proto::canonical::to_vec(&Value::Object(p)), l.as_bytes(), "line {i}");
    }
}

fn place(c: &Collector, server: &str, service: &str) -> i64 {
    c.state().servers.get(server).unwrap().sources.get(service).unwrap().place
}

#[test]
fn a_server_that_is_behind_is_caught_up_faster_than_real_time_inside_the_budget() {
    let rig = Rig::new(config(12, ""));
    let mut c = rig.collector();
    let stop = AtomicBool::new(false);
    let t = 1_800_000_000;
    rig.add("store-a", &[row(t - 30, "AUTHENTICATION", true, "SYSTEM", Some("00"))]);
    c.poll("store-a", t, &stop).unwrap();
    assert_eq!(place(&c, "store-a", "SYSTEM"), t - 10);
    // An outage of two hours, with events spread across it.
    let mut rows = Vec::new();
    for i in 0..60 {
        rows.push(row(t + i * 120, "AUTHENTICATION", false, "SYSTEM", Some(&format!("{i:x}"))));
    }
    rig.add("store-a", &rows);
    let later = t + 7200;
    rig.queries.lock().unwrap().clear();
    let stats: PollStats = c.poll("store-a", later, &stop).unwrap();
    let q = rig.queries.lock().unwrap().clone();
    assert!(q.len() <= 12, "never more than the budget: {}", q.len());
    assert_eq!(stats.queries as usize, q.len() - 2, "one retention check per service");
    assert_eq!(q.iter().filter(|(_, s, _, limit)| *s == 0 && *limit == 1).count(), 2);
    assert!(q.iter().filter(|(_, s, _, _)| *s != 0).all(|(_, s, e, limit)| e - s <= 300 && *limit == 200));
    let moved = place(&c, "store-a", "SYSTEM") - (t - 10);
    assert!(moved > 120 * 5, "more than the steady 120 s per poll: {moved}");
    // Keep polling once a minute: it catches up, and every event arrives exactly once.
    let mut now = later;
    for _ in 0..10 {
        now += 60;
        c.poll("store-a", now, &stop).unwrap();
    }
    assert_eq!(place(&c, "store-a", "SYSTEM"), now - 10);
    assert_eq!(rig.lines().len(), 60);
    let ids: std::collections::BTreeSet<String> = rig.lines().into_iter().collect();
    assert_eq!(ids.len(), 60);
    // The retention check found rows from before the place: no gap.
    assert!(c.state().servers["store-a"].gaps.is_empty());
}

#[test]
fn a_long_outage_is_skipped_and_recorded_and_a_purged_range_is_reported() {
    let rig = Rig::new(config(12, r#", "max_catch_up_secs": 3600"#));
    let mut c = rig.collector();
    let stop = AtomicBool::new(false);
    let t = 1_800_000_000;
    c.poll("store-a", t, &stop).unwrap();
    // The server now only holds rows from t + 28000 on (as if it removed older ones).
    rig.add("store-a", &[row(t + 28_000, "AUTHENTICATION", true, "SYSTEM", Some("aa"))]);
    let later = t + 30_000;
    c.poll("store-a", later, &stop).unwrap();
    let s = &c.state().servers["store-a"];
    let skipped = s.gaps.iter().find(|g| g.reason == "outage_skipped" && g.service == "SYSTEM").unwrap();
    assert_eq!((skipped.start, skipped.end), (t - 10, later - 10 - 3600));
    assert_eq!(s.counters.outages_skipped, 2, "both services");
    assert_eq!(s.counters.outage_skipped_seconds, 2 * (later - 3600 - t) as u64);
    let purged = s.gaps.iter().find(|g| g.reason == "retention_gap_possible").unwrap();
    assert_eq!((purged.service.as_str(), purged.start, purged.end), ("SYSTEM", later - 10 - 3600, t + 28_000));
    assert_eq!(s.counters.retention_gaps_possible, 1);
    let h = c.health(later);
    assert_eq!(h["store-a"].gaps.len(), s.gaps.len());
    assert_eq!(h["store-a"].credential_days_left, Some(30));
}

#[test]
fn failures_back_off_up_to_the_bound_and_one_server_failing_does_not_stop_the_other() {
    let rig = Rig::new(config(12, r#", "max_backoff_secs": 200"#));
    let mut c = rig.collector();
    let stop = AtomicBool::new(false);
    let t = 1_800_000_000;
    *rig.fail.lock().unwrap() = Some("connect_failed");
    let mut backoffs = Vec::new();
    for i in 0..4 {
        assert_eq!(c.poll("store-a", t + i * 60, &stop), Err("connect_failed"));
        backoffs.push(c.health(t)["store-a"].backoff_secs);
    }
    assert_eq!(backoffs, [60, 120, 200, 200]);
    let h = c.health(t);
    assert_eq!((h["store-a"].state, h["store-a"].last_error, h["store-a"].consecutive_failures), ("backing_off", Some("connect_failed"), 4));
    assert_eq!(h["store-a"].errors["connect_failed"], 4);
    *rig.fail.lock().unwrap() = None;
    c.poll("store-a", t + 300, &stop).unwrap();
    let h = c.health(t + 300);
    assert_eq!((h["store-a"].state, h["store-a"].backoff_secs, h["store-a"].last_error), ("ok", 0, None));
    assert_eq!(h["store-a"].counters.poll_errors, 4);
    // The summary still validates, with the errors counted.
    let s = strict::parse(&c.summary(t + 300).unwrap(), &strict::Limits::default()).unwrap();
    assert_eq!(s.get("counters").unwrap().get("poll_errors").unwrap().as_i64(), Some(4));
    // `poll_due` polls every due server even when one fails.
    let rig = Rig::new(config(12, ""));
    let mut c = rig.collector();
    rig.add("store-b", &[row(t - 30, "AUTHENTICATION", false, "SYSTEM", Some("bb"))]);
    rig.rows.lock().unwrap().insert(("store-a".into(), "SYSTEM".into()), vec![row(t - 30, "<bad>", false, "SYSTEM", None)]);
    c.poll_due(t, &stop);
    let h = c.health(t);
    assert_eq!(h["store-a"].last_error, Some("invalid_source_metadata"));
    assert_eq!(h["store-b"].state, "ok");
    assert_eq!(rig.lines().len(), 1);
    assert!(rig.out.join("nas-health.json").exists());
}

#[test]
fn a_clock_that_goes_backwards_changes_nothing() {
    let rig = Rig::new(config(12, ""));
    let mut c = rig.collector();
    let stop = AtomicBool::new(false);
    let t = 1_800_000_000;
    rig.add("store-a", &[row(t - 30, "AUTHENTICATION", false, "SYSTEM", Some("cc"))]);
    c.poll("store-a", t, &stop).unwrap();
    let before = c.state().servers["store-a"].sources.clone();
    rig.queries.lock().unwrap().clear();
    assert_eq!(c.poll("store-a", t - 1, &stop), Err("clock_backwards"));
    assert_eq!(c.poll("store-a", 100, &stop), Err("clock_invalid"));
    assert!(rig.queries.lock().unwrap().is_empty(), "nothing was asked");
    assert_eq!(c.state().servers["store-a"].sources, before);
    assert_eq!(rig.lines().len(), 1);
}

/// Review F3: a window split into several parts whose later part fails to write. The rows of that
/// part must not be remembered as seen: the next poll writes them.
#[test]
fn rows_of_a_part_that_failed_to_write_are_written_by_the_next_poll() {
    let rig = Rig::new(config(12, ""));
    let allowed = Arc::new(Mutex::new(None));
    let mut c = rig.collector_with_flaky_output(Arc::clone(&allowed));
    let stop = AtomicBool::new(false);
    let t = 1_800_000_000;
    c.poll("store-a", t, &stop).unwrap();
    // 300 failed sign-ins in two bursts: the window is split, and each burst is its own part.
    let mut rows = Vec::new();
    for i in 0..150 {
        rows.push(row(t + i % 5, "AUTHENTICATION", false, "SYSTEM", Some(&format!("a{i:x}"))));
        rows.push(row(t + 40 + i % 5, "AUTHENTICATION", false, "SYSTEM", Some(&format!("b{i:x}"))));
    }
    rig.add("store-a", &rows);
    *allowed.lock().unwrap() = Some(150);
    assert_eq!(c.poll("store-a", t + 60, &stop), Err("output_write_failed"));
    assert_eq!(rig.lines().len(), 150, "the first part was written");
    *allowed.lock().unwrap() = None;
    c.poll("store-a", t + 120, &stop).unwrap();
    let ids: std::collections::BTreeSet<String> = rig.lines().into_iter().collect();
    assert_eq!(ids.len(), 300, "every row's event is written once");
    assert_eq!(rig.lines().len(), 300);
}

/// Review F2: rows carry the server's time. When the server's clock falls behind ours by more than
/// the re-read, a row it writes now carries a time before the place; it must still be read, and
/// the difference must show in health.
#[test]
fn rows_from_a_server_whose_clock_is_behind_are_still_read() {
    let rig = Rig::new(config(12, ""));
    let mut c = rig.collector();
    let stop = AtomicBool::new(false);
    let t = 1_800_000_000;
    *rig.skew.lock().unwrap() = Some(0);
    c.poll("store-a", t - 600, &stop).unwrap();
    c.poll("store-a", t, &stop).unwrap();
    assert_eq!(place(&c, "store-a", "SYSTEM"), t - 10);
    // The server's clock is set back 200 s. A failed sign-in written at our t + 60 carries t - 140.
    *rig.skew.lock().unwrap() = Some(-200);
    rig.add("store-a", &[row(t - 140, "AUTHENTICATION", false, "SYSTEM", Some("d1"))]);
    c.poll("store-a", t + 60, &stop).unwrap();
    assert_eq!(rig.lines().len(), 1, "the row stamped before the place is read");
    assert_eq!(place(&c, "store-a", "SYSTEM"), t - 10, "the place does not move by the server's late clock");
    let h = c.health(t + 60);
    assert_eq!((h["store-a"].server_clock_skew_secs, h["store-a"].server_clock_skew_large), (Some(-200), true));
    assert_eq!(h["store-a"].counters.server_clock_behind_rereads, 2, "both services");
    // The clock stays behind: rows keep arriving by its time, each written once.
    let mut now = t + 60;
    for i in 0..8 {
        now += 60;
        rig.add("store-a", &[row(now - 200 - 15, "AUTHENTICATION", false, "SYSTEM", Some(&format!("e{i}")))]);
        c.poll("store-a", now, &stop).unwrap();
    }
    let ids: std::collections::BTreeSet<String> = rig.lines().into_iter().collect();
    assert_eq!((ids.len(), rig.lines().len()), (9, 9));
    assert_eq!(place(&c, "store-a", "SYSTEM"), now - 200 - 10, "the place follows the server's clock");
    // Unknown server time (no Date): our clock, as before.
    *rig.skew.lock().unwrap() = None;
    c.poll("store-a", now + 60, &stop).unwrap();
    assert_eq!(c.health(now + 60)["store-a"].server_clock_skew_secs, None);
}

/// Review F8: our clock was once a day ahead and then set right. The saved place and times lie in
/// the future; the collector starts that server again (recorded, counted) instead of refusing
/// every poll until real time catches up.
#[test]
fn a_clock_that_was_far_ahead_and_set_right_starts_again_instead_of_stalling() {
    let rig = Rig::new(config(12, ""));
    let mut c = rig.collector();
    let stop = AtomicBool::new(false);
    let t = 1_800_000_000;
    c.poll("store-a", t, &stop).unwrap();
    c.poll("store-a", t + 86_400, &stop).unwrap();
    rig.add("store-a", &[row(t + 30, "AUTHENTICATION", false, "SYSTEM", Some("f1"))]);
    c.poll("store-a", t + 60, &stop).unwrap();
    let s = &c.state().servers["store-a"];
    assert_eq!(s.counters.clock_resets, 2, "both services");
    assert!(s.gaps.iter().any(|g| g.reason == "clock_reset" && g.service == "SYSTEM"));
    assert_eq!(rig.lines().len(), 1, "the row written after the clock was set right is read");
    assert!(place(&c, "store-a", "SYSTEM") <= t + 50);
    // A small step back is still refused, as before.
    assert_eq!(c.poll("store-a", t + 59, &stop), Err("clock_backwards"));
}

/// Review F9: a key the server keeps refusing is not tried every few minutes all day.
#[test]
fn a_refused_key_is_tried_a_few_times_then_held() {
    let rig = Rig::new(config(12, r#", "max_backoff_secs": 900"#));
    let mut c = rig.collector();
    let stop = AtomicBool::new(false);
    let t = 1_800_000_000;
    *rig.fail.lock().unwrap() = Some("auth_failed");
    for i in 0..1440 {
        let _ = c.poll("store-a", t + i * 60, &stop);
    }
    let h = c.health(t + 86_400);
    let tried = h["store-a"].errors.get("auth_failed").copied().unwrap_or(0);
    assert!((4..=7).contains(&tried), "sign-ins tried in a day: {tried}");
    assert_eq!(h["store-a"].errors.get("auth_held").copied().unwrap_or(0) + tried, 1440);
    assert!(h["store-a"].auth_hold_until_unix.is_some());
    assert_eq!(h["store-a"].counters.auth_held_polls, 1440 - tried);
}

#[test]
fn context_records_say_who_and_what_and_leave_the_events_unchanged() {
    let t = 1_800_000_000;
    let with = |r: Value, extra: &[(&str, Value)]| {
        let mut m = r.as_object().unwrap().clone();
        for (k, v) in extra {
            m.insert((*k).into(), v.clone());
        }
        Value::Object(m)
    };
    let id = |n: u8| format!("00000000-0000-4000-8000-0000000000{n:02x}");
    let rows = [
        // A scheduled job's escalation: one of the hourly rows that arrived with nothing that says who.
        with(
            row(t - 40, "ESCALATION", true, "SYSTEM", Some(&id(1))),
            &[
                ("username", "root".into()),
                ("address", Value::Null),
                ("session", "3".into()),
                ("exe", "/usr/sbin/example-task".into()),
                ("comm", "example-task".into()),
                ("auid", Value::from(0)),
            ],
        ),
        // A refused sudo, with arguments the record must not carry.
        with(
            row(t - 30, "REJECT", false, "SUDO", Some(&id(2))),
            &[
                ("username", "user".into()),
                ("address", "192.0.2.30".into()),
                ("session", Value::Null),
                ("reject_command", "/usr/bin/tool --password hunter2".into()),
            ],
        ),
        // A routine success: no event, so no context.
        with(row(t - 20, "LOGIN", true, "SYSTEM", Some(&id(3))), &[("username", "root".into())]),
    ];
    let plain = Rig::new(config(12, ""));
    plain.add("store-a", &rows);
    plain.collector().poll("store-a", t, &AtomicBool::new(false)).unwrap();
    let rig = Rig::new(config(12, r#", "context": {}"#));
    rig.add("store-a", &rows);
    let mut c = rig.collector();
    let path = rig.out.join(audit_context::DEFAULT_OUTPUT);
    c.set_context_sink(Box::new(Appender::open(&path, 1024 * 1024, 2).unwrap()));
    c.poll("store-a", t, &AtomicBool::new(false)).unwrap();
    // The events are the same bytes (and ids) with or without the context.
    assert_eq!(rig.lines().len(), 2);
    assert_eq!(rig.lines(), plain.lines());
    let ids: Vec<String> = rig
        .lines()
        .iter()
        .map(|l| strict::parse(l.as_bytes(), &strict::Limits::EVENT).unwrap().get("event_id").unwrap().as_str().unwrap().to_owned())
        .collect();
    let records: Vec<_> =
        lines(&path).iter().map(|l| spud_ingest::event_context::check_audit_context(l.as_bytes()).unwrap()).collect();
    assert_eq!(records.len(), 2);
    let job = records.iter().find(|r| r.service == "SYSTEM").unwrap();
    assert!(ids.contains(&job.event_id));
    assert_eq!((job.state.as_str(), job.select.as_deref()), ("ok", Some("detail")));
    assert_eq!((job.username.as_deref(), job.user_id, job.session.as_deref()), (Some("root"), Some(0), Some("3")));
    assert_eq!((job.action.as_deref(), job.action_note.as_deref(), job.success), (Some("/usr/sbin/example-task"), None, true));
    let sudo = records.iter().find(|r| r.service == "SUDO").unwrap();
    assert_eq!((sudo.username.as_deref(), sudo.address.as_deref(), sudo.success), (Some("user"), Some("192.0.2.30"), false));
    assert_eq!((sudo.action.as_deref(), sudo.action_note.as_deref()), (Some("/usr/bin/tool"), Some("arguments_dropped")));
    assert!(!std::fs::read_to_string(&path).unwrap().contains("hunter2"));
    let h = c.health(t);
    let ctx = h.get("store-a").unwrap().context.as_ref().unwrap();
    assert_eq!((ctx.counts.records, ctx.counts.queries), (2, 2));
    assert_eq!(ctx.select.get("SUDO"), Some(&"detail"));
    // Without the setting, health has no context member.
    assert!(plain.collector().health(t).get("store-a").unwrap().context.is_none());
}
