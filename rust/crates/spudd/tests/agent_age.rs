//! Ageing agent records out of the evidence store into sealed parts. Synthetic records only; the
//! projector is injected, as in `agent_decide.rs`.
//!
//! The cost measurement for 200,000 records is off unless asked:
//! `SPUD_AGE_PERF=1 sg-cargo test --release --locked -p spudd --test agent_age ageing_cost_for_200000_records`
//! (set `RUST_TEST_NOCAPTURE=1` to see the figures).
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::too_many_lines, clippy::cast_precision_loss)]
use spud_ingest::agent_alert::{Asset, Projection};
use spud_proto::{Map, Rejected, Value, types::Timestamp};
use spudd::{
    agent_age::{self, EvidenceLine, Query},
    agent_feed::{self, CrashPoint},
    follow::Start,
    gateway_listen,
    live::{Live, LiveOptions},
    live_backup::{BackupOptions, backup_live, read_manifest, restore_snapshot, verify_snapshot},
    site::SiteConfig,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const BASE: i64 = 1_800_000_000;
const DAY: i64 = 86_400;

fn at(n: i64) -> Timestamp {
    Timestamp::from_secs(BASE + n).unwrap()
}

fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}

fn privdir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn mkdir(path: &Path, bits: u32) -> PathBuf {
    fs::create_dir(path).unwrap();
    mode(path, bits);
    path.to_path_buf()
}

/// Named by the site as agent 002.
const NAMED: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
/// Not named by the site.
const OTHER: &str = "2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c";

/// What the synthetic projector makes of a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// A failed ssh password: an alert, so a would-be case in shadow: kept.
    Fail,
    /// A journal line no rule matches: ordinary.
    Quiet,
    /// Evidence only: ordinary.
    Evidence,
    /// A quiet line the agent marks as following loss (`gap`): kept.
    Lost,
}

impl Kind {
    fn code(self) -> &'static str {
        match self {
            Kind::Fail => "fail",
            Kind::Quiet | Kind::Lost => "quiet",
            Kind::Evidence => "evidence",
        }
    }
    fn kept(self) -> bool {
        matches!(self, Kind::Fail | Kind::Lost)
    }
}

fn record(seq: i64, kind: Kind, observed_ms: i64) -> Vec<u8> {
    let body = spud_proto::map_of([
        ("event_id", Value::from(format!("evt-{seq}"))),
        ("kind", Value::from(kind.code())),
        ("observed_ms", Value::from(observed_ms)),
        ("text", Value::from(format!("line {seq} of a synthetic journal, pid {}", seq * 7 % 997))),
    ]);
    spud_wire::msg::EventRecord {
        source: "journal".into(),
        boot_id: None,
        cursor: None,
        observed_ms,
        received_ms: observed_ms,
        truncated: false,
        gap: kind == Kind::Lost,
        body: Value::Object(body),
    }
    .canonical_bytes(16_384)
    .unwrap()
}

/// A line observed by the agent at manager offset `observed` (seconds after `BASE`).
fn line_at(device: &str, seq: i64, kind: Kind, observed: i64) -> Vec<u8> {
    gateway_listen::export_line(device, 1, seq, "journal", &record(seq, kind, (BASE + observed) * 1000)).unwrap()
}

fn line(device: &str, seq: i64, kind: Kind) -> Vec<u8> {
    gateway_listen::export_line(device, 1, seq, "journal", &record(seq, kind, (BASE + seq) * 1000)).unwrap()
}

fn append(path: &Path, lines: &[Vec<u8>]) {
    let mut f = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    mode(path, 0o640);
    for line in lines {
        f.write_all(line).unwrap();
        f.write_all(b"\n").unwrap();
    }
    f.sync_all().unwrap();
}

fn project(asset: &Asset<'_>, event: &Value) -> Result<Projection, Rejected> {
    let kind = event.get("kind").and_then(Value::as_str).ok_or(Rejected::new("invalid_agent_event"))?;
    let message = match kind {
        "fail" => "Failed password for user1 from 192.0.2.10 port 22 ssh2",
        "quiet" => "Server listening on 0.0.0.0 port 22.",
        "evidence" => return Ok(Projection::EvidenceOnly("test_evidence")),
        _ => return Err(Rejected::new("invalid_agent_event")),
    };
    let observed = event.get("observed_ms").and_then(Value::as_i64).ok_or(Rejected::new("invalid_agent_event"))?;
    let data = match kind {
        "fail" => spud_proto::map_of([("srcip", Value::from("192.0.2.10")), ("srcuser", Value::from("user1"))]),
        _ => Map::new(),
    };
    let stamp = "Jan 15 08:00:00";
    let mut record = Map::new();
    record.insert("agent".into(), Value::Object(spud_proto::map_of([("id", Value::from(asset.id)), ("name", Value::from(asset.name))])));
    record.insert("manager".into(), Value::Object(spud_proto::map_of([("name", Value::from(asset.manager))])));
    record.insert("timestamp".into(), Value::from(observed / 1000));
    record.insert("id".into(), event.get("event_id").cloned().unwrap_or(Value::Null));
    record.insert("location".into(), Value::from("journald"));
    record.insert("full_log".into(), Value::from(format!("{stamp} {} sshd[123]: {message}", asset.name)));
    record.insert(
        "predecoder".into(),
        Value::Object(spud_proto::map_of([
            ("timestamp", Value::from(stamp)),
            ("hostname", Value::from(asset.name)),
            ("program_name", Value::from("sshd")),
        ])),
    );
    record.insert("decoder".into(), Value::Object(spud_proto::map_of([("name", Value::from("sshd"))])));
    record.insert("data".into(), Value::Object(data));
    Ok(Projection::Candidate(record))
}

struct Setup {
    dir: tempfile::TempDir,
    alerts: PathBuf,
    export: PathBuf,
    ack: PathBuf,
    state: PathBuf,
}

impl Setup {
    fn new() -> Self {
        let dir = privdir();
        let state = mkdir(&dir.path().join("shadow-manager-test"), 0o700);
        fs::write(dir.path().join("alerts"), "").unwrap();
        let export = mkdir(&dir.path().join("gateway-export"), 0o750).join("export.jsonl");
        let ack = mkdir(&dir.path().join("manager-ack"), 0o750).join("consumer-ack.json");
        let alerts = dir.path().join("alerts");
        Self { dir, alerts, export, ack, state }
    }
    /// The example site with the agents input, `cases` and more `[feeds.agents]` settings.
    fn site(&self, cases: &str, extra: &str) -> SiteConfig {
        let text = format!(
            "{}\n[feeds.agents]\npath={:?}\nack={:?}\ncases={cases:?}\n{extra}\n[feeds.agents.devices.\"{NAMED}\"]\nagent_id=\"002\"\nname=\"node-a.example.test\"\n",
            spudd::site::testing::EXAMPLE_TOML,
            self.export,
            self.ack
        );
        SiteConfig::from_toml_str(&text).unwrap()
    }
    fn options(&self, state: &Path) -> LiveOptions {
        LiveOptions {
            source: self.alerts.clone(),
            state: state.into(),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        }
    }
    fn open<'a>(&self, site: &'a SiteConfig, n: i64) -> Live<'a> {
        Live::open(self.options(&self.state), site, site.collector_id(), at(n)).unwrap().with_agent_projector(project)
    }
}

/// Poll until transport and deciding have nothing left (the reorder window included).
fn settle(live: &mut Live<'_>, n: i64) {
    for _ in 0..40 {
        live.poll(at(n)).unwrap();
    }
    for _ in 0..40 {
        live.poll(at(n + 21)).unwrap();
    }
}

/// Upkeep at `n` until no more parts are sealed in a pass.
fn age_all(live: &mut Live<'_>, n: i64) {
    for _ in 0..40 {
        live.upkeep(at(n)).unwrap();
    }
}

fn ageing(live: &Live<'_>, n: i64) -> serde_json::Value {
    let health = live.health(at(n)).unwrap();
    let bytes = serde_json::to_vec(&health).unwrap();
    assert!(bytes.len() < 65_536, "the stall checker reads at most 64 KiB");
    let again: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    again["feeds"]["agents"]["store"]["ageing"].clone()
}

fn agents(live: &Live<'_>, n: i64) -> serde_json::Value {
    live.health(at(n)).unwrap()["feeds"]["agents"].clone()
}

/// Every stored record, hot and sealed, read through the export and its own parser.
fn evidence(state: &Path) -> Vec<EvidenceLine> {
    evidence_with(state, Query { from: 0, to: 253_402_300_799, ..Default::default() })
}

fn evidence_with(state: &Path, query: Query) -> Vec<EvidenceLine> {
    let mut out = Vec::new();
    agent_age::export_evidence(state, &query, &mut out).unwrap();
    out.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| agent_age::parse_evidence_line(l).unwrap()).collect()
}

/// `(device, seq) -> digest` of every record line; fails if one appears twice.
fn once(lines: &[EvidenceLine]) -> BTreeMap<(String, i64), String> {
    let mut out = BTreeMap::new();
    for l in lines.iter().filter(|l| l.from != "expired") {
        let key = (l.device.clone().unwrap(), l.seq.unwrap());
        assert!(out.insert(key.clone(), l.digest.clone().unwrap()).is_none(), "{key:?} twice");
    }
    out
}

/// The catalog: `(id, kind, phase, records)`.
fn parts(state: &Path) -> Vec<(i64, String, String, i64)> {
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(state.join(agent_feed::EVIDENCE_DB)).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let mut statement = db.conn().prepare("SELECT id,kind,phase,records FROM agent_parts ORDER BY id").unwrap();
    let rows = statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap();
    rows.map(Result::unwrap).collect()
}

fn part_files(state: &Path) -> BTreeSet<String> {
    match fs::read_dir(state.join(agent_age::PARTS_DIR)) {
        Ok(entries) => entries.map(|e| e.unwrap().file_name().into_string().unwrap()).collect(),
        Err(_) => BTreeSet::new(),
    }
}

fn mixed(device: &str, from: i64, to: i64) -> Vec<Vec<u8>> {
    (from..=to)
        .map(|n| {
            let kind = match n % 10 {
                0 => Kind::Fail,
                5 => Kind::Lost,
                3 | 7 => Kind::Evidence,
                _ => Kind::Quiet,
            };
            line(device, n, kind)
        })
        .collect()
}

fn kind_of(seq: i64) -> Kind {
    match seq % 10 {
        0 => Kind::Fail,
        5 => Kind::Lost,
        3 | 7 => Kind::Evidence,
        _ => Kind::Quiet,
    }
}

// ------------------------------------------------------------------ settings

#[test]
fn the_settings_are_strict() {
    let s = Setup::new();
    for bad in ["hot_days=0", "hot_days=91", "keep_ordinary_days=29", "keep_ordinary_days=36501", "archive_max_bytes=1048576"] {
        let text = format!("schema=1\n[feeds.agents]\npath={:?}\nack={:?}\n{bad}\n", s.export, s.ack);
        assert!(SiteConfig::from_toml_str(&text).is_err(), "{bad}");
    }
    let text = format!(
        "schema=1\n[feeds.agents]\npath={:?}\nack={:?}\nhot_days=1\nkeep_ordinary_days=30\narchive_max_bytes=67108864\n",
        s.export, s.ack
    );
    assert!(SiteConfig::from_toml_str(&text).is_ok());
}

// ------------------------------------------------------------------ when a record may leave

#[test]
fn a_record_leaves_only_when_old_enough_decided_and_acknowledged() {
    let s = Setup::new();
    append(&s.export, &mixed(NAMED, 1, 30));
    // Stored with `cases = "off"`: no decisions yet.
    let off = s.site("off", "hot_days=1\n");
    let mut live = s.open(&off, 0);
    settle(&mut live, 0);
    drop(live);
    let shadow = s.site("shadow", "hot_days=1\n");
    let mut live = s.open(&shadow, 10);
    // Not old enough: nothing leaves.
    age_all(&mut live, DAY / 2);
    assert!(parts(&s.state).is_empty());
    // Old enough, but nothing is decided yet: nothing leaves.
    age_all(&mut live, 3 * DAY);
    assert!(parts(&s.state).is_empty(), "{:?}", parts(&s.state));
    assert_eq!(ageing(&live, 3 * DAY)["sealed_total"], 0);
    // Decided: every record leaves, kept and ordinary apart, except the newest one stored, which
    // always stays so that record numbers are never used twice.
    settle(&mut live, 3 * DAY);
    age_all(&mut live, 3 * DAY + 600);
    let catalog = parts(&s.state);
    let kept: i64 = catalog.iter().filter(|p| p.1 == "kept").map(|p| p.3).sum();
    let ordinary: i64 = catalog.iter().filter(|p| p.1 == "ordinary").map(|p| p.3).sum();
    assert_eq!((kept, ordinary), (5, 24), "{catalog:?}");
    assert!(catalog.iter().all(|p| p.2 == "sealed"));
    let health = ageing(&live, 3 * DAY + 600);
    assert_eq!(health["sealed_total"], 29);
    assert_eq!(health["removed_today"], 29);
    assert_eq!(health["parts"]["kept"], 1);
    assert_eq!(health["parts"]["ordinary"], 1);
    assert_eq!(health["last_error"], serde_json::Value::Null);
    assert_eq!(agents(&live, 3 * DAY + 600)["store"]["records"], 1);
    assert_eq!(agent_feed::records_of(&s.state, NAMED).unwrap().iter().map(|r| r.0).collect::<Vec<_>>(), vec![30]);
}

#[test]
fn a_record_not_covered_by_the_acknowledgement_stays() {
    let s = Setup::new();
    append(&s.export, &mixed(OTHER, 1, 12));
    let site = s.site("off", "hot_days=1\n");
    let ack_dir = s.ack.parent().unwrap().to_path_buf();
    // The acknowledgement cannot be written: records are stored, never acknowledged.
    mode(&ack_dir, 0o500);
    let mut live = s.open(&site, 0);
    settle(&mut live, 0);
    let written = agents(&live, 0)["acknowledgement"]["state"] == "written";
    age_all(&mut live, 3 * DAY);
    mode(&ack_dir, 0o750);
    if written {
        // Running with powers that ignore the directory's mode: nothing to show here.
        return;
    }
    assert!(parts(&s.state).is_empty());
    assert_eq!(agent_feed::records_of(&s.state, OTHER).unwrap().len(), 12);
    // Once acknowledged they may leave.
    settle(&mut live, 3 * DAY);
    age_all(&mut live, 3 * DAY + 600);
    assert_eq!(parts(&s.state).iter().map(|p| p.3).sum::<i64>(), 11);
}

// ------------------------------------------------------------------ reading back

#[test]
fn every_sealed_record_reads_back_exactly_with_its_decision() {
    let s = Setup::new();
    append(&s.export, &mixed(NAMED, 1, 40));
    append(&s.export, &mixed(OTHER, 1, 25));
    let site = s.site("shadow", "hot_days=1\n");
    let mut live = s.open(&site, 0);
    settle(&mut live, 0);
    let before = evidence(&s.state);
    assert_eq!(before.len(), 65);
    assert!(before.iter().all(|l| l.from == "hot" && l.decision.is_some()));
    age_all(&mut live, 3 * DAY);
    let after = evidence(&s.state);
    // The newest record stays hot; every other one is sealed.
    let hot: Vec<_> = after.iter().filter(|l| l.from == "hot").collect();
    assert_eq!(hot.len(), 1, "{after:?}");
    assert_eq!((hot[0].device.as_deref(), hot[0].seq), (Some(OTHER), Some(25)));
    assert_eq!(once(&before), once(&after));
    let by_key: BTreeMap<_, _> = after.iter().map(|l| ((l.device.clone(), l.seq), l)).collect();
    for b in &before {
        let a = by_key[&(b.device.clone(), b.seq)];
        assert_eq!((&a.id, &a.epoch, &a.source, &a.stored, &a.digest, &a.record), (&b.id, &b.epoch, &b.source, &b.stored, &b.digest, &b.record));
        assert_eq!(a.decision, b.decision, "the decision goes with the record");
        if a.from == "sealed" {
            let kept = kind_of(b.seq.unwrap()).kept();
            assert_eq!(a.part_kind.as_deref(), Some(if kept { "kept" } else { "ordinary" }), "{b:?}");
        }
    }
    // The decisions export reads the hot store only: the one record still there.
    let mut out = Vec::new();
    spudd::agent_decide::export_decisions(&s.state, 0, 253_402_300_799, &mut out).unwrap();
    assert_eq!(out.split(|b| *b == b'\n').filter(|l| !l.is_empty()).count(), 1);
    // One device, one window, one digest.
    let one = evidence_with(&s.state, Query { device: Some(OTHER.into()), from: 0, to: 253_402_300_799, digest: None });
    assert_eq!(one.len(), 25);
    let fail = after.iter().find(|l| l.part_kind.as_deref() == Some("kept")).unwrap();
    // Both devices sent records with the same bytes for the same sequence, so a digest alone
    // finds both; with the device, one.
    let found = evidence_with(&s.state, Query { digest: fail.digest.clone(), from: 0, to: 253_402_300_799, device: None });
    assert_eq!(found.len(), 2);
    let found = evidence_with(&s.state, Query { digest: fail.digest.clone(), from: 0, to: 253_402_300_799, device: fail.device.clone() });
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].digest, fail.digest);
    let quiet = after.iter().find(|l| l.part_kind.as_deref() == Some("ordinary")).unwrap();
    let found = evidence_with(&s.state, Query { digest: quiet.digest.clone(), from: 0, to: 253_402_300_799, device: quiet.device.clone() });
    assert_eq!(found.len(), 1);
    assert!(evidence_with(&s.state, Query { from: 0, to: BASE - 10, ..Default::default() }).is_empty());
}

#[test]
fn a_kept_record_found_by_digest_reads_only_its_own_part() {
    let s = Setup::new();
    append(&s.export, &mixed(NAMED, 1, 20));
    let site = s.site("shadow", "hot_days=1\n");
    let mut live = s.open(&site, 0);
    settle(&mut live, 0);
    age_all(&mut live, 3 * DAY);
    let lines = evidence(&s.state);
    let kept = lines.iter().find(|l| l.part_kind.as_deref() == Some("kept")).unwrap().clone();
    // Damage every ordinary part: a kept lookup by digest must not need to read them.
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(s.state.join(agent_feed::EVIDENCE_DB)).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let ordinary: Vec<String> = {
        let mut statement = db.conn().prepare("SELECT sha256 FROM agent_parts WHERE kind='ordinary'").unwrap();
        statement.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    drop(db);
    assert!(!ordinary.is_empty());
    for sha in &ordinary {
        fs::write(s.state.join(agent_age::PARTS_DIR).join(agent_age::part_file_name(sha)), b"damaged").unwrap();
    }
    let found = evidence_with(&s.state, Query { digest: kept.digest.clone(), from: 0, to: 253_402_300_799, device: None });
    assert_eq!(found.len(), 1);
    // A sweep does read them, and refuses before writing anything of a damaged part.
    let mut out = Vec::new();
    assert!(agent_age::export_evidence(&s.state, &Query { from: 0, to: 253_402_300_799, ..Default::default() }, &mut out).is_err());
}

// ------------------------------------------------------------------ stops between the steps

#[test]
fn a_stop_between_every_pair_of_steps_loses_nothing_and_seals_nothing_twice() {
    for point in [
        CrashPoint::AgePrepared,
        CrashPoint::AgeWritten,
        CrashPoint::AgePublished,
        CrashPoint::AgeVerified,
        CrashPoint::AgeBeforeRemoveCommit,
    ] {
        let s = Setup::new();
        append(&s.export, &mixed(NAMED, 1, 30));
        let site = s.site("shadow", "hot_days=1\n");
        let mut live = s.open(&site, 0);
        settle(&mut live, 0);
        let before = once(&evidence(&s.state));
        agent_feed::arm_crash(point);
        live.upkeep(at(3 * DAY)).unwrap();
        let health = ageing(&live, 3 * DAY);
        assert_eq!(health["failures_in_a_row"], 1, "{point:?}");
        assert_eq!(health["last_error"], "agent_test_crash");
        // Nothing has left the hot store yet.
        assert_eq!(agent_feed::records_of(&s.state, NAMED).unwrap().len(), 30, "{point:?}");
        assert_eq!(agents(&live, 3 * DAY)["store"]["records"], 30);
        drop(live);
        let mut live = s.open(&site, 3 * DAY);
        age_all(&mut live, 3 * DAY + 60);
        let after = evidence(&s.state);
        assert_eq!(once(&after), before, "{point:?}");
        assert_eq!(after.iter().filter(|l| l.from == "sealed").count(), 29, "{point:?}");
        let catalog = parts(&s.state);
        assert!(catalog.iter().all(|p| p.2 == "sealed"), "{point:?} {catalog:?}");
        assert_eq!(catalog.iter().map(|p| p.3).sum::<i64>(), 29, "{point:?}");
        // No staging copy is left, and every file is a catalogued part.
        let files = part_files(&s.state);
        assert_eq!(files.len(), catalog.len(), "{point:?} {files:?}");
        assert!(files.iter().all(|f| f.ends_with(".gz") && !f.starts_with('.')));
        assert_eq!(ageing(&live, 3 * DAY + 60)["failures_in_a_row"], 0);
        // A backup of the result checks in full.
        let out = s.dir.path().join(format!("backup-{point:?}"));
        let report = backup_live(&s.state, &out, &BackupOptions::new(BASE + 3 * DAY)).unwrap();
        verify_snapshot(&report.snapshot, true).unwrap();
    }
}

// ------------------------------------------------------------------ duplicates after sealing

#[test]
fn a_record_delivered_again_after_it_was_sealed_is_still_a_duplicate() {
    let s = Setup::new();
    append(&s.export, &mixed(NAMED, 1, 20));
    let site = s.site("off", "hot_days=1\n");
    let mut live = s.open(&site, 0);
    settle(&mut live, 0);
    age_all(&mut live, 3 * DAY);
    // Every record but the newest is sealed.
    assert_eq!(agent_feed::records_of(&s.state, NAMED).unwrap().len(), 1);
    // The gateway delivers the same lines again (a restore of an older gateway snapshot).
    append(&s.export, &mixed(NAMED, 1, 20));
    append(&s.export, &mixed(NAMED, 21, 22));
    settle(&mut live, 3 * DAY);
    let feed = agents(&live, 3 * DAY);
    assert_eq!(feed["duplicates"], 20);
    assert_eq!(feed["store"]["ageing"]["duplicates_sealed"], 19);
    assert_eq!(feed["stored"], 22);
    assert_eq!(feed["rejected"], serde_json::json!({}));
    let seqs: Vec<i64> = agent_feed::records_of(&s.state, NAMED).unwrap().into_iter().map(|r| r.0).collect();
    assert_eq!(seqs, vec![20, 21, 22]);
    assert_eq!(once(&evidence(&s.state)).len(), 22);
    // Once more after a restart: the per-device sealed sequence is durable.
    drop(live);
    append(&s.export, &mixed(NAMED, 5, 6));
    let mut live = s.open(&site, 3 * DAY + 10);
    settle(&mut live, 3 * DAY + 10);
    assert_eq!(agents(&live, 3 * DAY + 10)["store"]["ageing"]["duplicates_sealed"], 21);
    assert_eq!(once(&evidence(&s.state)).len(), 22);
}

// ------------------------------------------------------------------ expiry

#[test]
fn expiry_removes_only_ordinary_parts_only_after_their_days_and_keeps_the_row() {
    let s = Setup::new();
    append(&s.export, &mixed(NAMED, 1, 30));
    let site = s.site("shadow", "hot_days=1\nkeep_ordinary_days=30\n");
    let mut live = s.open(&site, 0);
    settle(&mut live, 0);
    age_all(&mut live, 3 * DAY);
    let files = part_files(&s.state);
    assert_eq!(files.len(), 2);
    // Not yet: 29 days after the records were stored.
    age_all(&mut live, 29 * DAY);
    assert_eq!(part_files(&s.state), files);
    // Nothing expires while no agent has reported a time lately: the manager's clock alone is
    // not believed.
    age_all(&mut live, 31 * DAY);
    assert_eq!(part_files(&s.state), files);
    assert_eq!(ageing(&live, 31 * DAY)["expiry_wait_reason"], "no_recent_agent_time");
    // The agent reports the time again (a heartbeat-like record, observed now).
    append(&s.export, &[line_at(NAMED, 31, Kind::Quiet, 31 * DAY)]);
    settle(&mut live, 31 * DAY - 60);
    // After a wait the clock is looked at again five minutes later. A stop after a part is
    // marked expiring, before its file is removed.
    agent_feed::arm_crash(CrashPoint::ExpireMarked);
    live.upkeep(at(31 * DAY + 301)).unwrap();
    assert!(parts(&s.state).iter().any(|p| p.2 == "expiring"));
    drop(live);
    let mut live = s.open(&site, 31 * DAY + 301);
    age_all(&mut live, 31 * DAY + 360);
    let catalog = parts(&s.state);
    let ordinary: Vec<_> = catalog.iter().filter(|p| p.1 == "ordinary").collect();
    let kept: Vec<_> = catalog.iter().filter(|p| p.1 == "kept").collect();
    assert!(ordinary.iter().all(|p| p.2 == "expired") && !ordinary.is_empty());
    assert!(kept.iter().all(|p| p.2 == "sealed") && !kept.is_empty());
    assert_eq!(part_files(&s.state).len(), kept.len());
    // The catalog row stays, with what the part held.
    let lines = evidence(&s.state);
    let expired: Vec<_> = lines.iter().filter(|l| l.from == "expired").collect();
    assert_eq!(expired.len(), ordinary.len());
    assert_eq!(expired[0].records, Some(24));
    assert_eq!(expired[0].devices.as_ref().unwrap()[NAMED], 24);
    assert!(expired[0].content_digest.is_some() && expired[0].first_stored.is_some());
    // The record delivered at day 31 is the newest and stays hot; the one before it was sealed.
    assert_eq!(lines.iter().filter(|l| l.from == "sealed").count(), 6);
    assert_eq!(lines.iter().filter(|l| l.from == "hot").count(), 1);
    let health = ageing(&live, 31 * DAY + 360);
    assert_eq!(health["expired_parts"], 1);
    assert_eq!(health["expiry_wait_reason"], serde_json::Value::Null);
    assert_eq!(health["parts"]["ordinary"], 0);
    // Record 30 (a failure, so kept) left the hot store once record 31 arrived: a second kept part.
    assert_eq!(health["parts"]["kept"], 2);
    assert_eq!(kept.len(), 2);
    // Years later the kept parts are still there.
    age_all(&mut live, 3000 * DAY);
    assert_eq!(part_files(&s.state).len(), kept.len());
    // The chain still checks over the expired part.
    let report = backup_live(&s.state, &s.dir.path().join("backup"), &BackupOptions::new(BASE + 3000 * DAY)).unwrap();
    let verified = verify_snapshot(&report.snapshot, true).unwrap();
    assert_eq!(verified.counts.evidence_expired, 1);
    assert_eq!(verified.counts.evidence_records, 30);
}

/// The manager's clock jumps a year ahead while the agents still report the real time:
/// sealing and removal from the hot store go on, nothing expires, and health says why.
#[test]
fn a_manager_clock_a_year_ahead_expires_nothing_while_agents_report_the_real_time() {
    let s = Setup::new();
    append(&s.export, &mixed(NAMED, 1, 30));
    let site = s.site("shadow", "hot_days=1\nkeep_ordinary_days=30\n");
    let mut live = s.open(&site, 0);
    settle(&mut live, 0);
    age_all(&mut live, 3 * DAY);
    let files = part_files(&s.state);
    assert_eq!(files.len(), 2);
    // A year ahead by the manager's clock; the agent still says it is day 3.
    let jump = 3 * DAY + 365 * DAY;
    append(&s.export, &[line_at(NAMED, 31, Kind::Quiet, 3 * DAY), line_at(NAMED, 32, Kind::Quiet, 3 * DAY + 60)]);
    settle(&mut live, jump);
    age_all(&mut live, jump + 60);
    let catalog = parts(&s.state);
    assert!(catalog.iter().all(|p| p.2 != "expired" && p.2 != "expiring"), "{catalog:?}");
    assert!(files.is_subset(&part_files(&s.state)), "every sealed file is still there");
    let health = ageing(&live, jump + 60);
    assert_eq!(health["expired_parts"], 0);
    assert_eq!(health["expiry_wait_reason"], "agent_time_disagrees");
    assert!(health["expiry_waits"].as_u64().unwrap() > 0);
    // After a restart with the clock back behind what it stored: not believed either (the live
    // loop itself never lets its clock go back).
    drop(live);
    let mut live = s.open(&site, 40 * DAY);
    age_all(&mut live, 40 * DAY);
    assert_eq!(ageing(&live, 40 * DAY)["expiry_wait_reason"], "manager_clock_behind_store");
    assert_eq!(ageing(&live, 40 * DAY)["expired_parts"], 0);
}

// ------------------------------------------------------------------ a full store recovers

#[test]
fn a_full_store_recovers_by_itself_through_ageing() {
    let s = Setup::new();
    append(&s.export, &mixed(OTHER, 1, 50));
    let site = s.site("off", "max_records=20\n");
    let mut live = s.open(&site, 0);
    settle(&mut live, 0);
    let feed = agents(&live, 0);
    assert_eq!(feed["state"], "store_full");
    assert_eq!(feed["store"]["records"], 20);
    // Under an hour old: nothing leaves even under pressure.
    age_all(&mut live, 1800);
    assert!(parts(&s.state).is_empty());
    // Above 70% full, records older than an hour leave early, oldest first.
    let mut n = 2 * 3600;
    for _ in 0..4 {
        age_all(&mut live, n);
        settle(&mut live, n);
        n += 2 * 3600;
    }
    let feed = agents(&live, n);
    assert_eq!(feed["state"], "following", "{feed}");
    assert_eq!(feed["stored"], 50);
    assert_eq!(once(&evidence(&s.state)).len(), 50);
    assert!(feed["store"]["ageing"]["sealed_total"].as_u64().unwrap() >= 30);
    assert_eq!(feed["store"]["ageing"]["hot_days"], 7, "retention setting is unchanged");
}

// ------------------------------------------------------------------ backup and verify

#[test]
fn backup_verify_and_restore_carry_the_sealed_parts() {
    let s = Setup::new();
    append(&s.export, &mixed(NAMED, 1, 30));
    let site = s.site("shadow", "hot_days=1\n");
    let mut live = s.open(&site, 0);
    settle(&mut live, 0);
    age_all(&mut live, 3 * DAY);
    append(&s.export, &mixed(NAMED, 31, 35));
    settle(&mut live, 3 * DAY);
    let original = evidence(&s.state);
    let out = s.dir.path().join("backup");
    let first = backup_live(&s.state, &out, &BackupOptions::new(BASE + 3 * DAY)).map_err(|e| e.code()).unwrap();
    assert_eq!(first.parts_copied, 2);
    let manifest = read_manifest(&first.snapshot).unwrap();
    assert_eq!(manifest.counts.evidence_parts, 2);
    assert_eq!(manifest.counts.evidence_records, 29);
    let full = verify_snapshot(&first.snapshot, true).unwrap();
    assert_eq!(full.parts_verified, 2);
    // A second run copies no part again.
    let second = backup_live(&s.state, &out, &BackupOptions::new(BASE + 3 * DAY + 1)).unwrap();
    assert_eq!((second.parts_copied, second.parts_reused), (0, 2));
    // Restored, the evidence reads back the same, hot and sealed.
    let restored = s.dir.path().join("shadow-manager-restored");
    let report = restore_snapshot(&second.snapshot, &restored).unwrap();
    assert_eq!(report.parts_restored, 2);
    assert_eq!(evidence(&restored), original);
    // A damaged object passes the fast check (size) and fails the full one.
    let object = fs::read_dir(out.join("objects"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with(".evidence.gz"))
        .unwrap();
    let mut bytes = fs::read(&object).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0xff;
    fs::write(&object, &bytes).unwrap();
    verify_snapshot(&second.snapshot, false).unwrap();
    assert!(verify_snapshot(&second.snapshot, true).is_err());
}

#[test]
fn the_upgrade_rehearsal_carries_the_sealed_parts_and_refuses_a_damaged_one() {
    let s = Setup::new();
    append(&s.export, &mixed(NAMED, 1, 30));
    let site = s.site("shadow", "hot_days=1\n");
    let mut live = s.open(&site, 0);
    settle(&mut live, 0);
    age_all(&mut live, 3 * DAY);
    drop(live);
    let scratch = mkdir(&s.dir.path().join("scratch"), 0o700);
    let report = spudd::rehearse::rehearse_upgrade(&s.state, &site, &scratch, 3, BASE + 3 * DAY);
    assert_eq!(report.status, "ok", "{report:?}");
    assert!(fs::read_dir(&scratch).unwrap().next().is_none());
    // A part damaged in the state is caught when the backup copies it.
    let name = part_files(&s.state).into_iter().next().unwrap();
    let path = s.state.join(agent_age::PARTS_DIR).join(name);
    let mut bytes = fs::read(&path).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0xff;
    fs::write(&path, &bytes).unwrap();
    let report = spudd::rehearse::rehearse_upgrade(&s.state, &site, &scratch, 3, BASE + 3 * DAY);
    assert_eq!(report.status, "failed", "{report:?}");
    assert!(fs::read_dir(&scratch).unwrap().next().is_none());
}

// ------------------------------------------------------------------ the cap

fn set_counter(state: &Path, name: &str, value: u64) {
    let db = spud_store::open_rw(
        &spud_store::DbPath::new(state.join(agent_feed::EVIDENCE_DB)).unwrap(),
        &spud_store::OpenOptions::rust_owned(),
    )
    .unwrap();
    db.conn()
        .execute(
            "INSERT INTO agent_counters(name,value) VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
            spud_store::rusqlite::params![name, i64::try_from(value).unwrap()],
        )
        .unwrap();
    db.close().unwrap();
}

#[test]
fn the_cap_warns_at_80_percent_and_stops_ageing_at_100_without_deleting() {
    const CAP: u64 = 64 * 1024 * 1024;
    let s = Setup::new();
    append(&s.export, &mixed(NAMED, 1, 20));
    let site = s.site("shadow", &format!("hot_days=1\nkeep_ordinary_days=30\narchive_max_bytes={CAP}\n"));
    let mut live = s.open(&site, 0);
    settle(&mut live, 0);
    age_all(&mut live, 3 * DAY);
    let sealed = parts(&s.state).len();
    assert!(sealed > 0);
    drop(live);
    // Stand-in for a large archive: an abandoned part's bytes count towards the cap.
    set_counter(&s.state, "aged_bytes_abandoned", CAP * 85 / 100);
    append(&s.export, &mixed(NAMED, 21, 40));
    let mut live = s.open(&site, 3 * DAY);
    settle(&mut live, 3 * DAY);
    let health = ageing(&live, 3 * DAY);
    assert_eq!(health["archive_state"], "filling");
    assert!(health["archive_fill"].as_f64().unwrap() >= 0.8);
    // The stall checker says so, once per repeat period.
    let watched = watch(&live.health(at(3 * DAY)).unwrap(), 3);
    assert!(watched.iter().any(|m| m.contains("[agent_archive_filling 8")), "{watched:?}");
    assert_eq!(watched.len(), 1);
    // Still below the cap: ageing goes on.
    age_all(&mut live, 6 * DAY);
    assert!(parts(&s.state).len() > sealed, "{}", ageing(&live, 6 * DAY));
    let sealed = parts(&s.state).len();
    drop(live);
    // At the cap: ageing stops, nothing is deleted, the hot store keeps the records.
    set_counter(&s.state, "aged_bytes_abandoned", CAP);
    append(&s.export, &mixed(NAMED, 41, 60));
    let mut live = s.open(&site, 6 * DAY);
    settle(&mut live, 6 * DAY);
    age_all(&mut live, 9 * DAY);
    assert_eq!(parts(&s.state).len(), sealed);
    let health = ageing(&live, 9 * DAY);
    assert_eq!(health["archive_state"], "full");
    assert_eq!(health["state"], "archive_full");
    assert_eq!(agent_feed::records_of(&s.state, NAMED).unwrap().len(), 21);
    // Expiry keeps its own days only: an ordinary part sealed on day 6 is still there on day 9.
    assert!(parts(&s.state).iter().all(|p| p.2 == "sealed"));
    assert_eq!(once(&evidence(&s.state)).len(), 60);
}

/// Run the stall checker `checks` times over one health record; the message bodies sent.
fn watch(health: &serde_json::Value, checks: u64) -> Vec<String> {
    use spud_notify::outbox::{PublishOutcome, Transport};
    #[derive(Default)]
    struct Recorder(std::cell::RefCell<Vec<String>>);
    impl Transport for Recorder {
        fn publish(&self, message: &spud_notify::message::OutgoingMessage) -> PublishOutcome {
            self.0.borrow_mut().push(String::from_utf8(message.body.clone()).unwrap());
            PublishOutcome::Accepted { message_id: None }
        }
    }
    let config = spudd::watch_health::Config {
        notify: spud_notify::config::NotifyConfig::with_topic_file("/synthetic/topic"),
        state_file: "/synthetic/watch-state".into(),
        max_age_seconds: 180,
        repeat_seconds: 21600,
        max_bytes_behind: 1 << 40,
        daily_digest_hour: None,
    };
    let fake = Recorder::default();
    let mut state = spudd::watch_health::State::default();
    let now = health["generated_at"].as_f64().unwrap() as u64;
    let bytes = serde_json::to_vec(health).unwrap();
    for i in 0..checks {
        spudd::watch_health::check(&config, &mut state, Some(&bytes), now + i, &fake).unwrap();
    }
    fake.0.into_inner()
}

#[test]
fn the_stall_checker_reports_ageing_failing_on_three_checks_in_a_row() {
    let s = Setup::new();
    append(&s.export, &mixed(NAMED, 1, 5));
    let site = s.site("off", "hot_days=1\n");
    let mut live = s.open(&site, 0);
    settle(&mut live, 0);
    live.upkeep(at(10)).unwrap();
    let mut health = live.health(at(10)).unwrap();
    health["feeds"]["agents"]["store"]["ageing"]["failures_in_a_row"] = 1.into();
    health["feeds"]["agents"]["store"]["ageing"]["last_error"] = "manager_io_failure".into();
    assert!(watch(&health, 2).is_empty());
    let messages = watch(&health, 3);
    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains("keeps failing") && messages[0].contains("[agent_ageing_failing 1]"), "{messages:?}");
}

// ------------------------------------------------------------------ random interleavings

/// A small, fixed pseudo-random sequence (xorshift), so every run tries the same cases.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const POINTS: [CrashPoint; 12] = [
    CrashPoint::BeforeCommit,
    CrashPoint::AfterCommit,
    CrashPoint::BeforeAckRename,
    CrashPoint::DecideBeforeCommit,
    CrashPoint::DecideBeforeAdmit,
    CrashPoint::DecideAfterAdmit,
    CrashPoint::AgePrepared,
    CrashPoint::AgeWritten,
    CrashPoint::AgePublished,
    CrashPoint::AgeVerified,
    CrashPoint::AgeBeforeRemoveCommit,
    CrashPoint::ExpireMarked,
];

#[test]
fn random_interleavings_of_store_decide_age_and_crash_lose_nothing_and_seal_nothing_twice() {
    for seed in 1..=10u64 {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ seed.wrapping_mul(0x2545_f491_4f6c_dd1d));
        let s = Setup::new();
        let site = s.site("shadow", "hot_days=1\nkeep_ordinary_days=30\nmax_records=150\n");
        let mut expected: BTreeMap<(String, i64), Vec<u8>> = BTreeMap::new();
        let mut next = [1i64, 1i64];
        let mut now = 0i64;
        let mut live = Some(s.open(&site, now));
        for _ in 0..30 {
            match rng.below(6) {
                0 | 1 => {
                    let which = usize::try_from(rng.below(2)).unwrap();
                    let device = [NAMED, OTHER][which];
                    let count = 1 + i64::try_from(rng.below(40)).unwrap();
                    let lines: Vec<Vec<u8>> = (next[which]..next[which] + count)
                        .map(|seq| {
                            let kind = [Kind::Fail, Kind::Quiet, Kind::Evidence, Kind::Lost, Kind::Quiet][usize::try_from(rng.below(5)).unwrap()];
                            let bytes = record(seq, kind, (BASE + seq) * 1000);
                            expected.insert((device.to_owned(), seq), bytes.clone());
                            gateway_listen::export_line(device, 1, seq, "journal", &bytes).unwrap()
                        })
                        .collect();
                    next[which] += count;
                    append(&s.export, &lines);
                    for _ in 0..rng.below(6) {
                        live.as_mut().unwrap().poll(at(now)).unwrap();
                    }
                }
                2 => now += i64::try_from(rng.below(2 * DAY as u64)).unwrap(),
                3 => live.as_mut().unwrap().upkeep(at(now)).map(|_| ()).unwrap(),
                4 => {
                    agent_feed::arm_crash(POINTS[usize::try_from(rng.below(POINTS.len() as u64)).unwrap()]);
                    let l = live.as_mut().unwrap();
                    if rng.below(2) == 0 {
                        l.poll(at(now)).unwrap();
                    } else {
                        l.upkeep(at(now)).unwrap();
                    }
                }
                _ => {
                    // Stop as if the process died, and start again.
                    drop(live.take());
                    live = Some(s.open(&site, now));
                }
            }
            // A crash point that was armed and not reached stays armed: reaching it later is
            // still a stop between two steps.
        }
        // Drain: read everything, let the records age, and check what is there.
        let mut l = live.take().unwrap();
        for _ in 0..12 {
            settle(&mut l, now);
            age_all(&mut l, now);
            now += 3 * 3600;
        }
        drop(l);
        let lines = evidence(&s.state);
        let found = once(&lines);
        let want: BTreeMap<(String, i64), String> =
            expected.iter().map(|(k, v)| (k.clone(), spud_proto::digest::sha256_hex(v).as_str().to_owned())).collect();
        let expired_records: u64 = lines.iter().filter(|l| l.from == "expired").map(|l| l.records.unwrap()).sum();
        assert_eq!(found.len() as u64 + expired_records, want.len() as u64, "seed {seed}");
        for (key, digest) in &found {
            assert_eq!(want.get(key), Some(digest), "seed {seed} {key:?}");
        }
        // Whatever expired was ordinary; every kept record is still readable.
        for ((device, seq), bytes) in &expected {
            let record: Value = spud_proto::strict::parse(bytes, &spud_proto::strict::Limits::EVENT).unwrap();
            let kept = record.get("gap").and_then(Value::as_bool) == Some(true)
                || record.get("body").and_then(|b| b.get("kind")).and_then(Value::as_str) == Some("fail");
            if kept {
                assert!(found.contains_key(&(device.clone(), *seq)), "seed {seed}: kept {device} {seq} missing");
            }
        }
        let report = backup_live(&s.state, &s.dir.path().join("backup"), &BackupOptions::new(BASE + now)).unwrap();
        verify_snapshot(&report.snapshot, true).unwrap();
    }
}

// ------------------------------------------------------------------ cost

/// Peak and current resident memory of this process, in KiB.
fn memory() -> (u64, u64) {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    };
    (field("VmHWM:"), field("VmRSS:"))
}

/// Builds a state of 200,000 stored records, then ages it in a fresh process and reports the time
/// and peak memory of that process. Off unless `SPUD_AGE_PERF` is set.
#[test]
fn ageing_cost_for_200000_records() {
    if std::env::var_os("SPUD_AGE_PERF").is_none() {
        return;
    }
    let total: i64 = std::env::var("SPUD_AGE_PERF_RECORDS").ok().and_then(|v| v.parse().ok()).unwrap_or(200_000);
    let cases = std::env::var("SPUD_AGE_PERF_CASES").unwrap_or_else(|_| "off".to_owned());
    if let Ok(dir) = std::env::var("SPUD_AGE_PERF_CHILD") {
        // The measured process: open the state as the manager would, then age it.
        let dir = PathBuf::from(dir);
        let s = Setup {
            alerts: dir.join("alerts"),
            export: dir.join("gateway-export/export.jsonl"),
            ack: dir.join("manager-ack/consumer-ack.json"),
            state: dir.join("shadow-manager-test"),
            dir: tempfile::TempDir::new().unwrap(),
        };
        let site = s.site(&cases, "hot_days=1\n");
        let mut live = Live::open(s.options(&s.state), &site, site.collector_id(), at(10 * DAY)).unwrap().with_agent_projector(project);
        let (_, after_open) = memory();
        let started = std::time::Instant::now();
        let mut upkeeps = 0u32;
        let mut slowest = std::time::Duration::ZERO;
        // The newest stored record always stays.
        while agent_age_hot(&live) > 1 && upkeeps < 200 {
            let one = std::time::Instant::now();
            live.upkeep(at(10 * DAY + i64::from(upkeeps))).unwrap();
            slowest = slowest.max(one.elapsed());
            upkeeps += 1;
        }
        let elapsed = started.elapsed();
        let (peak, _) = memory();
        let ageing = ageing(&live, 10 * DAY + 400);
        println!(
            "AGEPERF {}",
            serde_json::json!({"records": total, "cases": cases, "upkeeps": upkeeps, "seconds": elapsed.as_secs_f64(),
                "slowest_upkeep_ms": slowest.as_millis() as u64, "rss_after_open_kib": after_open, "peak_kib": peak,
                "peak_over_open_kib": peak.saturating_sub(after_open), "archive_bytes": ageing["archive_bytes"],
                "sealed": ageing["sealed_total"], "parts": ageing["parts"], "last_error": ageing["last_error"]})
        );
        return;
    }
    let s = Setup::new();
    let site = s.site(&cases, "hot_days=1\n");
    let mut lines = Vec::with_capacity(4096);
    let mut raw = 0u64;
    for seq in 1..=total / 2 {
        for device in [NAMED, OTHER] {
            let line = line(device, seq, kind_of(seq));
            raw += line.len() as u64;
            lines.push(line);
            if lines.len() == 4096 {
                append(&s.export, &lines);
                lines.clear();
            }
        }
    }
    append(&s.export, &lines);
    let mut live = s.open(&site, 0);
    let build = std::time::Instant::now();
    // The clock moves, so records held for reordering are released.
    let mut clock = 0i64;
    loop {
        for _ in 0..50 {
            live.poll(at(clock)).unwrap();
            clock += 1;
        }
        let feed = agents(&live, clock);
        let undecided = live.health(at(clock)).unwrap()["agent_cases"]["undecided"].as_u64().unwrap_or(0);
        if feed["stored"].as_i64() == Some(total) && undecided == 0 && feed["bytes_behind"] == 0 {
            break;
        }
    }
    for _ in 0..10 {
        clock += 30;
        live.poll(at(clock)).unwrap();
    }
    let build = build.elapsed();
    drop(live);
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["ageing_cost_for_200000_records", "--exact", "--nocapture", "--test-threads=1"])
        .env("SPUD_AGE_PERF", "1")
        .env("SPUD_AGE_PERF_CHILD", s.dir.path())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(child.status.success(), "{stdout}\n{}", String::from_utf8_lossy(&child.stderr));
    let report = stdout
        .lines()
        .find_map(|l| l.split_once("AGEPERF ").map(|(_, r)| r))
        .unwrap_or_else(|| panic!("no child report: {stdout}\n{}", String::from_utf8_lossy(&child.stderr)));
    let mut value: serde_json::Value = serde_json::from_str(report).unwrap();
    value["export_bytes"] = raw.into();
    value["build_seconds"] = build.as_secs_f64().into();
    println!("{}", serde_json::to_string_pretty(&value).unwrap());
    if let Ok(path) = std::env::var("SPUD_AGE_PERF_OUT") {
        fs::write(path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    }
    assert_eq!(value["sealed"].as_i64(), Some(total - 1));
    assert_eq!(value["last_error"], serde_json::Value::Null);
}

fn agent_age_hot(live: &Live<'_>) -> u64 {
    live.health(at(0)).unwrap()["feeds"]["agents"]["store"]["records"].as_u64().unwrap_or(0)
}
