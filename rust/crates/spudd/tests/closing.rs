//! Closing cases by class, in shadow, through the live loop: every finished case is decided and
//! recorded, and ends exactly as before; the ledger is backed up, checked and restored.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
use spud_proto::types::Timestamp;
use spudd::{
    follow::Start,
    live::{DEFAULT_HEADROOM_EVENTS, Live, LiveOptions},
    live_backup::{BackupOptions, backup_live, read_manifest, restore_snapshot, verify_snapshot},
};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

static SITE: std::sync::LazyLock<spudd::site::SiteConfig> = std::sync::LazyLock::new(spudd::site::testing::site);
const T0: i64 = 1_800_000_300;

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}

struct Setup {
    dir: tempfile::TempDir,
    source: PathBuf,
    state: PathBuf,
}

fn setup() -> Setup {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let source = dir.path().join("alerts.json");
    let state = dir.path().join("shadow-manager-test");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let lines = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/shadow/alerts.json")).unwrap();
    let mut file = fs::OpenOptions::new().create(true).append(true).open(&source).unwrap();
    for line in lines.lines().filter(|l| !l.is_empty()) {
        file.write_all(line.as_bytes()).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.sync_all().unwrap();
    Setup { dir, source, state }
}

fn open(s: &Setup, state: &Path, offset: i64) -> Live<'static> {
    let options = LiveOptions {
        source: s.source.clone(),
        review: None,
        publication: Default::default(),
        state: state.to_owned(),
        start: Start::Beginning,
        hot_seconds: 21_600,
        headroom_events: DEFAULT_HEADROOM_EVENTS,
        seal_batch_records: 3,
        pressure: None,
    };
    Live::open(options, &SITE, SITE.collector_id(), at(offset)).unwrap()
}

/// `(state, result)` of every hot case.
fn endings(state: &Path) -> Vec<(String, Option<String>)> {
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(state.join("shadow-queue.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let mut statement = db.conn().prepare("SELECT state,result FROM events ORDER BY id").unwrap();
    statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
}

#[test]
fn every_unreviewed_case_is_decided_in_its_own_finish_and_ends_exactly_as_before() {
    let s = setup();
    let mut live = open(&s, &s.state, 0);
    for _ in 0..10 {
        live.poll(at(0)).unwrap();
    }
    let report = live.upkeep(at(1)).unwrap();
    assert!(report.finished > 0);
    let finished = u64::from(report.finished);
    // The ending is the one the no-model finish always wrote.
    let want = r#"{"execution":"none","reason":"shadow_no_model","source_alert_retained":true,"status":"incomplete"}"#;
    let ends = endings(&s.state);
    assert_eq!(ends.len() as u64, finished);
    assert!(ends.iter().all(|(state, result)| state == "incomplete" && result.as_deref() == Some(want)), "{ends:?}");
    let health = live.health(at(1)).unwrap();
    assert!(serde_json::to_vec(&health).unwrap().len() < 65_536, "the stall checker reads at most 64 KiB");
    let closing = &health["closing"];
    assert_eq!(closing["mode"], "shadow");
    let not_decided: u64 = closing["not_decided_today"].as_object().unwrap().values().map(|v| v.as_u64().unwrap()).sum();
    assert_eq!(closing["decided_today"].as_u64().unwrap() + not_decided, finished, "{closing}");
    // An alert-file case carries none of the record's own facts and no machine the site names:
    // nothing would close.
    for class in ["site_binding", "repeat_of_closed", "model_expected", "unreviewed_after_a_day"] {
        assert_eq!(closing["classes"][class]["would_close_today"], 0);
    }
    assert!(closing["never_holds_today"]["never_unmapped_machine"].as_u64().unwrap_or(0) > 0, "{closing}");
    assert!(closing["first_seen"]["pairs"].as_u64().unwrap() > 0);
    assert!(closing["first_appearances_today"].as_u64().unwrap() > 0);
    assert!(closing["ledger_bytes"].as_u64().unwrap() > 0);
    // The ledger's size as spud-cases counts it (bc724cf): nothing marked never-again here.
    let size = &closing["ledger_size"];
    assert_eq!((size["never_again_rows"].as_u64(), size["awaiting_check_rows"].as_u64()), (Some(0), Some(0)), "{size}");
    assert!(size["rows"].as_u64().is_some() && size["facts_bytes"].as_u64().is_some(), "{size}");
    assert_eq!(size["keep_days"].as_i64(), Some(spud_cases::autoclose::ledger::KEEP_DAYS_MIN));
    assert_eq!(closing["errors"], 0);
    // A second upkeep finds nothing to finish and decides nothing more.
    live.upkeep(at(2)).unwrap();
    assert_eq!(live.health(at(2)).unwrap()["closing"]["decided_today"], closing["decided_today"]);
}

#[test]
fn the_ledger_is_backed_up_with_the_queue_checked_restored_and_rehearsed() {
    let s = setup();
    let mut live = open(&s, &s.state, 0);
    for _ in 0..10 {
        live.poll(at(0)).unwrap();
    }
    live.upkeep(at(1)).unwrap();
    live.close(at(1)).unwrap();
    let out = s.dir.path().join("backups");
    let report = backup_live(&s.state, &out, &BackupOptions::new(T0 + 2)).unwrap();
    let manifest = read_manifest(&report.snapshot).unwrap();
    assert!(manifest.files.contains_key(spudd::closing::LEDGER_FILE));
    verify_snapshot(&report.snapshot, true).unwrap();
    let restored = s.dir.path().join("shadow-manager-restored");
    restore_snapshot(&report.snapshot, &restored).unwrap();
    assert!(restored.join(spudd::closing::LEDGER_FILE).is_file());
    // The restored state opens with its ledger and keeps its day counts.
    let again = open(&s, &restored, 3);
    let before = again.health(at(3)).unwrap()["closing"]["decided_today"].clone();
    assert!(before.as_u64().unwrap() > 0);
    again.close(at(3)).unwrap();
    // The upgrade rehearsal carries it too.
    let scratch = s.dir.path().join("scratch");
    fs::create_dir(&scratch).unwrap();
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
    let rehearsal = spudd::rehearse::rehearse_upgrade(&s.state, &SITE, &scratch, 2, T0 + 4);
    assert_eq!(rehearsal.status, "ok", "{:?}", rehearsal.reason);
    // A ledger copy changed after the backup is refused by verify.
    let copy = report.snapshot.join(spudd::closing::LEDGER_FILE);
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o600)).unwrap();
    let conn = spud_store::rusqlite::Connection::open(&copy).unwrap();
    conn.execute(
        "INSERT INTO auto_outcomes(case_id,class,outcome,ending,decided_at,day,rule_id,rule_level,severity,asset_id,\
         address_key,verdict_ids,models,evidence_digest,facts,facts_sha256) VALUES('evt-x','unreviewed_after_a_day',\
         'would_close','incomplete',1,0,5760,5,'medium','002','k','[]','[]','d','{}','not-the-digest')",
        [],
    )
    .unwrap();
    drop(conn);
    assert_eq!(verify_snapshot(&report.snapshot, false).unwrap_err().code(), "backup_file_mismatch");
}

/// A backup made before this build holds a ledger of the first schema. It still verifies (its
/// rows checked against their digests), restores, and the manager migrates it when it starts.
#[test]
fn a_backup_holding_a_first_schema_ledger_still_verifies_and_restores() {
    use spud_cases::autoclose::ledger;
    let s = setup();
    let mut live = open(&s, &s.state, 0);
    for _ in 0..10 {
        live.poll(at(0)).unwrap();
    }
    live.upkeep(at(1)).unwrap();
    live.close(at(1)).unwrap();
    // Put a ledger of the first schema in its place, with one row as an older build wrote it.
    let file = s.state.join(spudd::closing::LEDGER_FILE);
    fs::remove_file(&file).unwrap();
    let path = spud_store::DbPath::new(&file).unwrap();
    let mut db = spud_store::open_rw(&path, &ledger::ledger_open_options()).unwrap();
    spud_store::migrate::migrate(&mut db, &ledger::MIGRATIONS[..1], T0 as f64).unwrap();
    let facts = r#"{"case_id":"evt-old"}"#;
    let digest = spud_proto::digest::sha256_hex(facts.as_bytes());
    db.conn()
        .execute(
            "INSERT INTO auto_outcomes(case_id,class,outcome,ending,decided_at,day,rule_id,rule_level,severity,asset_id,\
             address_key,verdict_ids,models,evidence_digest,facts,facts_sha256) VALUES('evt-old','unreviewed_after_a_day',\
             'would_close','incomplete',1,0,5760,5,'medium','002','k','[]','[]','d',?1,?2)",
            [facts, digest.as_str()],
        )
        .unwrap();
    db.close().unwrap();
    let out = s.dir.path().join("backups");
    let report = backup_live(&s.state, &out, &BackupOptions::new(T0 + 2)).unwrap();
    verify_snapshot(&report.snapshot, true).unwrap();
    let restored = s.dir.path().join("shadow-manager-restored");
    restore_snapshot(&report.snapshot, &restored).unwrap();
    // The restored state opens: its ledger is migrated to this build's schema, its row kept.
    let again = open(&s, &restored, 3);
    assert_eq!(again.health(at(3)).unwrap()["closing"]["errors"], 0);
    again.close(at(3)).unwrap();
    let conn = spud_store::rusqlite::Connection::open(restored.join(spudd::closing::LEDGER_FILE)).unwrap();
    assert_eq!(ledger::verify_known(&conn, ledger::Loc::Main).unwrap(), 2);
    let rows: i64 = conn.query_row("SELECT count(*) FROM auto_outcomes WHERE case_id='evt-old'", [], |r| r.get(0)).unwrap();
    assert_eq!(rows, 1);
}
