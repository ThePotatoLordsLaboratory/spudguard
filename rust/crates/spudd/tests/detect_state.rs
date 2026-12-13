//! Durable detection state through spud-store: restart, batching, crash loss, corruption.
//! Values are synthetic examples. Corruption tests damage a closed file, as a crash would.
use spud_detect::{HISTORY_BYTES, HISTORY_TOTAL_CAP, RuleEngine, RuleEvent, baseline_rules};
use spudd::detect_state::{ColdStart, DetectState, SaveOutcome, SavePolicy, state_file};
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

fn dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn engine() -> RuleEngine {
    RuleEngine::new(baseline_rules().unwrap()).unwrap()
}
fn run(e: &mut RuleEngine, fields: &[(&str, &str)], now: u64) -> Option<u32> {
    e.evaluate(&RuleEvent { asset: "example", fields: fields.iter().copied().collect() }, now).unwrap().map(|m| m.id)
}
fn sudo(user: &str) -> Vec<(&str, &str)> {
    vec![
        ("decoder", "sudo"),
        ("srcuser", user),
        ("location", "/example/auth.log"),
        ("fts.eligible", "true"),
        ("message", "example ; USER=root ; COMMAND=/usr/bin/true"),
    ]
}
const SSH_FAIL: [(&str, &str); 3] =
    [("decoder", "sshd"), ("message", "Invalid user example from 192.0.2.1"), ("srcip", "192.0.2.1")];
const POLICY: SavePolicy = SavePolicy { max_events: 1_000_000 / 10, max_interval_secs: 3600 };

fn open(path: &Path, e: &mut RuleEngine, now: u64) -> (DetectState, Option<ColdStart>) {
    DetectState::open(path, e, now, POLICY).unwrap()
}
/// The bytes that hold the stored body: the main file or, if not yet checkpointed, the WAL.
fn damage_body(path: &Path) {
    for file in [path.to_path_buf(), path.with_file_name("detect-state.sqlite-wal")] {
        let Ok(mut bytes) = fs::read(&file) else { continue };
        let needle = b"\"coverage_gaps\"";
        if let Some(at) = bytes.windows(needle.len()).position(|w| w == needle) {
            bytes[at + 1] = b'X';
            fs::write(&file, bytes).unwrap();
            return;
        }
    }
    panic!("stored body not found");
}

/// Ported from the detect-build r2 requirement: restart between events keeps thresholds and first-seen.
#[test]
fn restart_between_events_keeps_thresholds_and_first_seen_behaviour() {
    let d = dir();
    let path = state_file(d.path());
    let mut first = engine();
    let (mut state, cold) = open(&path, &mut first, 100);
    assert_eq!(cold, Some(ColdStart::NoState));
    assert_eq!(run(&mut first, &sudo("alice"), 100), Some(5403));
    for i in 0..7 {
        assert_eq!(run(&mut first, &SSH_FAIL, 100 + i), Some(5710));
        state.note_event(&first, 100 + i);
    }
    assert_eq!(state.flush(&first, 107), SaveOutcome::Saved);
    drop(state);

    let mut second = engine();
    let (state, cold) = open(&path, &mut second, 107);
    assert_eq!(cold, None);
    let report = state.report();
    assert!(report.restored);
    assert_eq!(report.restore.unwrap().first_seen_restored, 1);
    assert_eq!(run(&mut second, &sudo("alice"), 107), Some(5402), "no false first-time alert after restart");
    assert_eq!(run(&mut second, &SSH_FAIL, 107), Some(5712), "the threshold continues across the restart");
    assert_eq!(report.cold_starts_total, 1, "only the very first run was cold");
}

#[test]
fn saves_are_batched_by_event_count_and_interval() {
    let d = dir();
    let path = state_file(d.path());
    let mut e = engine();
    let policy = SavePolicy { max_events: 10, max_interval_secs: 1000 };
    let (mut state, _) = DetectState::open(&path, &mut e, 0, policy).unwrap();
    let mut saved = 0;
    for i in 0..95u64 {
        run(&mut e, &sudo(&format!("user-{i}")), 1 + i);
        if state.note_event(&e, 1 + i) == SaveOutcome::Saved {
            saved += 1;
        }
    }
    assert_eq!(saved, 9, "95 events, one save per 10");
    assert_eq!(state.report().saves, 9);
    assert_eq!(state.report().unsaved_events, 5);
    assert_eq!(state.flush(&e, 96), SaveOutcome::Saved);
    assert_eq!(state.report().unsaved_events, 0);
    assert_eq!(state.flush(&e, 97), SaveOutcome::Deferred, "nothing unsaved, nothing written");

    // Interval bound: one event, then silence. note_event does not save early; tick does once due.
    run(&mut e, &sudo("late"), 100);
    assert_eq!(state.note_event(&e, 100), SaveOutcome::Deferred);
    assert_eq!(state.tick(&e, 500), SaveOutcome::Deferred);
    assert_eq!(state.tick(&e, 1100), SaveOutcome::Saved);
    // An event that changes nothing stored is detected and not rewritten.
    assert_eq!(state.note_event(&e, 1101), SaveOutcome::Deferred);
    let policy = SavePolicy { max_events: 1, max_interval_secs: 1000 };
    drop(state);
    let mut reopened = engine();
    assert!(DetectState::open(&path, &mut e, 2000, policy).is_err(), "a used engine cannot be restored into");
    let (mut state, _) = DetectState::open(&path, &mut reopened, 2000, policy).unwrap();
    assert_eq!(state.note_event(&reopened, 2001), SaveOutcome::Unchanged);
    assert_eq!(state.report().unchanged_skips, 1);
}

#[test]
fn hot_path_event_count_bounds_saves() {
    let d = dir();
    let path = state_file(d.path());
    let mut e = engine();
    let (mut state, _) = DetectState::open(&path, &mut e, 0, SavePolicy { max_events: 256, max_interval_secs: 3600 }).unwrap();
    for i in 0..5_000u64 {
        run(&mut e, &SSH_FAIL, i / 100);
        state.note_event(&e, i / 100);
    }
    let report = state.report();
    assert!(report.saves + report.unchanged_skips <= 5_000 / 256 + 1);
    assert_eq!(report.save_failures, 0);
}

/// A crash (drop without flush) loses only what happened after the last completed save.
#[test]
fn crash_loses_only_the_unsaved_tail() {
    let d = dir();
    let path = state_file(d.path());
    let mut first = engine();
    let policy = SavePolicy { max_events: 5, max_interval_secs: 3600 };
    let (mut state, _) = DetectState::open(&path, &mut first, 0, policy).unwrap();
    for i in 0..10u64 {
        assert_eq!(run(&mut first, &sudo(&format!("user-{i}")), 1 + i), Some(5403));
        state.note_event(&first, 1 + i);
    }
    // Events 1..=10 saved at 5 and 10. Three more are unsaved when the process dies.
    for i in 10..13u64 {
        run(&mut first, &sudo(&format!("user-{i}")), 1 + i);
        state.note_event(&first, 1 + i);
    }
    assert_eq!(state.report().unsaved_events, 3);
    drop(state); // no flush: simulated crash
    let mut second = engine();
    let (_state, cold) = DetectState::open(&path, &mut second, 20, policy).unwrap();
    assert_eq!(cold, None);
    for i in 0..10 {
        assert_eq!(run(&mut second, &sudo(&format!("user-{i}")), 20), Some(5402), "saved tuples survive the crash");
    }
    for i in 10..13 {
        assert_eq!(run(&mut second, &sudo(&format!("user-{i}")), 20), Some(5403), "the unsaved tail repeats once");
    }
}

fn assert_corrupt_cold_start(path: &Path, expected: ColdStart) -> DetectState {
    let mut e = engine();
    let (state, cold) = open(path, &mut e, 200);
    assert_eq!(cold, Some(expected));
    let report = state.report();
    assert!(!report.restored);
    assert!(report.quarantined);
    assert_eq!(report.cold_start, Some(expected));
    assert_eq!(report.cold_start_code, Some(expected.code()));
    assert!(report.corrupt_cold_starts_total >= 1);
    assert_eq!(e.coverage_gaps, 1, "lost state is a visible coverage gap");
    assert!(path.with_file_name("detect-state.sqlite.corrupt").exists(), "the damaged file is kept for the operator");
    // Not trusted: the engine really is cold.
    assert_eq!(run(&mut e, &sudo("alice"), 200), Some(5403));
    state
}

fn seed_state(path: &Path) {
    let mut e = engine();
    let (mut state, _) = open(path, &mut e, 100);
    run(&mut e, &sudo("alice"), 100);
    for i in 0..3 {
        run(&mut e, &SSH_FAIL, 100 + i);
    }
    state.note_event(&e, 103);
    assert_eq!(state.flush(&e, 103), SaveOutcome::Saved);
}

#[test]
fn garbage_and_truncated_files_are_reported_counted_cold_starts() {
    let d = dir();
    let path = state_file(d.path());
    fs::write(&path, vec![0x5Au8; 4096]).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_corrupt_cold_start(&path, ColdStart::Corrupt);

    // Torn: a real state file cut off mid-page, as a partial write or failing disk leaves it.
    let d = dir();
    let path = state_file(d.path());
    seed_state(&path);
    let bytes = fs::read(&path).unwrap();
    assert!(bytes.len() > 4096);
    fs::write(&path, &bytes[..bytes.len() / 2 + 7]).unwrap();
    fs::remove_file(path.with_file_name("detect-state.sqlite-wal")).ok();
    let mut e = engine();
    let (state, cold) = open(&path, &mut e, 200);
    assert!(matches!(cold, Some(ColdStart::Corrupt | ColdStart::Invalid | ColdStart::DigestMismatch)), "{cold:?}");
    assert!(state.report().quarantined);
    assert!(!state.report().restored);
    assert_eq!(e.coverage_gaps, 1);
    assert_eq!(run(&mut e, &sudo("alice"), 200), Some(5403));
}

#[test]
fn flipped_body_byte_fails_the_digest() {
    let d = dir();
    let path = state_file(d.path());
    seed_state(&path);
    damage_body(&path);
    assert_corrupt_cold_start(&path, ColdStart::DigestMismatch);
}

#[test]
fn consistent_row_with_undecodable_body_is_invalid() {
    let d = dir();
    let path = state_file(d.path());
    seed_state(&path);
    {
        let db = spud_store::open_rw(&spud_store::DbPath::new(&path).unwrap(), &spud_store::OpenOptions::rust_owned()).unwrap();
        let body = b"{\"not\":\"a snapshot\"}".to_vec();
        let sha = spud_proto::digest::sha256_hex(&body).as_str().to_owned();
        db.conn()
            .execute("UPDATE detect_state SET sha256=?1, body=?2", spud_store::rusqlite::params![sha, body])
            .unwrap();
    }
    assert_corrupt_cold_start(&path, ColdStart::Invalid);
}

#[test]
fn cold_start_counters_persist_and_accumulate() {
    let d = dir();
    let path = state_file(d.path());
    seed_state(&path);
    damage_body(&path);
    let state = assert_corrupt_cold_start(&path, ColdStart::DigestMismatch);
    assert_eq!(state.report().cold_starts_total, 2, "first run + this one");
    assert_eq!(state.report().corrupt_cold_starts_total, 1);
    drop(state);

    // The fresh file works: save, damage again, and the counters carry on.
    let mut e = engine();
    let (mut state, _) = open(&path, &mut e, 300);
    run(&mut e, &sudo("bob"), 300);
    state.note_event(&e, 300);
    assert_eq!(state.flush(&e, 300), SaveOutcome::Saved);
    drop(state);
    damage_body(&path);
    let mut e = engine();
    let (state, cold) = open(&path, &mut e, 400);
    assert_eq!(cold, Some(ColdStart::DigestMismatch));
    assert_eq!(state.report().corrupt_cold_starts_total, 2);
    assert_eq!(state.report().cold_starts_total, 4, "first run, damage, fresh file with no state yet, damage");
    // After a save, a healthy restart is not a cold start and does not bump the counters.
    let mut state = state;
    run(&mut e, &sudo("carol"), 400);
    state.note_event(&e, 400);
    assert_eq!(state.flush(&e, 400), SaveOutcome::Saved);
    drop(state);
    let mut e = engine();
    let (state, cold) = open(&path, &mut e, 500);
    assert_eq!(cold, None);
    assert_eq!(state.report().cold_starts_total, 4);
}

/// Unsafe paths are refused outright: a cold start must never be a way around the permission checks.
#[test]
fn unsafe_permissions_are_refused_not_treated_as_cold_start() {
    let d = dir();
    let path = state_file(d.path());
    seed_state(&path);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let mut e = engine();
    let error = DetectState::open(&path, &mut e, 200, POLICY).err().expect("refused");
    assert_eq!(error.code(), "file_permissions");
    assert!(e.is_pristine());
    assert!(!path.with_file_name("detect-state.sqlite.corrupt").exists());
}

#[test]
fn invalid_policy_is_refused() {
    let d = dir();
    let path = state_file(d.path());
    for policy in [
        SavePolicy { max_events: 0, max_interval_secs: 30 },
        SavePolicy { max_events: 10, max_interval_secs: 0 },
        SavePolicy { max_events: 10, max_interval_secs: 3601 },
        SavePolicy { max_events: 100_001, max_interval_secs: 30 },
    ] {
        let mut e = engine();
        assert_eq!(DetectState::open(&path, &mut e, 0, policy).err().unwrap().code(), "state_policy");
    }
}

#[test]
fn flood_and_memory_bounds_hold_after_restore_from_the_store() {
    let d = dir();
    let path = state_file(d.path());
    let mut e = engine();
    let (mut state, _) = open(&path, &mut e, 100);
    let web = |ip: &str| vec![("decoder", "web-log"), ("url", "/?q=select+1"), ("status", "500"), ("srcip", ip.to_owned().leak() as &str)];
    for i in 0..7 {
        assert_eq!(run(&mut e, &web("192.0.2.1"), 100 + i), Some(31103));
    }
    for n in 0..10_000 {
        let ip = format!("src-{n}.example.test");
        e.evaluate(
            &RuleEvent {
                asset: "example",
                fields: [("decoder", "web-log"), ("url", "/?q=select+1"), ("status", "500"), ("srcip", ip.as_str())]
                    .into_iter()
                    .collect(),
            },
            107,
        )
        .unwrap();
        state.note_event(&e, 107);
    }
    assert_eq!(state.flush(&e, 107), SaveOutcome::Saved);
    let (len, bytes, gaps) = (e.history_len(), e.history_bytes(), e.coverage_gaps);
    let stored = state.report().max_state_bytes;
    assert!(stored > 0 && stored <= spudd::detect_state::MAX_STATE_BYTES as u64);
    drop(state);

    let mut restored = engine();
    let (state, cold) = open(&path, &mut restored, 107);
    assert_eq!(cold, None);
    assert_eq!(restored.history_len(), len);
    assert_eq!(restored.history_bytes(), bytes);
    assert!(restored.history_len() <= HISTORY_TOTAL_CAP && restored.history_bytes() <= HISTORY_BYTES);
    assert_eq!(restored.coverage_gaps, gaps, "recorded loss survives the restart");
    assert_eq!(state.report().restore.unwrap().history_over_limit, 0);
    assert_eq!(run(&mut restored, &web("192.0.2.1"), 107), Some(31152), "the admitted source still fires on event 8");
}

/// Each snapshot is stored under its own label; every label the engine knows loads, a v1 state
/// carries over into an event-time engine, and a row whose label is not its body's is refused.
#[test]
fn every_snapshot_version_loads_and_keeps_its_own_label() {
    let d = dir();
    let path = state_file(d.path());
    // v1 from a compatibility engine.
    let mut first = engine();
    let (mut state, _) = open(&path, &mut first, 100);
    assert_eq!(run(&mut first, &sudo("alice"), 100), Some(5403));
    state.note_event(&first, 100);
    assert_eq!(state.flush(&first, 101), SaveOutcome::Saved);
    assert_eq!(state.report().schema.as_deref(), Some(spud_detect::STATE_SCHEMA));
    drop(state);
    // Into an event-time engine: v1 still loads (the migration path); the first-seen tuple
    // survives, and the next save is v2.
    let mut timed = engine().with_event_time(20).unwrap();
    let (mut state, cold) = open(&path, &mut timed, 200);
    assert_eq!(cold, None);
    assert_eq!(state.report().schema.as_deref(), Some(spud_detect::STATE_SCHEMA));
    let event = RuleEvent { asset: "example", fields: sudo("alice").into_iter().collect() };
    let results = timed.submit(1, &event, 200, 200).unwrap();
    assert!(results.is_empty(), "held for reordering");
    let results = timed.release_all().unwrap();
    assert_eq!(results.len(), 1);
    assert_ne!(results[0].matched.map(|m| m.id), Some(5403), "not a first time any more");
    state.note_event(&timed, 200);
    assert_eq!(state.flush(&timed, 201), SaveOutcome::Saved);
    assert_eq!(state.report().schema.as_deref(), Some(spud_detect::STATE_SCHEMA_V2));
    drop(state);
    let mut again = engine().with_event_time(20).unwrap();
    let (state, cold) = open(&path, &mut again, 300);
    assert_eq!(cold, None);
    assert_eq!(state.report().schema.as_deref(), Some(spud_detect::STATE_SCHEMA_V2));
    drop(state);
    // A v2 snapshot does not load into a compatibility engine: a counted cold start.
    let mut plain = engine();
    let (state, cold) = open(&path, &mut plain, 400);
    assert_eq!(cold, Some(ColdStart::Invalid));
    assert!(state.report().quarantined);
    drop(state);
    // A row whose label is not its body's is refused, not trusted.
    let mut timed = engine().with_event_time(20).unwrap();
    let (mut state, _) = open(&path, &mut timed, 500);
    state.note_event(&timed, 500);
    let _ = timed.submit(2, &event, 500, 500).unwrap();
    let _ = timed.release_all().unwrap();
    assert_eq!(state.flush(&timed, 501), SaveOutcome::Saved);
    drop(state);
    let conn = spud_store::rusqlite::Connection::open(&path).unwrap();
    conn.execute("UPDATE detect_state SET schema=?1", [spud_detect::STATE_SCHEMA]).unwrap();
    drop(conn);
    let mut timed = engine().with_event_time(20).unwrap();
    let (_, cold) = open(&path, &mut timed, 600);
    assert_eq!(cold, Some(ColdStart::Invalid));
}
