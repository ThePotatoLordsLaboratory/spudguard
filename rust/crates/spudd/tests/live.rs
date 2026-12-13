//! Live shadow decides exactly as replay does, survives restarts and rotation without
//! losing or repeating a case, pauses instead of dropping when the store is full, and
//! moves finished cases out of the hot queue after the hold.
#![forbid(unsafe_code)]
use spud_proto::types::Timestamp;
use spudd::{
    follow::Start,
    live::{DEFAULT_HEADROOM_EVENTS, Live, LiveOptions, PollReport, health_path},
    runtime::Manager,
    shadow,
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
fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn fixture_lines() -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/shadow/alerts.json");
    fs::read_to_string(path).unwrap().lines().filter(|l| !l.is_empty()).map(str::to_owned).collect()
}
fn append(path: &Path, lines: &[String]) {
    let mut file = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    for line in lines {
        file.write_all(line.as_bytes()).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.sync_all().unwrap();
}
struct Setup {
    _dir: tempfile::TempDir,
    source: PathBuf,
    state: PathBuf,
}
fn setup() -> Setup {
    let dir = private_dir();
    let source = dir.path().join("alerts.json");
    let state = dir.path().join("shadow-manager-test");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    Setup { source, state, _dir: dir }
}
fn options(s: &Setup) -> LiveOptions {
    LiveOptions {
        source: s.source.clone(),
        review: None,
        publication: Default::default(),
        state: s.state.clone(),
        start: Start::Beginning,
        hot_seconds: 21_600,
        headroom_events: DEFAULT_HEADROOM_EVENTS,
        seal_batch_records: 3,
        pressure: None,
    }
}
fn open(s: &Setup, offset: i64) -> Live<'static> {
    Live::open(options(s), &SITE, SITE.collector_id(), at(offset)).unwrap()
}
fn add(total: &mut PollReport, r: PollReport) {
    total.lines += r.lines;
    total.admitted += r.admitted;
    total.duplicates += r.duplicates;
    total.routine += r.routine;
    total.rejected += r.rejected;
    total.unclassified += r.unclassified;
    total.admission_errors += r.admission_errors;
    total.gaps += r.gaps;
}
fn drain(live: &mut Live<'_>, offset: i64, polls: usize) -> PollReport {
    let mut total = PollReport::default();
    for _ in 0..polls {
        add(&mut total, live.poll(at(offset)).unwrap());
    }
    total
}
fn hot(live: &Live<'_>) -> i64 {
    live.manager().hot_usage().unwrap().0.values().sum()
}

#[test]
fn private_resource_plan_drives_runtime_health_and_bounded_ingest_after_restart() {
    use spud_proto::host_resources::{HostResourcesConfig, ProgramHostResources, ResourcePreset, ThreadMode};
    let s = setup();
    let path = s.state.join(spud_store::HOST_RESOURCES_FILENAME);
    let mut plan = HostResourcesConfig {
        program_host: ProgramHostResources {
            threads: ThreadMode::Fixed(3), memory_budget_mib: 128, cpu_cores: 1.75,
            ..ProgramHostResources::from_preset(ResourcePreset::Custom)
        },
        ..Default::default()
    };
    plan.set_sensor_budget("example-sensor".into(), Default::default()).unwrap();
    spud_store::save_host_resources(&path, &plan).unwrap();
    append(&s.source, &vec!["{}".to_owned(); 69]);
    let mut live = open(&s, 0);
    let runtime = live.build_runtime().unwrap();
    assert_eq!(runtime.metrics().num_workers(), 3);
    let first = live.poll(at(1)).unwrap();
    assert_eq!(first.lines, 64);
    live.upkeep(at(2)).unwrap();
    let bytes = fs::read(health_path(&s.state)).unwrap();
    assert!(bytes.len() < 65536);
    let health: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let host = &health["host_resources"];
    assert_eq!(host["worker_threads"], 3);
    assert_eq!(host["memory_budget_mib"], 128);
    assert_eq!(host["cpu_cores"], 1.75);
    assert_eq!(host["multi_thread"], true);
    assert_eq!(host["sqlite_cache_kib"], 256);
    assert_eq!(host["max_concurrent_ai_reviews"], 1);
    assert_eq!(host["ingest_batch_limit"], 64);
    assert!(!host.to_string().contains("example-sensor"));
    plan.program_host = ProgramHostResources::default();
    spud_store::save_host_resources(&path, &plan).unwrap();
    assert_eq!(live.health(at(3)).unwrap()["host_resources"], *host);
    live.close(at(4)).unwrap();
    let mut restarted = open(&s, 5);
    assert_eq!(restarted.build_runtime().unwrap().metrics().num_workers(), 1);
    assert_eq!(restarted.health(at(6)).unwrap()["host_resources"]["multi_thread"], false);
    assert_eq!(restarted.poll(at(7)).unwrap().lines, 5);
    restarted.close(at(8)).unwrap();
    spud_store::fs::write_private_file_atomic(&path, b"{}").unwrap();
    assert!(Live::open(options(&s), &SITE, SITE.collector_id(), at(9)).is_err());
}

#[test]
fn live_follow_reaches_the_same_decisions_as_replay() {
    // Replay the retained fixture the established way.
    let replay_dir = private_dir();
    let input = replay_dir.path().join("input");
    fs::create_dir(&input).unwrap();
    append(&input.join("alerts.json"), &fixture_lines());
    let replay =
        shadow::run(&input, &replay_dir.path().join("output"), None, SITE.collector_id(), &SITE, at(0)).unwrap();
    let created = replay.events.iter().filter(|e| e.case_created).count() as u32;
    let routine = replay.events.iter().filter(|e| e.routine_retained).count() as u32;
    let duplicate = replay.events.iter().filter(|e| e.admission == "duplicate").count() as u32;
    assert!(created > 0 && routine > 0);

    // The same lines, arriving in two pieces.
    let s = setup();
    let lines = fixture_lines();
    let (first, second) = lines.split_at(lines.len() / 2);
    append(&s.source, first);
    let mut live = open(&s, 0);
    let mut total = drain(&mut live, 0, 1);
    append(&s.source, second);
    add(&mut total, drain(&mut live, 1, 2));
    assert_eq!(total.lines as usize, lines.len());
    assert_eq!((total.admitted, total.routine, total.duplicates), (created, routine, duplicate));
    assert_eq!(total.rejected as usize, replay.rejected_lines.len());
    assert_eq!((total.unclassified, total.admission_errors, total.gaps), (0, 0, 0));
    assert_eq!(hot(&live), i64::from(created));
}

#[test]
fn a_restart_resumes_at_the_saved_position_and_admits_nothing_twice() {
    let s = setup();
    let lines = fixture_lines();
    let (first, second) = lines.split_at(4);
    append(&s.source, first);
    let mut live = open(&s, 0);
    let before = drain(&mut live, 0, 1);
    let cases = hot(&live);
    live.close(at(1)).unwrap();

    append(&s.source, second);
    let mut live = open(&s, 10);
    let after = drain(&mut live, 10, 2);
    assert_eq!((before.lines + after.lines) as usize, lines.len());
    assert_eq!(after.lines as usize, second.len());
    assert_eq!(hot(&live), cases + i64::from(after.admitted));
    // One uninterrupted run over the same alerts gives the same totals.
    let plain = setup();
    append(&plain.source, &lines);
    let expected = drain(&mut open(&plain, 0), 0, 1);
    assert_eq!(before.admitted + after.admitted, expected.admitted);
    assert_eq!(before.duplicates + after.duplicates, expected.duplicates);
    assert_eq!(before.routine + after.routine, expected.routine);
    let health = live.health(at(11)).unwrap();
    assert_eq!(health["counters"]["lines"], lines.len() as u64);
    assert_eq!(health["source"]["bytes_behind"], 0);
    assert_eq!((health["publication"].as_str(), health["execution"].as_str()), (Some("none"), Some("none")));
}

#[test]
fn a_clock_set_back_far_ends_the_loop_and_the_restart_works_on_the_corrected_clock() {
    const DAY: i64 = 86_400;
    let s = setup();
    let lines = fixture_lines();
    let (first, second) = lines.split_at(4);
    append(&s.source, first);
    // Started while the clock was a day ahead.
    let mut live = open(&s, DAY);
    let before = drain(&mut live, DAY, 1);
    // A small step back is waited out; a larger one ends the loop rather than stop its timers.
    live.poll(at(DAY - 300)).unwrap();
    assert_eq!(live.poll(at(DAY - 301)).unwrap_err().code(), "clock_set_back");
    // What the follow loop does at its end.
    live.upkeep(at(0)).unwrap();
    live.close(at(0)).unwrap();

    append(&s.source, second);
    let mut live = open(&s, 0);
    let after = drain(&mut live, 0, 2);
    assert_eq!((before.lines as usize, after.lines as usize), (first.len(), second.len()));
    live.upkeep(at(1)).unwrap();
    let health = live.health(at(1)).unwrap();
    assert_eq!(health["generated_at"].as_f64(), Some((T0 + 1) as f64));
    assert_eq!((&health["last_error"], &health["last_upkeep_error"]), (&serde_json::Value::Null, &serde_json::Value::Null));
    assert_eq!(health["source"]["bytes_behind"], 0);
}

#[test]
fn rotation_while_behind_loses_no_case() {
    let s = setup();
    let lines = fixture_lines();
    let (first, second) = lines.split_at(5);
    append(&s.source, first);
    let mut whole = open(&s, 0);
    let mut total = drain(&mut whole, 0, 1);
    // More alerts arrive, then the writer rotates and the old file is deleted before a read.
    append(&s.source, second);
    let old = s.source.with_extension("old");
    fs::rename(&s.source, &old).unwrap();
    fs::remove_file(&old).unwrap();
    append(&s.source, &[]);
    add(&mut total, drain(&mut whole, 5, 5));
    assert_eq!(total.lines as usize, lines.len());
    assert_eq!(total.gaps, 0);

    // The same alerts with no rotation give the same cases.
    let plain = setup();
    append(&plain.source, &lines);
    let mut reference = open(&plain, 0);
    let expected = drain(&mut reference, 0, 1);
    assert_eq!((total.admitted, total.routine), (expected.admitted, expected.routine));
    assert_eq!(hot(&whole), hot(&reference));
}

#[test]
fn a_store_without_room_pauses_reading_and_resumes_without_loss() {
    let s = setup();
    let lines = fixture_lines();
    append(&s.source, &lines);
    // A queue with no room left (beyond the headroom kept for the other inputs), not even in the
    // share held back for high and critical cases: nothing may be read or evaluated.
    open(&s, 0).close(at(0)).unwrap();
    let filler = i64::from(spudd::runtime::LIVE_MAX_EVENTS) - i64::from(DEFAULT_HEADROOM_EVENTS);
    let queue = spud_store::rusqlite::Connection::open(s.state.join("shadow-queue.sqlite")).unwrap();
    queue
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?1) \
             INSERT INTO events(id,body,body_digest,priority,created,updated,state) \
             SELECT 'filler-'||i,'{}','x',10,?2,?2,'pending' FROM n",
            spud_store::rusqlite::params![filler, T0 as f64],
        )
        .unwrap();
    let mut live = open(&s, 0);
    for _ in 0..3 {
        let report = live.poll(at(0)).unwrap();
        assert!(report.paused && report.lines == 0 && report.admitted == 0);
    }
    assert_eq!(hot(&live), filler);
    assert_eq!(live.health(at(1)).unwrap()["input_waiting"]["main"]["highest_level"], "unknown");
    let health = live.health(at(1)).unwrap();
    assert_eq!(health["paused_polls"], 3);
    assert_eq!(health["source"]["offset"], 0);
    assert_eq!(health["last_error"], "queue_capacity_no_events_accepted");
    live.close(at(1)).unwrap();

    // With room again, every line is read once.
    queue.execute("DELETE FROM events WHERE id LIKE 'filler-%'", []).unwrap();
    let mut live = open(&s, 2);
    let total = drain(&mut live, 2, 1);
    let plain = setup();
    append(&plain.source, &lines);
    let expected = drain(&mut open(&plain, 0), 0, 1);
    assert_eq!(total.lines as usize, lines.len());
    assert_eq!(
        (total.admitted, total.duplicates, total.routine),
        (expected.admitted, expected.duplicates, expected.routine)
    );
}

#[test]
fn finished_cases_leave_the_hot_queue_after_the_hold_and_are_kept_in_the_archive() {
    let s = setup();
    append(&s.source, &fixture_lines());
    let mut live = open(&s, 0);
    let total = drain(&mut live, 0, 1);
    let first = live.upkeep(at(1)).unwrap();
    assert_eq!((first.finished, first.archived), (total.admitted, 0));
    // Some of these alerts would page the phone. That is recorded and settled, never sent.
    assert!(first.would_notify_batches > 0);
    let states = live.manager().hot_usage().unwrap().0;
    assert_eq!(states.get("incomplete").copied(), Some(i64::from(total.admitted)));
    assert_eq!(states.get("pending"), None);
    let health = live.health(at(1)).unwrap();
    assert_eq!(health["model"], "none");
    assert_eq!(health["review"]["counts"]["incomplete"], total.admitted);
    let cases = live.manager().cases(100).unwrap();
    for c in cases.get("cases").unwrap().as_array().unwrap() {
        let case = live.manager().case(c.get("event_id").unwrap().as_str().unwrap()).unwrap();
        assert_eq!(case.result.unwrap().get("reason").unwrap().as_str(), Some("shadow_no_model"));
    }

    // Not yet past the six-hour hold: still hot.
    assert_eq!(live.upkeep(at(21_000)).unwrap().archived, 0);
    // Past the hold: moved to the archive, then sealed three at a time. Nothing is deleted.
    let later = live.upkeep(at(21_600 + 60)).unwrap();
    assert_eq!(later.archived as u32, total.admitted);
    assert_eq!(later.failed_step, None);
    let full_parts = u64::from(total.admitted) / 3;
    assert!(full_parts >= 2);
    assert_eq!((u64::from(later.sealed_parts), later.sealed_records), (full_parts, full_parts * 3));
    assert_eq!(hot(&live), 0);
    let cold = live.manager().cold_usage().unwrap();
    assert_eq!((cold.sealed_parts as u64, cold.sealed_records as u64), (full_parts, full_parts * 3));
    assert_eq!(cold.waiting_records as u64, u64::from(total.admitted) - full_parts * 3);
    assert!(fs::metadata(s.state.join("shadow-archive.sqlite")).unwrap().len() > 0);
    let health: serde_json::Value = serde_json::from_slice(&fs::read(health_path(&s.state)).unwrap()).unwrap();
    assert_eq!(health["counters"]["admitted"], u64::from(total.admitted));
    assert_eq!(health["notifications"]["sent"], 0);
    assert_eq!(fs::metadata(health_path(&s.state)).unwrap().permissions().mode() & 0o777, 0o600);

    // The same alerts again are recognised as already stored, not admitted as new cases.
    let known = (0, total.admitted + total.duplicates);
    append(&s.source, &fixture_lines());
    let again = drain(&mut live, 21_600 + 61, 1);
    assert_eq!((again.admitted, again.duplicates), known);

    // The index of sealed cases is only a cache. Emptied, it is rebuilt from the parts.
    let index = s.state.join(spudd::cold_index::INDEX_FILE);
    assert!(fs::metadata(&index).unwrap().len() > 0);
    fs::remove_file(&index).unwrap();
    for suffix in ["-wal", "-shm"] {
        let _ = fs::remove_file(s.state.join(format!("{}{suffix}", spudd::cold_index::INDEX_FILE)));
    }
    append(&s.source, &fixture_lines());
    let rebuilt = drain(&mut live, 21_600 + 62, 1);
    assert_eq!((rebuilt.admitted, rebuilt.duplicates), known);

    // An entry naming the wrong part is not believed: the part itself is asked, the index is
    // discarded and rebuilt, and the alert is still recognised as stored.
    let db = spud_store::rusqlite::Connection::open(&index).unwrap();
    let moved = db
        .execute("UPDATE sealed_ids SET part=(SELECT max(n) FROM parts) WHERE part=(SELECT min(n) FROM parts)", [])
        .unwrap();
    assert_eq!(moved, 3);
    drop(db);
    append(&s.source, &fixture_lines());
    let repaired = drain(&mut live, 21_600 + 63, 1);
    assert_eq!((repaired.admitted, repaired.duplicates, repaired.admission_errors), (known.0, known.1, 0));
}

#[test]
fn a_busy_store_is_waited_for_and_no_alert_is_lost_or_decided_twice() {
    // The reference: the same alerts with nothing in the way.
    let plain = setup();
    let lines = fixture_lines();
    append(&plain.source, &lines);
    let mut reference = open(&plain, 0);
    let expected = drain(&mut reference, 0, 1);
    assert!(expected.admitted > 1 && expected.routine > 0);

    let s = setup();
    append(&s.source, &lines);
    let mut live = open(&s, 0);
    // Another process holds the store's write lock for longer than the manager waits.
    let other = spud_store::rusqlite::Connection::open(s.state.join("shadow-queue.sqlite")).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    for _ in 0..2 {
        let waiting = live.poll(at(0)).unwrap();
        assert!(waiting.paused && !waiting.idle);
        assert_eq!((waiting.lines, waiting.admitted, waiting.admission_errors), (0, 0, 0));
    }
    assert_eq!(hot(&live), 0);
    let health = live.health(at(1)).unwrap();
    assert_eq!(health["last_error"], "database_busy");
    assert_eq!((health["store_waits"].as_u64(), health["holding_batch"].as_bool()), (Some(2), Some(true)));
    // A busy store is not a full store: it is not reported as a pause, and nothing moved.
    assert_eq!((health["paused_polls"].as_u64(), health["source"]["offset"].as_u64()), (Some(0), Some(0)));
    assert!(health["counters"].get("admission_errors").is_none());

    // The lock goes away. The held batch is finished: every line counted once, every case stored.
    other.execute_batch("ROLLBACK").unwrap();
    drop(other);
    let done = live.poll(at(2)).unwrap();
    assert!(!done.paused);
    assert_eq!(done, PollReport { ..expected });
    assert_eq!(hot(&live), hot(&reference));
    let health = live.health(at(3)).unwrap();
    assert_eq!((health["last_error"].is_null(), health["holding_batch"].as_bool()), (true, Some(false)));
    assert_eq!(health["counters"], reference.health(at(3)).unwrap()["counters"]);
    assert_eq!(health["source"]["offset"], reference.health(at(3)).unwrap()["source"]["offset"]);
    // Nothing is left to read, and reading the same alerts again finds only duplicates.
    assert!(live.poll(at(4)).unwrap().idle);
    append(&s.source, &lines);
    let again = drain(&mut live, 5, 1);
    assert_eq!((again.admitted, again.admission_errors), (0, 0));
}

#[test]
fn a_failed_poll_or_upkeep_step_is_counted_and_the_loop_goes_on() {
    let plain = setup();
    let lines = fixture_lines();
    append(&plain.source, &lines);
    let expected = drain(&mut open(&plain, 0), 0, 1);

    let s = setup();
    append(&s.source, &lines);
    let mut live = open(&s, 0);
    // Another process holds the whole store, so even reading it fails.
    let other = spud_store::rusqlite::Connection::open(s.state.join("shadow-queue.sqlite")).unwrap();
    other.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let failed = live.poll(at(0)).unwrap();
    assert!(failed.paused && failed.lines == 0);
    other.execute_batch("ROLLBACK").unwrap();
    other.execute_batch("BEGIN EXCLUSIVE").unwrap();
    // Upkeep cannot do any of its steps either. It says so and returns.
    let upkeep = live.upkeep(at(1)).unwrap();
    assert!(upkeep.failed_step.is_some());
    other.execute_batch("ROLLBACK").unwrap();
    drop(other);
    let health = live.health(at(2)).unwrap();
    assert_eq!((health["poll_failures"].as_u64(), health["poll_failures_in_a_row"].as_u64()), (Some(1), Some(1)));
    assert_eq!(health["last_error"], "database_busy");
    assert!(health["upkeep_step_failures"].as_u64() >= Some(1) && !health["last_upkeep_error"].is_null());
    assert_eq!(health["source"]["offset"], 0);

    // The store is free again: nothing was lost, and the failures are over.
    assert_eq!(live.poll(at(3)).unwrap(), expected);
    assert_eq!(live.upkeep(at(4)).unwrap().failed_step, None);
    let health = live.health(at(5)).unwrap();
    assert_eq!((health["poll_failures"].as_u64(), health["poll_failures_in_a_row"].as_u64()), (Some(1), Some(0)));
    assert!(health["last_error"].is_null() && health["last_upkeep_error"].is_null());
}

#[test]
fn the_engine_snapshot_is_never_saved_ahead_of_the_position() {
    let plain = setup();
    let lines = fixture_lines();
    append(&plain.source, &lines);
    let expected = drain(&mut open(&plain, 0), 0, 1);

    let s = setup();
    append(&s.source, &lines);
    let mut live = open(&s, 0);
    let state = |live: &Live<'_>, t: i64| live.health(at(t)).unwrap()["detection_state"].clone();
    let saves = state(&live, 0)["saves"].as_u64().unwrap();
    // The batch is held part-way: the engine has seen lines the saved position has not passed.
    let other = spud_store::rusqlite::Connection::open(s.state.join("shadow-queue.sqlite")).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(live.poll(at(0)).unwrap().paused);
    other.execute_batch("ROLLBACK").unwrap();
    drop(other);
    // Long past the save interval, upkeep still must not save: a restart would otherwise
    // restore an engine that has already seen these lines and then read them again.
    live.upkeep(at(120)).unwrap();
    let held = state(&live, 120);
    assert_eq!(held["saves"].as_u64(), Some(saves));
    assert!(held["unsaved_events"].as_u64() > Some(0));
    assert_eq!(live.health(at(120)).unwrap()["source"]["offset"], 0);

    // The process is killed here: no close, no flush. The next one starts from the saved
    // position with the engine as it was at that position, and decides every line once.
    drop(live);
    let mut live = open(&s, 121);
    let total = drain(&mut live, 121, 1);
    assert_eq!((total.lines, total.admitted, total.duplicates, total.routine, total.admission_errors),
        (expected.lines, expected.admitted, expected.duplicates, expected.routine, 0));
    // With the position saved, the snapshot follows.
    live.upkeep(at(200)).unwrap();
    let after = state(&live, 200);
    assert!(after["saves"].as_u64() > Some(0) && after["unsaved_events"].as_u64() == Some(0));
}

#[test]
fn lag_is_reported_while_a_replaced_file_is_still_being_finished() {
    let s = setup();
    append(&s.source, &fixture_lines());
    let live = open(&s, 0);
    let unread = fs::metadata(&s.source).unwrap().len();
    // The writer rotates before anything was read: the path now names a new, empty file.
    fs::rename(&s.source, s.source.with_extension("old")).unwrap();
    append(&s.source, &[]);
    let health = live.health(at(1)).unwrap();
    assert_eq!(health["source"]["bytes_behind"].as_u64(), Some(unread));
    assert_eq!(health["source"]["finishing_replaced_file"], true);
}

#[test]
fn routine_session_state_is_saved_with_the_position_and_survives_a_restart() {
    let s = setup();
    let lines = fixture_lines();
    append(&s.source, &lines);
    let mut live = open(&s, 0);
    assert_eq!(live.health(at(0)).unwrap()["session_state"]["loaded"], "none");
    let file = s.state.join(spudd::live::SESSION_STATE_FILE);
    assert!(!file.exists());
    drain(&mut live, 0, 1);
    assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert!(saved["sessions"].is_object() && saved["admin"].is_object());
    live.close(at(1)).unwrap();

    let live = open(&s, 2);
    assert_eq!(live.health(at(2)).unwrap()["session_state"]["loaded"], "loaded");
    drop(live);

    // A file this program did not write is not trusted and does not stop the manager.
    fs::write(&file, b"{\"sessions\":[]}").unwrap();
    let mut live = open(&s, 3);
    assert_eq!(live.health(at(3)).unwrap()["session_state"]["loaded"], "rejected");
    append(&s.source, &lines);
    let again = drain(&mut live, 4, 1);
    assert_eq!((again.lines as usize, again.admitted, again.admission_errors), (lines.len(), 0, 0));
    let rewritten: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert!(rewritten["sessions"].is_object() && rewritten["admin"].is_object());
    assert_eq!(live.health(at(5)).unwrap()["session_state"]["save_failures"], 0);
}

#[test]
fn live_and_offline_state_cannot_be_opened_as_each_other() {
    let s = setup();
    append(&s.source, &[]);
    open(&s, 0).close(at(1)).unwrap();
    assert_eq!(Manager::open(&s.state).err().map(|e| e.code()), Some("offline_state_name_required"));

    let wrong_name = s.state.with_file_name("manager-test");
    fs::create_dir(&wrong_name).unwrap();
    fs::set_permissions(&wrong_name, fs::Permissions::from_mode(0o700)).unwrap();
    let mut opts = options(&s);
    opts.state = wrong_name;
    assert_eq!(
        Live::open(opts, &SITE, SITE.collector_id(), at(0)).err().map(|e| e.code()),
        Some("shadow_state_name_required")
    );

    let offline = s.state.with_file_name("shadow-manager-was-offline");
    fs::create_dir(&offline).unwrap();
    fs::set_permissions(&offline, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(offline.join("OFFLINE-ONLY"), b"x").unwrap();
    let mut opts = options(&s);
    opts.state = offline;
    assert_eq!(
        Live::open(opts, &SITE, SITE.collector_id(), at(0)).err().map(|e| e.code()),
        Some("state_mode_mismatch")
    );

    let mut opts = options(&s);
    opts.hot_seconds = 60;
    assert_eq!(Live::open(opts, &SITE, SITE.collector_id(), at(0)).err().map(|e| e.code()), Some("live_hot_seconds"));
}

#[derive(Clone)]
struct RecordingTransport {
    messages: std::rc::Rc<std::cell::RefCell<Vec<spud_notify::message::OutgoingMessage>>>,
    outcomes: std::rc::Rc<std::cell::RefCell<std::collections::VecDeque<spud_notify::outbox::PublishOutcome>>>,
}
impl RecordingTransport {
    fn new(outcomes: Vec<spud_notify::outbox::PublishOutcome>) -> Self {
        Self { messages: Default::default(), outcomes: std::rc::Rc::new(std::cell::RefCell::new(outcomes.into())) }
    }
}
impl spud_notify::outbox::Transport for RecordingTransport {
    fn publish(&self, message: &spud_notify::message::OutgoingMessage) -> spud_notify::outbox::PublishOutcome {
        self.messages.borrow_mut().push(message.clone());
        self.outcomes
            .borrow_mut()
            .pop_front()
            .unwrap_or(spud_notify::outbox::PublishOutcome::Accepted { message_id: None })
    }
}

#[test]
fn live_publication_is_explicit_shadow_labelled_and_counts_acceptance() {
    let s = setup();
    append(&s.source, &fixture_lines());
    let fake = RecordingTransport::new(vec![]);
    let mut live = open(&s, 0).with_publication_transport(Box::new(fake.clone()));
    drain(&mut live, 0, 1);
    let report = live.upkeep(at(1)).unwrap();
    assert_eq!(report.would_notify_batches, 0);
    assert!(!fake.messages.borrow().is_empty());
    for message in fake.messages.borrow().iter() {
        assert!(message.title.starts_with("[shadow]"));
        assert!(!String::from_utf8_lossy(&message.body).contains("srcip"));
    }
    let health = live.health(at(1)).unwrap();
    assert_eq!(health["publication"], "shadow_notify");
    assert_eq!(health["notifications"]["sent"], fake.messages.borrow().len());
    assert_eq!(health["notifications"]["failed"], 0);
    assert_eq!(health["notifications"]["rate_limited"], 0);
}

#[test]
fn failed_publication_retries_and_unsettled_cases_stay_hot() {
    use spud_notify::outbox::PublishOutcome;
    let s = setup();
    append(&s.source, &fixture_lines());
    let fake = RecordingTransport::new(vec![
        PublishOutcome::Failed { code: "fixture_failure" },
        PublishOutcome::Failed { code: "fixture_failure" },
    ]);
    let mut live = open(&s, 0).with_publication_transport(Box::new(fake.clone()));
    drain(&mut live, 0, 1);
    live.upkeep(at(1)).unwrap();
    assert_eq!(fake.messages.borrow().len(), 1);
    live.upkeep(at(2)).unwrap();
    assert_eq!(fake.messages.borrow().len(), 1);
    // Past the hold: unsettled notifications still prevent their cases leaving hot.
    live.upkeep(at(21661)).unwrap();
    assert!(hot(&live) > 0);
    let health = live.health(at(21661)).unwrap();
    assert_eq!(health["notifications"]["failed"], 2);
    for time in (21800..22400).step_by(60) {
        live.upkeep(at(time)).unwrap();
    }
    assert_eq!(hot(&live), 0);
    assert!(fake.messages.borrow().len() >= 3);
    assert!(live.health(at(22400)).unwrap()["notifications"]["sent"].as_u64().unwrap() > 0);
}

#[test]
fn provider_rate_limit_is_counted_and_defers_retry() {
    use spud_notify::outbox::PublishOutcome;
    let s = setup();
    append(&s.source, &fixture_lines());
    let fake = RecordingTransport::new(vec![PublishOutcome::RateLimited { retry_after_secs: 120 }]);
    let mut live = open(&s, 0).with_publication_transport(Box::new(fake.clone()));
    drain(&mut live, 0, 1);
    live.upkeep(at(1)).unwrap();
    live.upkeep(at(100)).unwrap();
    assert_eq!(fake.messages.borrow().len(), 1);
    assert_eq!(live.health(at(100)).unwrap()["notifications"]["rate_limited"], 1);
    // Provider deferral survives a process restart, even though health counters reset.
    live.close(at(100)).unwrap();
    let mut live = open(&s, 100).with_publication_transport(Box::new(fake.clone()));
    live.upkeep(at(101)).unwrap();
    assert_eq!(fake.messages.borrow().len(), 1);
    live.upkeep(at(121)).unwrap();
    assert_eq!(fake.messages.borrow().len(), 2);
    assert_eq!(live.health(at(121)).unwrap()["notifications"]["sent"], 1);
}

// The model reviewer's tests are in `tests/live_review.rs`.

#[test]
fn a_health_record_written_by_the_manager_is_healthy_to_the_stall_checker() {
    // The manager writes only counters that are not zero. The checker once required one that
    // was absent and reported a healthy service as invalid.
    use spud_notify::{config::NotifyConfig, message::OutgoingMessage, outbox::{PublishOutcome, Transport}};
    use spudd::watch_health::{Config, State, check};
    struct Recorder(std::cell::RefCell<Vec<OutgoingMessage>>);
    impl Transport for Recorder {
        fn publish(&self, message: &OutgoingMessage) -> PublishOutcome {
            self.0.borrow_mut().push(message.clone());
            PublishOutcome::Accepted { message_id: None }
        }
    }
    let s = setup();
    append(&s.source, &fixture_lines());
    let feed_path = s.source.with_file_name("missing-feed");
    let site = spudd::site::SiteConfig::from_toml_str(&format!(
        "{}\n[feeds.unifi]\npath={:?}", spudd::site::testing::EXAMPLE_TOML, feed_path)).unwrap();
    let mut live = Live::open(options(&s), &site, site.collector_id(), at(0)).unwrap();
    drain(&mut live, 0, 1);
    live.upkeep(at(1)).unwrap();
    let record = fs::read(health_path(&s.state)).unwrap();
    assert_eq!(live.health(at(1)).unwrap()["feeds"]["unifi"]["state"], "waiting_for_file");
    assert!(serde_json::from_slice::<serde_json::Value>(&record).unwrap()["counters"].get("gaps").is_none());
    let config = Config {
        notify: NotifyConfig::with_topic_file("/synthetic/topic"),
        state_file: "/synthetic/watch-state".into(),
        max_age_seconds: 180,
        repeat_seconds: 21600,
        max_bytes_behind: 1 << 24,
        daily_digest_hour: None,
    };
    let sent = Recorder(Default::default());
    let mut state = State::default();
    check(&config, &mut state, Some(&record), (T0 + 30) as u64, &sent).unwrap();
    assert!(sent.0.borrow().is_empty(), "a healthy record must not raise an alert");
    // The same record, read much later, is stale and does raise one.
    check(&config, &mut state, Some(&record), (T0 + 3600) as u64, &sent).unwrap();
    assert_eq!(sent.0.borrow().len(), 1);
}

/// Rewrite the stored detection checkpoint as if a different build had written it.
fn pretend_another_build_wrote(queue: &Path) {
    let db = spud_store::rusqlite::Connection::open(queue).unwrap();
    let body: Vec<u8> = db.query_row("SELECT body FROM detection_checkpoint WHERE id=1", [], |r| r.get(0)).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    value["build"] = serde_json::Value::String("0".repeat(64));
    let value = spud_proto::Value::try_from(value).unwrap();
    let bytes = spud_proto::canonical::to_vec(&value);
    let digest = spud_proto::digest::sha256_hex(&bytes).as_str().to_owned();
    assert_eq!(db.execute("UPDATE detection_checkpoint SET body=?1,digest=?2 WHERE id=1", (bytes, digest)).unwrap(), 1);
}

#[test]
fn live_state_survives_an_upgrade_and_replay_state_still_refuses_another_build() {
    let s = setup();
    let lines = fixture_lines();
    let (first, second) = lines.split_at(5);
    append(&s.source, first);
    let mut live = open(&s, 0);
    let before = drain(&mut live, 0, 1);
    let cases = hot(&live);
    live.close(at(1)).unwrap();

    // A new build starts on the same state. It must carry on, not refuse.
    pretend_another_build_wrote(&s.state.join("shadow-queue.sqlite"));
    append(&s.source, second);
    let mut live = open(&s, 10);
    let after = drain(&mut live, 10, 2);
    assert_eq!((before.lines + after.lines) as usize, lines.len());
    assert_eq!(hot(&live), cases + i64::from(after.admitted));
    assert_eq!(live.health(at(11)).unwrap()["state_adopted_by_new_build"], 1);
    live.close(at(12)).unwrap();
    // The adoption happens once: the checkpoint now carries the running build.
    let live = open(&s, 20);
    assert_eq!(live.health(at(21)).unwrap()["state_adopted_by_new_build"], 1);
    drop(live);

    // Throwaway replay state keeps the strict rule.
    let replay = s.state.with_file_name("offline-manager-upgrade");
    fs::create_dir(&replay).unwrap();
    fs::set_permissions(&replay, fs::Permissions::from_mode(0o700)).unwrap();
    drop(Manager::open(&replay).unwrap());
    pretend_another_build_wrote(&replay.join("offline-queue.sqlite"));
    assert_eq!(Manager::open(&replay).err().map(|e| e.code()), Some("detection_checkpoint_binding"));
}

/// Rewrite the stored detection checkpoint as a build that knew seven native rules (before
/// `sg-privilege-denied-v1`) wrote it: optionally another build, the settings' per-rule lists seven
/// entries long, and the policy digest of exactly those settings. With `differ`, the rewritten
/// settings also qualify rule 0 for the model, which the running settings do not.
fn pretend_a_seven_rule_build_wrote(queue: &Path, other_build: bool, differ: bool) {
    let digest = |v: &serde_json::Value| {
        let bytes = spud_proto::canonical::to_vec(&spud_proto::Value::try_from(v.clone()).unwrap());
        spud_proto::digest::sha256_hex(&bytes).as_str().to_owned()
    };
    let db = spud_store::rusqlite::Connection::open(queue).unwrap();
    let body: Vec<u8> = db.query_row("SELECT body FROM detection_checkpoint WHERE id=1", [], |r| r.get(0)).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    // The anchor: the stored policy is the digest of the stored settings.
    assert_eq!(value["policy"].as_str().unwrap(), digest(&value["detector"]["detector"]["config"]));
    let config = &mut value["detector"]["detector"]["config"];
    for key in ["selected_versions", "qualified_model", "qualified_page"] {
        let list = config[key].as_array_mut().unwrap();
        assert!(matches!(list.len(), spud_detect::RULE_COUNT | spud_detect::LEGACY_RULE_COUNT));
        list.truncate(spud_detect::LEGACY_RULE_COUNT);
    }
    if differ {
        config["qualified_model"][0] = serde_json::Value::Bool(true);
    }
    let legacy = digest(config);
    value["policy"] = serde_json::Value::String(legacy.clone());
    value["detector"]["policy"] = serde_json::Value::String(legacy);
    if other_build {
        value["build"] = serde_json::Value::String("0".repeat(64));
        value["detector"]["build"] = serde_json::Value::String("0".repeat(64));
    }
    let bytes = spud_proto::canonical::to_vec(&spud_proto::Value::try_from(value).unwrap());
    let sha = spud_proto::digest::sha256_hex(&bytes).as_str().to_owned();
    assert_eq!(db.execute("UPDATE detection_checkpoint SET body=?1,digest=?2 WHERE id=1", (bytes, sha)).unwrap(), 1);
}

/// Adding `sg-privilege-denied-v1` made the per-rule settings lists eight long, which changes the
/// settings' digest. A live state written by the seven-rule build is adopted on upgrade with no
/// manual step, and then carries the new digest; settings that differ in anything else still
/// refuse, as before.
#[test]
fn live_state_from_a_seven_rule_build_is_adopted_and_other_settings_still_refuse() {
    let s = setup();
    let lines = fixture_lines();
    let (first, second) = lines.split_at(5);
    append(&s.source, first);
    let mut live = open(&s, 0);
    drain(&mut live, 0, 1);
    live.close(at(1)).unwrap();
    let queue = s.state.join("shadow-queue.sqlite");

    pretend_a_seven_rule_build_wrote(&queue, true, false);
    append(&s.source, second);
    let mut live = open(&s, 10);
    let after = drain(&mut live, 10, 2);
    assert_eq!(after.lines as usize, second.len());
    assert_eq!(live.health(at(11)).unwrap()["state_adopted_by_new_build"], 1);
    live.close(at(12)).unwrap();
    // The checkpoint now holds eight-entry lists and their digest; a restart adopts nothing.
    let db = spud_store::rusqlite::Connection::open(&queue).unwrap();
    let body: Vec<u8> = db.query_row("SELECT body FROM detection_checkpoint WHERE id=1", [], |r| r.get(0)).unwrap();
    drop(db);
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let config = &value["detector"]["detector"]["config"];
    assert_eq!(config["selected_versions"].as_array().unwrap().len(), spud_detect::RULE_COUNT);
    let bytes = spud_proto::canonical::to_vec(&spud_proto::Value::try_from(config.clone()).unwrap());
    assert_eq!(value["policy"].as_str().unwrap(), spud_proto::digest::sha256_hex(&bytes).as_str());
    let live = open(&s, 20);
    assert_eq!(live.health(at(21)).unwrap()["state_adopted_by_new_build"], 1);
    live.close(at(22)).unwrap();

    // A same-build checkpoint carrying a seven-rule policy digest is still refused.
    pretend_a_seven_rule_build_wrote(&queue, false, false);
    let refused_same = Live::open(options(&s), &SITE, SITE.collector_id(), at(25));
    assert_eq!(refused_same.err().map(|e| e.code()), Some("detection_checkpoint_policy"));

    // Settings a seven-rule build wrote that differ from the running ones still refuse.
    pretend_a_seven_rule_build_wrote(&queue, true, true);
    let refused = Live::open(options(&s), &SITE, SITE.collector_id(), at(30));
    assert_eq!(refused.err().map(|e| e.code()), Some("detection_checkpoint_policy"));
}

fn alert_line(n: i64, rule: &str, level: i64) -> String {
    serde_json::json!({"timestamp": T0 + n, "agent": {"id": "002", "name": "host-a.example.org"},
        "rule": {"id": rule, "level": level, "description": "Machine supplied description"}, "data": {}})
    .to_string()
}

/// With the hot queue full of ordinary cases, a high case at the head of the input is stored in the
/// share held back for high and critical ones; an ordinary case waits, and the lines behind it
/// wait in order. How long, and the highest level waiting, are in health; when room comes back
/// everything is stored once.
#[test]
fn a_high_case_uses_the_share_held_back_while_an_ordinary_case_waits_in_order() {
    let s = setup();
    append(&s.source, &[]);
    open(&s, 0).close(at(0)).unwrap();
    let queue = spud_store::rusqlite::Connection::open(s.state.join("shadow-queue.sqlite")).unwrap();
    // Ordinary cases up to the ordinary room (the queue's capacity less its high share, less the
    // headroom kept for the other inputs).
    let filler = i64::from(spudd::runtime::LIVE_MAX_EVENTS) * 9744 / 10000 - i64::from(DEFAULT_HEADROOM_EVENTS) + 10;
    queue
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?1) \
             INSERT INTO events(id,body,body_digest,priority,created,updated,state) \
             SELECT 'filler-'||i,'{}','x',10,?2,?2,'pending' FROM n",
            spud_store::rusqlite::params![filler, T0 as f64],
        )
        .unwrap();
    append(&s.source, &[alert_line(1, "100743", 12), alert_line(2, "100743", 7), alert_line(3, "100743", 13)]);
    let mut live = open(&s, 1);
    let first = live.poll(at(1)).unwrap();
    assert!(first.paused);
    assert_eq!(hot(&live), filler + 1, "the high case is stored, the medium one waits, the critical one behind it too");
    let waiting = &live.health(at(61)).unwrap()["input_waiting"]["main"];
    assert_eq!(waiting["waiting"], true, "{waiting}");
    assert_eq!(waiting["highest_level"], "medium");
    assert_eq!(waiting["seconds"], 60);
    assert_eq!(waiting["reserve_admitted"], 1);
    // Room again: both are stored, each once, and nothing waits.
    queue.execute("DELETE FROM events WHERE id LIKE 'filler-%'", []).unwrap();
    let mut total = PollReport::default();
    for k in 0..3 {
        add(&mut total, live.poll(at(100 + k)).unwrap());
    }
    assert_eq!(hot(&live), 3);
    let waiting = &live.health(at(110)).unwrap()["input_waiting"]["main"];
    assert_eq!(waiting["waiting"], false, "{waiting}");
    assert_eq!(waiting["waits_by_level"], serde_json::json!({"medium": 1}));
    assert!(waiting["longest_seconds"].as_u64().unwrap() >= 99);
    let health = live.health(at(110)).unwrap();
    assert_eq!(health["counters"]["admitted"], 3);
}
