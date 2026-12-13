//! The upgrade rehearsal while the manager writes its state.
//!
//! `spudd rehearse-upgrade` copies a running state and opens the copy with this build. On a real
//! machine it failed now and then on a first attempt and passed minutes later with nothing
//! changed. Each way the copy can meet a writer is reproduced here with a writer beside it:
//!
//! 1. A write-ahead-log store (the agent evidence store, the follow position, the two detection
//!    states) written while it is copied: the copy restarts at every commit of another
//!    connection, and a store larger than one copy step being written every few milliseconds
//!    never finished before the copy's time limit (`backup_busy`).
//! 2. The queue (with the ledgers and the archive) locked by a long write: one wait of 500 ms
//!    and the whole rehearsal failed (`backup_busy`).
//! 3. A sealed evidence part that expires between the copy of the evidence store and the copy
//!    of its file (`backup_evidence_part_missing`).
//! 4. A member file set aside between the check that it exists and its copy.
//! 5. Files that may change or vanish at any time (the health record, the announcement note,
//!    the brief files, the day log, temporary files, a new sealed part, the review tables in the
//!    queue): none of them may fail it. The manager runs for real beside the rehearsal here.
//!
//! 1 and 2 failed before the fix with the old build; 3 and 4 are placed exactly with the copy's
//! pause point for tests ([`spudd::live_backup::set_race_hook`]). The hook is process-wide, so
//! every test here holds one lock.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
use spud_proto::{Value, types::Timestamp};
use spudd::{
    follow::Start,
    gateway_listen,
    live::{DEFAULT_HEADROOM_EVENTS, Live, LiveOptions},
    live_backup::set_race_hook,
    rehearse::rehearse_upgrade,
    site::SiteConfig,
};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
static SITE: std::sync::LazyLock<SiteConfig> = std::sync::LazyLock::new(spudd::site::testing::site);
const T0: i64 = 1_800_000_400;
const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const DAY: i64 = 86_400;

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}

fn mkdir(path: &Path, bits: u32) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
    path.to_path_buf()
}

fn alerts(from: u32, n: u32) -> String {
    (from..from + n)
        .map(|i| {
            format!(
                "{{\"timestamp\": {}, \"agent\": {{\"id\": \"999\", \"name\": \"lab-client-01\"}}, \"rule\": {{\"id\": \"900000\", \"level\": 10, \"description\": \"authentication_failures\", \"groups\": []}}, \"decoder\": {{\"name\": \"shadow-fixture\"}}, \"full_log\": \"Simulated authentication failure number {i}.\", \"location\": \"fixture\"}}\n",
                T0 + 600 + i64::from(i)
            )
        })
        .collect()
}

fn append(path: &Path, text: &str) {
    let mut file = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    file.write_all(text.as_bytes()).unwrap();
    file.sync_all().unwrap();
}

struct Setup {
    dir: tempfile::TempDir,
    source: PathBuf,
    state: PathBuf,
}

impl Setup {
    fn new() -> Self {
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let source = dir.path().join("alerts.json");
        let state = mkdir(&dir.path().join("shadow-manager-test"), 0o700);
        append(&source, &alerts(0, 8));
        Self { dir, source, state }
    }
    fn options(&self) -> LiveOptions {
        LiveOptions {
            source: self.source.clone(),
            review: None,
            publication: Default::default(),
            state: self.state.clone(),
            start: Start::Beginning,
            hot_seconds: 21_600,
            headroom_events: DEFAULT_HEADROOM_EVENTS,
            seal_batch_records: 3,
            pressure: None,
        }
    }
    fn scratch(&self, name: &str) -> PathBuf {
        mkdir(&self.dir.path().join(name), 0o700)
    }
}

/// A writer that runs until dropped.
struct Writer {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<u64>>,
}

impl Writer {
    fn start(work: impl FnMut() + Send + 'static) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let mut work = work;
        let handle = std::thread::spawn(move || {
            let mut n = 0u64;
            while !flag.load(Ordering::SeqCst) {
                work();
                n += 1;
            }
            n
        });
        Self { stop, handle: Some(handle) }
    }
    fn stop(mut self) -> u64 {
        self.stop.store(true, Ordering::SeqCst);
        self.handle.take().map(|h| h.join().unwrap()).unwrap_or(0)
    }
}

/// The last line `spudd rehearse-upgrade` prints, as the report says it.
fn last_line(report: &spudd::rehearse::RehearseReport) -> serde_json::Value {
    serde_json::to_value(report).unwrap()
}

#[test]
fn a_write_ahead_log_store_written_during_the_copy_is_copied_at_one_moment() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let s = Setup::new();
    let mut live = Live::open(s.options(), &SITE, SITE.collector_id(), at(0)).unwrap();
    live.poll(at(1)).unwrap();
    live.close(at(2)).unwrap();
    // The follow store stands for the large agent evidence store: grown past many copy steps,
    // then committed to every millisecond or so by another connection, as the manager does.
    let path = s.state.join("follow.sqlite");
    let conn = spud_store::rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("CREATE TABLE race_pad(x BLOB)").unwrap();
    // About 6.5 MiB, twenty-six copy steps (the follow store's own bound is 8 MiB).
    for _ in 0..26 {
        conn.execute("INSERT INTO race_pad VALUES(randomblob(262144))", []).unwrap();
    }
    drop(conn);
    let writer = Writer::start(move || {
        let conn = spud_store::rusqlite::Connection::open(&path).unwrap();
        conn.busy_timeout(Duration::from_secs(3)).unwrap();
        for _ in 0..200 {
            conn.execute("INSERT INTO race_pad VALUES(randomblob(64))", []).unwrap();
        }
    });
    let report = rehearse_upgrade(&s.state, &SITE, &s.scratch("scratch"), 3, T0 + 10);
    let commits = writer.stop();
    assert!(commits > 0);
    let line = last_line(&report);
    assert_eq!(report.status, "ok", "{line}");
    // One moment of the store, at the first attempt: the writer never made the copy start again.
    assert_eq!(line["attempts"], 1, "{line}");
}

#[test]
fn a_long_write_on_the_queue_is_waited_out_and_the_rehearsal_says_how_many_attempts() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let s = Setup::new();
    let mut live = Live::open(s.options(), &SITE, SITE.collector_id(), at(0)).unwrap();
    live.poll(at(1)).unwrap();
    live.close(at(2)).unwrap();
    // A write that holds the queue for three seconds (a long upkeep step), longer than one
    // attempt waits to get in (two seconds), starts first.
    let queue = s.state.join("shadow-queue.sqlite");
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let conn = spud_store::rusqlite::Connection::open(&queue).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
        locked_tx.send(()).unwrap();
        std::thread::sleep(Duration::from_secs(3));
        conn.execute_batch("ROLLBACK").unwrap();
    });
    locked_rx.recv().unwrap();
    let started = Instant::now();
    let report = rehearse_upgrade(&s.state, &SITE, &s.scratch("scratch"), 3, T0 + 10);
    holder.join().unwrap();
    let line = last_line(&report);
    assert_eq!(report.status, "ok", "{line}");
    assert!(line["attempts"].as_u64().unwrap() > 1, "{line}");
    assert!(started.elapsed() >= Duration::from_secs(1));
    // A passing run says what every abandoned attempt met, in order.
    let failed = line["failed_attempts"].as_array().unwrap();
    assert_eq!(failed.len() as u64, line["attempts"].as_u64().unwrap() - 1, "{line}");
    for entry in failed {
        assert_eq!(entry["code"], "backup_busy", "{line}");
        assert_eq!(entry["file"], "shadow-queue.sqlite", "{line}");
        // It waited its whole bound to get in, and never held anything.
        assert!(entry["wait_ms"].as_u64().unwrap() >= 1900, "{line}");
        assert!(entry.get("hold_ms").is_none(), "{line}");
    }
    // Held for longer than every attempt together: it gives up and names the file.
    let queue = s.state.join("shadow-queue.sqlite");
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let conn = spud_store::rusqlite::Connection::open(&queue).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
        locked_tx.send(()).unwrap();
        done_rx.recv().unwrap();
        conn.execute_batch("ROLLBACK").unwrap();
    });
    locked_rx.recv().unwrap();
    let report = rehearse_upgrade(&s.state, &SITE, &s.scratch("scratch2"), 3, T0 + 10);
    done_tx.send(()).unwrap();
    holder.join().unwrap();
    let line = last_line(&report);
    assert_eq!(line["status"], "failed", "{line}");
    assert_eq!(line["code"], "backup_busy", "{line}");
    assert_eq!(line["file"], "shadow-queue.sqlite", "{line}");
    assert_eq!(line["attempts"], spudd::rehearse::BACKUP_ATTEMPTS, "{line}");
    // A failing run too: every attempt, the last one being the one that gave up.
    let failed = line["failed_attempts"].as_array().unwrap();
    assert_eq!(failed.len(), spudd::rehearse::BACKUP_ATTEMPTS as usize, "{line}");
    assert!(failed.iter().all(|e| e["code"] == "backup_busy" && e["file"] == "shadow-queue.sqlite"), "{line}");
}

#[test]
fn a_large_store_copied_slowly_with_nothing_contending_passes_on_the_first_attempt() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let s = Setup::new();
    let mut live = Live::open(s.options(), &SITE, SITE.collector_id(), at(0)).unwrap();
    live.poll(at(1)).unwrap();
    live.close(at(2)).unwrap();
    // The follow store stands for the large agent evidence store: about 6.5 MiB, seven copy steps.
    let path = s.state.join("follow.sqlite");
    let conn = spud_store::rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("CREATE TABLE slow_pad(x BLOB)").unwrap();
    for _ in 0..26 {
        conn.execute("INSERT INTO slow_pad VALUES(randomblob(262144))", []).unwrap();
    }
    drop(conn);
    // Every copy step of it is slowed, as a processor quota slows it: the whole copy takes far
    // longer than the base time allowed, with no writer anywhere.
    let base = Duration::from_millis(200);
    let slowed = Arc::new(Mutex::new(Duration::ZERO));
    let total = slowed.clone();
    set_race_hook(Some(Arc::new(move |point: &str| {
        if point == "step:follow.sqlite" {
            std::thread::sleep(Duration::from_millis(250));
            *total.lock().unwrap() += Duration::from_millis(250);
        }
    })));
    let options = spudd::live_backup::BackupOptions {
        single_base: base,
        max_hold: base,
        ..spudd::live_backup::BackupOptions::new(T0 + 10)
    };
    let report = spudd::rehearse::rehearse_upgrade_with(&s.state, &SITE, &s.scratch("scratch"), 3, &options);
    let line = last_line(&report);
    assert_eq!(report.status, "ok", "{line}");
    assert_eq!(line["attempts"], 1, "{line}");
    assert_eq!(line["failed_attempts"], serde_json::json!([]), "{line}");
    assert!(*slowed.lock().unwrap() > base * 4, "the copy was slower than the base time");
    // The same slow copy with only the base time allowed (no time for its size) is abandoned
    // as busy: what the fixed time limit did.
    let fixed = spudd::live_backup::BackupOptions { single_min_bytes_per_second: u64::MAX, ..options };
    let out = s.scratch("fixed");
    let (error, file) = spudd::live_backup::backup_live_noting(&s.state, &out, &fixed).unwrap_err();
    set_race_hook(None);
    assert_eq!(error.code(), "backup_busy");
    assert_eq!(file.as_deref(), Some("follow.sqlite"));
}

#[test]
fn a_member_set_aside_between_listing_and_copying_is_copied_as_absent_on_the_next_attempt() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let s = Setup::new();
    let mut live = Live::open(s.options(), &SITE, SITE.collector_id(), at(0)).unwrap();
    live.poll(at(1)).unwrap();
    live.close(at(2)).unwrap();
    assert!(s.state.join("detect.sqlite").exists());
    // Exactly between the check and the copy, the detection state is set aside (as the
    // manager does with a state it cannot read: a cold start).
    let state = s.state.clone();
    let once = Arc::new(AtomicBool::new(false));
    let fired = once.clone();
    set_race_hook(Some(Arc::new(move |point: &str| {
        if point == "member:detect.sqlite" && !fired.swap(true, Ordering::SeqCst) {
            fs::rename(state.join("detect.sqlite"), state.join("detect.sqlite.set-aside")).unwrap();
        }
    })));
    let report = rehearse_upgrade(&s.state, &SITE, &s.scratch("scratch"), 3, T0 + 10);
    set_race_hook(None);
    assert!(once.load(Ordering::SeqCst));
    let line = last_line(&report);
    assert_eq!(report.status, "ok", "{line}");
    assert_eq!(line["attempts"], 2, "{line}");
    // A required member that vanishes for good gives up with its name.
    let state = s.state.clone();
    set_race_hook(Some(Arc::new(move |point: &str| {
        if point == "member:follow.sqlite" {
            let _ = fs::rename(state.join("follow.sqlite"), state.join("follow.sqlite.gone"));
        }
    })));
    let report = rehearse_upgrade(&s.state, &SITE, &s.scratch("scratch2"), 3, T0 + 10);
    set_race_hook(None);
    let line = last_line(&report);
    assert_eq!(line["status"], "failed", "{line}");
    assert_eq!(line["file"], "follow.sqlite", "{line}");
    assert!(line["code"].as_str().is_some(), "{line}");
}

/// One journal record of the agent, as the gateway exports it.
fn journal(seq: i64, at_ms: i64) -> Vec<u8> {
    let message = format!("Disconnected from 192.0.2.{} port 22", seq % 200);
    let text = format!(
        r#"{{"boot_id":"boot0","claimed_fields":{{"MESSAGE":{{"bytes":{},"encoding":"utf8","sha256":"{}","truncated":false,"value":"{message}"}},"SYSLOG_IDENTIFIER":"sshd"}},"content_collected":true,"cursor":"s=t;i={seq}","endpoint_authenticated":false,"imported_claims":{{}},"native_reader_origin":true,"realtime_us":{},"selector":{{"identity":"verified","profile":"sshd","reason":"profile_match"}},"stream":"journal1","trusted_journal_fields":{{"_COMM":"sshd","_EXE":"/usr/sbin/sshd","_HOSTNAME":"host1","_PID":"{seq}","_UID":"0"}}}}"#,
        message.len(),
        spud_proto::digest::sha256_hex(message.as_bytes()).as_str(),
        at_ms * 1000,
    );
    let data = spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
    let event_id = format!("evt-{seq:064x}");
    let body = spud_proto::map_of([
        ("schema", Value::from("spudguard.agent.event.v1")),
        ("source", Value::from("journal")),
        ("route", Value::from("alert")),
        ("event_id", Value::from(event_id.as_str())),
        ("observed_ms", Value::from(at_ms)),
        ("data", data),
    ]);
    let record = spud_wire::msg::EventRecord {
        source: "journal".into(),
        boot_id: None,
        cursor: Some(event_id),
        observed_ms: at_ms,
        received_ms: at_ms,
        truncated: false,
        gap: false,
        body: Value::Object(body),
    }
    .canonical_bytes(16_384)
    .unwrap();
    gateway_listen::export_line(DEVICE, 1, seq, "journal", &record).unwrap()
}

#[test]
fn an_evidence_part_that_expires_during_the_copy_is_copied_as_expired_on_the_next_attempt() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let s = Setup::new();
    let export = mkdir(&s.dir.path().join("gateway-export"), 0o750).join("export.jsonl");
    let ack = mkdir(&s.dir.path().join("manager-ack"), 0o750).join("consumer-ack.json");
    let mut lines = Vec::new();
    for seq in 1..=30 {
        lines.extend(journal(seq, (T0 + seq) * 1000));
        lines.push(b'\n');
    }
    fs::write(&export, &lines).unwrap();
    fs::set_permissions(&export, fs::Permissions::from_mode(0o640)).unwrap();
    let site = SiteConfig::from_toml_str(&format!(
        "{}\n[feeds.agents]\npath={export:?}\nack={ack:?}\ncases=\"shadow\"\nhot_days=1\n[feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\n",
        spudd::site::testing::EXAMPLE_TOML,
    ))
    .unwrap();
    let mut live = Live::open(s.options(), &site, site.collector_id(), at(100)).unwrap();
    for n in 0..60 {
        live.poll(at(100 + n)).unwrap();
    }
    for _ in 0..40 {
        live.upkeep(at(3 * DAY)).unwrap();
    }
    live.close(at(3 * DAY)).unwrap();
    let parts_dir = s.state.join(spudd::agent_age::PARTS_DIR);
    assert!(fs::read_dir(&parts_dir).unwrap().next().is_some(), "a sealed part to copy");
    // Exactly after the evidence store was copied and before its parts are, one part expires
    // as the manager expires it: marked expiring, then its file removed.
    let state = s.state.clone();
    let once = Arc::new(AtomicBool::new(false));
    let fired = once.clone();
    set_race_hook(Some(Arc::new(move |point: &str| {
        if point == "parts" && !fired.swap(true, Ordering::SeqCst) {
            let conn = spud_store::rusqlite::Connection::open(state.join(spudd::agent_feed::EVIDENCE_DB)).unwrap();
            let (id, sha): (i64, String) = conn
                .query_row("SELECT id,sha256 FROM agent_parts WHERE phase='sealed' ORDER BY id LIMIT 1", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .unwrap();
            conn.execute("UPDATE agent_parts SET phase='expiring' WHERE id=?1", [id]).unwrap();
            fs::remove_file(state.join(spudd::agent_age::PARTS_DIR).join(spudd::agent_age::part_file_name(&sha))).unwrap();
        }
    })));
    let report = rehearse_upgrade(&s.state, &site, &s.scratch("scratch"), 3, T0 + 3 * DAY);
    set_race_hook(None);
    assert!(once.load(Ordering::SeqCst));
    let line = last_line(&report);
    assert_eq!(report.status, "ok", "{line}");
    assert_eq!(line["attempts"], 2, "{line}");
}

#[test]
fn files_that_change_or_vanish_while_the_manager_runs_beside_it_never_fail_the_rehearsal() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let s = Setup::new();
    // A short hot hold and a fast clock, so that cases finish, are archived and are sealed into
    // new parts while the rehearsal copies.
    let mut options = s.options();
    options.hot_seconds = spudd::live::MIN_HOT_SECONDS;
    let mut live = Live::open(options, &SITE, SITE.collector_id(), at(0)).unwrap();
    live.poll(at(1)).unwrap();
    // Besides the manager itself: the announcement note rewritten (as `spudd announce-change`
    // does), brief files and the day log being written, temporary files coming and going, and a
    // stray part file appearing in the sealed-part directory.
    let state = s.state.clone();
    let mut n = 0u64;
    let writer = Writer::start(move || {
        n += 1;
        let sha256 = format!("{n:064x}");
        let request = spudd::announce::Request {
            asset: "002",
            path: "/srv/example/app.conf",
            sha256: &sha256,
            valid_seconds: 1,
            reason: "rehearsal test",
        };
        // Each entry ends before the next, so the note is rewritten every time.
        let _ = spudd::announce::announce(&state, &request, T0 + 2 * i64::try_from(n).unwrap());
        let briefs = state.join("briefs");
        let _ = fs::create_dir(&briefs);
        let _ = fs::set_permissions(&briefs, fs::Permissions::from_mode(0o700));
        let _ = spud_store::fs::write_private_file_atomic(&briefs.join("2027-01-15.json"), format!("{{\"n\":{n}}}").as_bytes());
        let _ = spud_store::fs::write_private_file_atomic(&briefs.join("2027-01-15.txt"), b"text");
        let _ = spud_store::fs::write_private_file_atomic(&state.join("brief-days.json"), b"{}");
        let temp = state.join(format!(".tmp-race-{n}"));
        let _ = fs::write(&temp, b"x");
        let _ = fs::remove_file(&temp);
        std::thread::sleep(Duration::from_millis(2));
    });
    let report = std::thread::scope(|scope| {
        let state = s.state.clone();
        let scratch = s.scratch("scratch");
        let handle = scope.spawn(move || rehearse_upgrade(&state, &SITE, &scratch, 3, T0 + 10));
        let mut i = 0;
        while !handle.is_finished() {
            append(&s.source, &alerts(100 + i, 2));
            let t = 5 + 600 * i64::from(i);
            live.poll(at(t)).unwrap();
            live.upkeep(at(t)).unwrap();
            i += 1;
        }
        handle.join().unwrap()
    });
    assert!(writer.stop() > 0);
    let line = last_line(&report);
    assert_eq!(report.status, "ok", "{line}");
    assert_eq!(line["status"], "ok");
    assert!(line.get("code").is_none() && line.get("file").is_none(), "{line}");
    let sealed = live.health(at(1_000_000)).unwrap()["cold"]["sealed_records"].as_u64().unwrap_or(0);
    live.close(at(1_000_000)).unwrap();
    assert!(sealed > 0, "parts were sealed while the rehearsal copied");
}

// ------------------------------------------------------------------ the hold at live sizes

/// A site with the agent input's cases on, so the action ledger exists beside the closing one.
fn agents_site(s: &Setup) -> SiteConfig {
    let export = mkdir(&s.dir.path().join("gateway-export"), 0o750).join("export.jsonl");
    let ack = mkdir(&s.dir.path().join("manager-ack"), 0o750).join("consumer-ack.json");
    let mut lines = Vec::new();
    for seq in 1..=30 {
        lines.extend(journal(seq, (T0 + seq) * 1000));
        lines.push(b'\n');
    }
    fs::write(&export, &lines).unwrap();
    fs::set_permissions(&export, fs::Permissions::from_mode(0o640)).unwrap();
    SiteConfig::from_toml_str(&format!(
        "{}\n[feeds.agents]\npath={export:?}\nack={ack:?}\ncases=\"shadow\"\nhot_days=1\n[feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\n",
        spudd::site::testing::EXAMPLE_TOML,
    ))
    .unwrap()
}

const MIB: usize = 1024 * 1024;

/// A state with every member of the consistent read (queue, both ledgers, archive, catalog), the
/// queue grown to about 14 MiB and the archive to about 4 MiB, as on the real machine.
fn live_sized_state(s: &Setup) -> SiteConfig {
    let site = agents_site(s);
    // A short hot hold and a fast clock, so that cases finish, are archived and are sealed.
    let mut options = s.options();
    options.hot_seconds = spudd::live::MIN_HOT_SECONDS;
    let mut live = Live::open(options, &site, site.collector_id(), at(100)).unwrap();
    for n in 0..60 {
        live.poll(at(100 + n)).unwrap();
    }
    for i in 0..30 {
        append(&s.source, &alerts(100 + 2 * i, 2));
        let t = 200 + 600 * i64::from(i);
        live.poll(at(t)).unwrap();
        live.upkeep(at(t)).unwrap();
    }
    live.close(at(200 + 600 * 30)).unwrap();
    for name in [
        "shadow-queue.sqlite",
        "shadow-archive.sqlite",
        "case-closings.sqlite",
        "case-actions.sqlite",
        "archive-segments/catalog.sqlite",
    ] {
        assert!(s.state.join(name).exists(), "{name}");
    }
    for (name, mib) in [("shadow-queue.sqlite", 14), ("shadow-archive.sqlite", 4)] {
        let conn = spud_store::rusqlite::Connection::open(s.state.join(name)).unwrap();
        conn.execute_batch("CREATE TABLE load_pad(x BLOB)").unwrap();
        for _ in 0..mib * 4 {
            conn.execute("INSERT INTO load_pad VALUES(randomblob(?1))", [(MIB / 4) as i64]).unwrap();
        }
    }
    let size = |name: &str| fs::metadata(s.state.join(name)).unwrap().len();
    assert!(size("shadow-queue.sqlite") > 13 * MIB as u64);
    assert!(size("shadow-archive.sqlite") > 4 * MIB as u64);
    site
}

/// A writer standing for the manager: every 100 to 300 ms one transaction over the queue, both
/// ledgers and the archive (the ledgers' pages are rewritten unchanged), as retention and the
/// closing step commit. It waits 3 s for a lock, as the manager does, and fails (failing the
/// test) when that is not enough; it keeps the longest time one of its commits took, its own
/// syncs included.
fn manager_like_writer(state: &Path) -> (Writer, Arc<Mutex<Duration>>) {
    let longest = Arc::new(Mutex::new(Duration::ZERO));
    let seen = longest.clone();
    let state = state.to_path_buf();
    let conn = spud_store::rusqlite::Connection::open(state.join("shadow-queue.sqlite")).unwrap();
    conn.busy_timeout(Duration::from_secs(3)).unwrap();
    for (alias, name) in [("cold", "shadow-archive.sqlite"), ("closings", "case-closings.sqlite"), ("actions", "case-actions.sqlite")] {
        conn.execute(&format!("ATTACH DATABASE ?1 AS {alias}"), [state.join(name).to_str().unwrap()]).unwrap();
    }
    let conn = Mutex::new(conn);
    let mut n = 0u64;
    let writer = Writer::start(move || {
        n += 1;
        let conn = conn.lock().unwrap();
        let begun = Instant::now();
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        conn.execute("INSERT INTO main.load_pad VALUES(randomblob(512))", []).unwrap();
        conn.execute("INSERT INTO cold.load_pad VALUES(randomblob(512))", []).unwrap();
        for alias in ["closings", "actions"] {
            let version: i64 = conn.query_row(&format!("PRAGMA {alias}.user_version"), [], |r| r.get(0)).unwrap();
            conn.execute_batch(&format!("PRAGMA {alias}.user_version={version}")).unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
        let took = begun.elapsed();
        let mut longest = seen.lock().unwrap();
        *longest = (*longest).max(took);
        drop(longest);
        drop(conn);
        std::thread::sleep(Duration::from_millis(100 + (n * 73) % 201));
    });
    (writer, longest)
}

/// Ten rehearsals in a row beside the writer; each must pass at its first attempt with the hold
/// well inside the limit. Returns the longest hold, the longest wait and the writer's longest
/// commit.
fn ten_rehearsals(s: &Setup, site: &SiteConfig, label: &str) -> (u64, u64, Duration, Vec<serde_json::Value>) {
    let (writer, longest_commit) = manager_like_writer(&s.state);
    let mut lines = Vec::new();
    let (mut hold, mut wait) = (0u64, 0u64);
    for run in 0..10 {
        let report = rehearse_upgrade(&s.state, site, &s.scratch(&format!("{label}-{run}")), 2, T0 + 30_000);
        let line = last_line(&report);
        assert_eq!(report.status, "ok", "run {run}: {line}");
        assert_eq!(line["attempts"], 1, "run {run}: {line}");
        assert_eq!(line["failed_attempts"], serde_json::json!([]), "run {run}: {line}");
        let parts = line["hold_parts"].as_object().unwrap();
        for name in ["shadow-queue.sqlite", "shadow-archive.sqlite", "case-closings.sqlite", "case-actions.sqlite", "catalog.sqlite"] {
            assert!(parts.contains_key(name), "run {run}: {line}");
        }
        hold = hold.max(line["hold_ms"].as_u64().unwrap());
        wait = wait.max(line["wait_ms"].as_u64().unwrap());
        lines.push(line);
    }
    assert!(writer.stop() > 10, "the writer committed throughout");
    let commit = *longest_commit.lock().unwrap();
    (hold, wait, commit, lines)
}

#[test]
fn at_live_sizes_beside_a_committing_writer_ten_rehearsals_pass_at_the_first_attempt() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let s = Setup::new();
    let site = live_sized_state(&s);
    let (hold, wait, commit, lines) = ten_rehearsals(&s, &site, "plain");
    eprintln!("live sizes: longest hold {hold} ms, longest wait {wait} ms, longest writer commit {commit:?}");
    for line in &lines {
        eprintln!("  {} {} {} {}", line["hold_ms"], line["hold_parts"], line["wait_ms"], line["after_hold_ms"]);
    }
    // Well inside the one-second limit: the hold is page copying only. (The writer's commits
    // include its own syncs, so their length is only printed; one kept waiting past its 3 s
    // would have failed the writer.)
    assert!(hold < 500, "longest hold {hold} ms");
}

#[test]
fn a_slow_sync_and_hash_of_the_copies_neither_fails_an_attempt_nor_lengthens_the_hold() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let s = Setup::new();
    let site = live_sized_state(&s);
    // Every sync and every hash of a member's copy takes 150 ms more, as a processor quota and
    // a busy disk make them: ten members' worth is far over the limit if any were in the hold.
    let slowed = Arc::new(Mutex::new(Duration::ZERO));
    let total = slowed.clone();
    set_race_hook(Some(Arc::new(move |point: &str| {
        if point.starts_with("sync:") || point.starts_with("hash:") {
            std::thread::sleep(Duration::from_millis(150));
            *total.lock().unwrap() += Duration::from_millis(150);
        }
    })));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ten_rehearsals(&s, &site, "slowed")));
    set_race_hook(None);
    let (hold, wait, commit, lines) = result.unwrap();
    eprintln!("slowed: longest hold {hold} ms, longest wait {wait} ms, longest writer commit {commit:?}");
    for line in &lines {
        eprintln!("  {} {} {} {}", line["hold_ms"], line["hold_parts"], line["wait_ms"], line["after_hold_ms"]);
    }
    assert!(*slowed.lock().unwrap() >= Duration::from_secs(10), "every run was slowed");
    assert!(hold < 500, "longest hold {hold} ms");
    // The five consistent copies were synced after the hold: their slowness shows there.
    for line in &lines {
        assert!(line["after_hold_ms"].as_u64().unwrap() >= 5 * 150, "{line}");
    }
}

#[test]
fn a_ledger_or_the_archive_held_past_the_wait_gives_up_with_its_name_and_retries_get_in() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let s = Setup::new();
    let site = live_sized_state(&s);
    let options = spudd::live_backup::BackupOptions {
        lock_wait: Duration::from_millis(300),
        ..spudd::live_backup::BackupOptions::new(T0 + 30_000)
    };
    for name in ["case-actions.sqlite", "shadow-archive.sqlite"] {
        // Held for good: every attempt gives up, naming the file, having held nothing.
        let path = s.state.join(name);
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let conn = spud_store::rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
            locked_tx.send(()).unwrap();
            done_rx.recv().unwrap();
            conn.execute_batch("ROLLBACK").unwrap();
        });
        locked_rx.recv().unwrap();
        let report = spudd::rehearse::rehearse_upgrade_with(&s.state, &site, &s.scratch(&format!("held-{name}")), 2, &options);
        done_tx.send(()).unwrap();
        holder.join().unwrap();
        let line = last_line(&report);
        assert_eq!(line["status"], "failed", "{line}");
        assert_eq!(line["code"], "backup_busy", "{line}");
        assert_eq!(line["file"], name, "{line}");
        assert_eq!(line["attempts"], spudd::rehearse::BACKUP_ATTEMPTS, "{line}");
        let failed = line["failed_attempts"].as_array().unwrap();
        assert!(failed.iter().all(|e| e["code"] == "backup_busy" && e["file"] == name), "{line}");
        assert!(failed.iter().all(|e| e["wait_ms"].as_u64().unwrap() >= 250 && e.get("hold_ms").is_none()), "{line}");

        // Held for a second: the first attempts give up, a later one gets in.
        let path = s.state.join(name);
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let conn = spud_store::rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
            locked_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_secs(1));
            conn.execute_batch("ROLLBACK").unwrap();
        });
        locked_rx.recv().unwrap();
        let report = spudd::rehearse::rehearse_upgrade_with(&s.state, &site, &s.scratch(&format!("brief-{name}")), 2, &options);
        holder.join().unwrap();
        let line = last_line(&report);
        assert_eq!(report.status, "ok", "{line}");
        assert!(line["attempts"].as_u64().unwrap() > 1, "{line}");
        let failed = line["failed_attempts"].as_array().unwrap();
        assert!(failed.iter().all(|e| e["code"] == "backup_busy" && e["file"] == name), "{line}");
    }
}

#[test]
fn a_backup_that_stops_says_where_and_a_hold_past_its_limit_is_tried_again() {
    use spudd::live_backup::{BackupOptions, PHASE_ENTRY, PHASE_HOLD, PHASE_SINGLE_COPY, backup_live_attempt, verify_snapshot};
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let s = Setup::new();
    let mut live = Live::open(s.options(), &SITE, SITE.collector_id(), at(0)).unwrap();
    live.poll(at(1)).unwrap();
    live.close(at(2)).unwrap();
    // Every member copied while the read is held (no copy before it), so the hold's own limit is
    // what is tested here; the copy before the hold is tested below.
    let base = BackupOptions {
        max_hold: Duration::from_millis(200),
        hold_retry_pause: Duration::from_millis(10),
        pre_copy: false,
        ..BackupOptions::new(T0 + 10)
    };
    // The queue's copy steps while the read is held (and the follow store's, below) are slowed,
    // as a processor quota and pages read from disk slow them, for as many steps as `slow` says.
    let slow = Arc::new(Mutex::new(0u32));
    let slow_single = Arc::new(Mutex::new(0u32));
    let (left, left_single) = (slow.clone(), slow_single.clone());
    set_race_hook(Some(Arc::new(move |point: &str| {
        let counter = match point {
            "hold:shadow-queue.sqlite" => &left,
            "step:follow.sqlite" => &left_single,
            _ => return,
        };
        let mut n = counter.lock().unwrap();
        if *n > 0 {
            *n -= 1;
            std::thread::sleep(Duration::from_millis(250));
        }
    })));

    // One try only: it stops in the hold, naming the queue, its limit and the time it took.
    *slow.lock().unwrap() = 1;
    let stopped = backup_live_attempt(&s.state, &s.scratch("one"), &base).unwrap_err();
    assert_eq!(stopped.error.code(), "backup_busy");
    let detail = serde_json::to_value(stopped.detail()).unwrap();
    assert_eq!(detail["code"], "backup_busy", "{detail}");
    assert_eq!(detail["phase"], PHASE_HOLD, "{detail}");
    assert_eq!(detail["file"], "shadow-queue.sqlite", "{detail}");
    assert_eq!(detail["allowed_ms"], 200, "{detail}");
    assert!(detail["elapsed_ms"].as_u64().unwrap() >= 200, "{detail}");
    assert_eq!(detail["hold_attempts"], 1, "{detail}");

    // Two tries: the first is given up and noted, the second passes.
    *slow.lock().unwrap() = 1;
    let options = BackupOptions { hold_attempts: 2, ..base };
    let report = backup_live_attempt(&s.state, &s.scratch("two"), &options).unwrap();
    assert_eq!(report.hold_attempts, 2);
    assert_eq!(report.holds_given_up.len(), 1);
    let given_up = serde_json::to_value(&report.holds_given_up[0]).unwrap();
    assert_eq!(given_up["phase"], PHASE_HOLD, "{given_up}");
    assert_eq!(given_up["file"], "shadow-queue.sqlite", "{given_up}");
    assert!(report.hold_ms < 200, "{}", report.hold_ms);
    verify_snapshot(&report.snapshot, false).unwrap();
    // Still slow on the last try: it stops, saying how many tries it made.
    *slow.lock().unwrap() = 2;
    let stopped = backup_live_attempt(&s.state, &s.scratch("both"), &options).unwrap_err();
    assert_eq!((stopped.error.code(), stopped.at.phase, stopped.at.hold_attempts), ("backup_busy", Some(PHASE_HOLD), Some(2)));

    // A write-ahead-log store copied past its allowance: the phase says so, with the allowance.
    *slow_single.lock().unwrap() = 1;
    let fixed = BackupOptions { single_base: Duration::from_millis(100), single_min_bytes_per_second: u64::MAX, ..options };
    let stopped = backup_live_attempt(&s.state, &s.scratch("single"), &fixed).unwrap_err();
    set_race_hook(None);
    assert_eq!(stopped.error.code(), "backup_busy");
    assert_eq!(stopped.file.as_deref(), Some("follow.sqlite"));
    assert_eq!((stopped.at.phase, stopped.at.allowed_ms), (Some(PHASE_SINGLE_COPY), Some(200)));
    assert!(stopped.at.elapsed_ms.unwrap() >= 200);
    assert_eq!(stopped.at.hold_attempts, None);

    // The wait to get in, past its limit: the phase and the store in the way.
    let queue = s.state.join("shadow-queue.sqlite");
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let conn = spud_store::rusqlite::Connection::open(&queue).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
        locked_tx.send(()).unwrap();
        done_rx.recv().unwrap();
        conn.execute_batch("ROLLBACK").unwrap();
    });
    locked_rx.recv().unwrap();
    let waiting = BackupOptions { lock_wait: Duration::from_millis(100), ..options };
    let stopped = backup_live_attempt(&s.state, &s.scratch("entry"), &waiting).unwrap_err();
    done_tx.send(()).unwrap();
    holder.join().unwrap();
    let detail = serde_json::to_value(stopped.detail()).unwrap();
    assert_eq!(detail["phase"], PHASE_ENTRY, "{detail}");
    assert_eq!(detail["file"], "shadow-queue.sqlite", "{detail}");
    assert_eq!(detail["allowed_ms"], 100, "{detail}");
    assert_eq!(detail["hold_attempts"], 2, "{detail}");
    assert!(detail.get("hold_ms").is_none(), "{detail}");
}

/// The probe a test writes into the queue and the archive in one transaction, as retention and
/// sealing change them together: in a snapshot of one moment both hold the same number.
fn probes(state: &Path) -> (i64, i64) {
    let conn = spud_store::rusqlite::Connection::open_with_flags(
        state.join("shadow-queue.sqlite"),
        spud_store::rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    conn.execute(&format!("ATTACH DATABASE '{}' AS cold", state.join("shadow-archive.sqlite").display()), []).unwrap();
    let read = |sql: &str| conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    (read("SELECT n FROM main.backup_probe"), read("SELECT n FROM cold.backup_probe"))
}

/// One commit over the queue and the archive, as the manager's retention makes.
fn write_probe(state: &Path, n: i64) {
    let conn = spud_store::rusqlite::Connection::open(state.join("shadow-queue.sqlite")).unwrap();
    conn.busy_timeout(Duration::from_secs(3)).unwrap();
    conn.execute(&format!("ATTACH DATABASE '{}' AS cold", state.join("shadow-archive.sqlite").display()), []).unwrap();
    conn.execute_batch(&format!("BEGIN IMMEDIATE; UPDATE main.backup_probe SET n={n}; UPDATE cold.backup_probe SET n={n}; COMMIT;"))
        .unwrap();
}

/// The queue (14 MiB here) and the archive are copied before the read is held, in short steps; the
/// hold then only checks that nothing changed. With every copy step slowed (a slow disk, a processor
/// quota), the same copy made while the read is held runs past the limit, as it did on 2026-11-26.
#[test]
fn the_whole_queue_is_copied_before_the_hold_and_the_hold_only_checks_it() {
    use spudd::live_backup::{BackupOptions, PHASE_HOLD, backup_live_attempt, verify_snapshot};
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let s = Setup::new();
    let _site = live_sized_state(&s);
    let steps = Arc::new(AtomicU64::new(0));
    let counted = steps.clone();
    set_race_hook(Some(Arc::new(move |point: &str| {
        if point.starts_with("pre:") || point.starts_with("hold:") {
            counted.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(3));
        }
    })));
    let options = BackupOptions { max_hold: Duration::from_millis(200), ..BackupOptions::new(T0 + 30_000) };
    let result = backup_live_attempt(&s.state, &s.scratch("pre"), &options);
    let pre_steps = steps.swap(0, Ordering::SeqCst);
    let legacy = backup_live_attempt(&s.state, &s.scratch("legacy"), &BackupOptions { pre_copy: false, ..options });
    set_race_hook(None);
    let report = result.unwrap_or_else(|e| panic!("{:?}", e.detail()));
    eprintln!(
        "pre-copied: hold {} ms {:?}, before it {} ms {:?}, {pre_steps} steps",
        report.hold_ms, report.hold_parts, report.pre_copy_ms, report.pre_copy_parts
    );
    assert!(pre_steps * 3 > 200, "the copy steps alone take longer than the hold may: {pre_steps}");
    assert!(report.hold_ms < 200, "{}", report.hold_ms);
    assert_eq!(report.pre_copy_rounds, 1);
    assert!(report.copied_in_hold.is_empty(), "{:?}", report.copied_in_hold);
    assert!(report.hold_parts.values().all(|ms| *ms == 0), "{:?}", report.hold_parts);
    assert!(report.pre_copy_parts["shadow-queue.sqlite"] > 0);
    verify_snapshot(&report.snapshot, false).unwrap();
    // The same copy made only while the read is held: stopped in the hold, on the queue.
    let stopped = legacy.unwrap_err();
    assert_eq!((stopped.error.code(), stopped.at.phase), ("backup_busy", Some(PHASE_HOLD)));
    assert_eq!(stopped.file.as_deref(), Some("shadow-queue.sqlite"));
}

/// A store the manager commits to after its copy before the hold is copied again (once before the
/// hold, then in it), and a commit during a copy starts that copy again: whatever the timing, the
/// snapshot is one moment of queue and archive together, and it verifies.
#[test]
fn a_store_changed_after_its_copy_is_copied_again_and_the_snapshot_is_one_moment() {
    use spudd::live_backup::{BackupOptions, backup_live_attempt, verify_snapshot};
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let s = Setup::new();
    let _site = live_sized_state(&s);
    for name in ["shadow-queue.sqlite", "shadow-archive.sqlite"] {
        let conn = spud_store::rusqlite::Connection::open(s.state.join(name)).unwrap();
        conn.execute_batch("CREATE TABLE backup_probe(n INTEGER); INSERT INTO backup_probe VALUES(0);").unwrap();
    }
    let options = BackupOptions { max_hold: Duration::from_millis(1000), ..BackupOptions::new(T0 + 30_000) };
    // `writes` commits, one each time `point` is reached (the `nth` time first).
    let run = |name: &str, point: &'static str, nth: u64, writes: u64, from: i64| {
        let state = s.state.clone();
        let seen = Arc::new(AtomicU64::new(0));
        set_race_hook(Some(Arc::new(move |at: &str| {
            if at == point {
                let k = seen.fetch_add(1, Ordering::SeqCst) + 1;
                if k >= nth && k < nth + writes {
                    write_probe(&state, from + i64::try_from(k - nth).unwrap() + 1);
                }
            }
        })));
        let report = backup_live_attempt(&s.state, &s.scratch(name), &options);
        set_race_hook(None);
        let report = report.unwrap_or_else(|e| panic!("{:?}", e.detail()));
        verify_snapshot(&report.snapshot, false).unwrap();
        let (queue, archive) = probes(&report.snapshot);
        assert_eq!(queue, archive, "{name}: one moment of both");
        assert_eq!(queue, from + i64::try_from(writes).unwrap(), "{name}: the newest commit before the hold");
        report
    };
    // A commit after both were copied: both copied again before the hold, nothing in it.
    let report = run("once", "precopied:shadow-queue.sqlite", 1, 1, 0);
    assert_eq!(report.pre_copy_rounds, 2);
    assert!(report.copied_in_hold.is_empty(), "{:?}", report.copied_in_hold);
    // Another after the second copy too: the two are copied while the read is held.
    let report = run("twice", "precopied:shadow-queue.sqlite", 1, 2, 1);
    assert_eq!(report.pre_copy_rounds, 2);
    assert_eq!(report.copied_in_hold, ["shadow-queue.sqlite", "shadow-archive.sqlite"]);
    // A commit in the middle of the queue's copy: that copy starts again; the archive, copied
    // before it, is copied again before the hold.
    let report = run("restart", "pre:shadow-queue.sqlite", 20, 1, 3);
    assert!(report.pre_copy_restarts >= 1, "{}", report.pre_copy_restarts);
    assert_eq!(report.pre_copy_rounds, 2);
    assert!(report.copied_in_hold.is_empty(), "{:?}", report.copied_in_hold);
}
