//! Where a new `tail` source starts: after the last complete line already in the
//! file, with one marker event saying where (the skipped part is a recorded fact),
//! unless the source sets `from_start = true`. A source with a saved position reads
//! on from it exactly as before. Every file is a temporary synthetic one.
#![forbid(unsafe_code)]
use spud_agent::{
    collectors,
    event::{AgentEvent, Route, SinkError, Source},
    state,
    supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor},
    tail::{self, LinesConsumer, StartAt, TailSource},
};
use spud_proto::Value;
use std::{io::Write, os::unix::fs::PermissionsExt, path::Path};

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn log_file(dir: &Path, name: &str, content: &[u8]) -> std::path::PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, content).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p
}
fn append(p: &Path, b: &[u8]) {
    std::fs::OpenOptions::new().append(true).open(p).unwrap().write_all(b).unwrap();
}
fn source(id: &str, path: &Path, from_start: bool) -> SourceConfig {
    SourceConfig {
        argv_mode: Default::default(),
        id: id.into(),
        kind: Kind::Tail,
        path: Some(path.into()),
        expected_uid: spud_store::fs::current_uid(),
        boot_id: String::new(),
        root: None,
        root_id: String::new(),
        interval_ms: 1000,
        message_text: Vec::new(),
        line_text: true,
        detect: false,
        extra_roots: Vec::new(),
        from_start,
        coalesce_seconds: 0,
        box_exec: false,
        secret_watch: None,
        product_logins: Vec::new(),
        journal_reader: Default::default(),
        hash_content: false,
        delivery: Default::default(),
        watch_ports: Vec::new(),
        idle_look_ms: None,
        fanout_hosts: 0,
        fanout_ports: 0,
        record_baseline_and_closing: false,
    }
}
fn config(state: &Path, sources: Vec<SourceConfig>) -> Config {
    Config {
        state_dir: state.into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources,
        tick_ms: 1000,
        max_records: 16,
        max_bytes: 256 * 1024,
        turn: Default::default(),
        spool: Default::default(),
        blackbox: None,
        keep_local: Vec::new(),
        config_sha256: "03".repeat(32),
        uplink: None,
    }
}
/// The `data` of every spooled tail event, in admission order.
fn tail_data(s: &Supervisor) -> Vec<Value> {
    let mut st = s.db().prepare("SELECT body FROM spool WHERE source='tail' ORDER BY rowid").unwrap();
    st.query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|b| {
            let v = spud_proto::strict::parse(&b.unwrap(), &spud_proto::strict::Limits::EVENT).unwrap();
            v.get("body").unwrap().get("data").unwrap().clone()
        })
        .collect()
}
fn lines(data: &[Value]) -> Vec<String> {
    data.iter().filter_map(|d| d.get("line")?.get("value")?.as_str().map(str::to_owned)).collect()
}
fn markers(data: &[Value]) -> Vec<&Value> {
    data.iter().filter(|d| d.get("marker").is_some()).collect()
}
fn int(v: &Value, k: &str) -> i64 {
    v.get(k).and_then(Value::as_i64).unwrap()
}

#[test]
fn a_new_tail_source_starts_after_the_last_complete_line_and_says_where() {
    let state = private();
    let input = private();
    let old = b"old one\nold two\n";
    let p = log_file(input.path(), "app.log", old);
    let mut s = collectors::open_supervisor(config(state.path(), vec![source("t", &p, false)]), 1000).unwrap();
    s.tick(1000, &Cancellation::default()).unwrap();
    append(&p, b"new one\n");
    s.tick(3000, &Cancellation::default()).unwrap();
    let data = tail_data(&s);
    assert_eq!(lines(&data), vec!["new one".to_owned()], "old lines are not judged as new");
    let m = markers(&data);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].get("marker").and_then(Value::as_str), Some("started_at_end"));
    assert_eq!((int(m[0], "offset"), int(m[0], "skipped_bytes")), (old.len() as i64, old.len() as i64));
    assert_eq!(m[0].get("collector_id").and_then(Value::as_str), Some("t"));
    assert_eq!(m[0].get("content_collected"), Some(&Value::Bool(false)));
    assert_eq!(state::counter(s.db(), "tail_started_at_end").unwrap(), 1);
    assert_eq!(tail::health(s.db(), "t").unwrap().offset, (old.len() + 8) as u64);
}

#[test]
fn from_start_reads_the_old_lines_and_sends_no_marker() {
    let state = private();
    let input = private();
    let p = log_file(input.path(), "app.log", b"old one\nold two\n");
    let mut s = collectors::open_supervisor(config(state.path(), vec![source("t", &p, true)]), 1000).unwrap();
    s.tick(1000, &Cancellation::default()).unwrap();
    let data = tail_data(&s);
    assert_eq!(lines(&data), vec!["old one".to_owned(), "old two".to_owned()]);
    assert!(markers(&data).is_empty());
}

#[test]
fn a_source_with_a_saved_position_reads_on_from_it() {
    let state = private();
    let input = private();
    let p = log_file(input.path(), "app.log", b"one\n");
    // An earlier run (here: one that read from the beginning) saved a position.
    let mut s = collectors::open_supervisor(config(state.path(), vec![source("t", &p, true)]), 1000).unwrap();
    s.tick(1000, &Cancellation::default()).unwrap();
    drop(s);
    append(&p, b"two\nthree\n");
    // Restart without from_start: the saved position wins, nothing is skipped, no marker.
    let mut s = collectors::open_supervisor(config(state.path(), vec![source("t", &p, false)]), 5000).unwrap();
    s.tick(5000, &Cancellation::default()).unwrap();
    let data = tail_data(&s);
    assert_eq!(lines(&data), vec!["one".to_owned(), "two".to_owned(), "three".to_owned()]);
    assert!(markers(&data).is_empty());
}

#[test]
fn an_unfinished_last_line_is_read_once_it_is_complete() {
    let state = private();
    let input = private();
    let p = log_file(input.path(), "app.log", b"old\npart");
    let mut s = collectors::open_supervisor(config(state.path(), vec![source("t", &p, false)]), 1000).unwrap();
    s.tick(1000, &Cancellation::default()).unwrap();
    append(&p, b"ial\n");
    s.tick(3000, &Cancellation::default()).unwrap();
    let data = tail_data(&s);
    assert_eq!(lines(&data), vec!["partial".to_owned()]);
    assert_eq!(int(markers(&data)[0], "offset"), 4);
}

#[test]
fn an_empty_new_file_starts_at_zero_without_a_marker() {
    let state = private();
    let input = private();
    let p = log_file(input.path(), "app.log", b"");
    let mut s = collectors::open_supervisor(config(state.path(), vec![source("t", &p, false)]), 1000).unwrap();
    s.tick(1000, &Cancellation::default()).unwrap();
    append(&p, b"first\n");
    s.tick(3000, &Cancellation::default()).unwrap();
    let data = tail_data(&s);
    assert_eq!(lines(&data), vec!["first".to_owned()]);
    assert!(markers(&data).is_empty());
}

#[test]
fn a_rotation_after_the_start_reads_the_new_file_from_its_beginning() {
    let state = private();
    let input = private();
    let p = log_file(input.path(), "app.log", b"old\n");
    let mut s = collectors::open_supervisor(config(state.path(), vec![source("t", &p, false)]), 1000).unwrap();
    s.tick(1000, &Cancellation::default()).unwrap();
    std::fs::rename(&p, input.path().join("app.log.1")).unwrap();
    log_file(input.path(), "app.log", b"after rotation\n");
    s.tick(3000, &Cancellation::default()).unwrap();
    let data = tail_data(&s);
    assert_eq!(lines(&data), vec!["after rotation".to_owned()]);
    assert_eq!(markers(&data).len(), 1, "only the first start is a marker");
    assert_eq!(gap_rows(&s), 0, "an ordinary rotation is followed, not a gap");
}

fn gap_rows(s: &Supervisor) -> i64 {
    s.db().query_row("SELECT count(*) FROM gaps WHERE source='tail'", [], |r| r.get(0)).unwrap()
}
fn followed(s: &Supervisor) -> u64 {
    state::counter(s.db(), "tail_rotations_followed").unwrap()
}

/// Every `tail` source follows a rename or a copy-and-truncate rotation: the rest of
/// the rotated file is read, then the new file from its beginning, with no gap.
#[test]
fn a_tail_source_follows_a_rename_and_a_copytruncate_rotation_without_a_gap() {
    for metadata_only in [false, true] {
        let state = private();
        let input = private();
        let p = log_file(input.path(), "app.log", b"");
        let src = SourceConfig { line_text: !metadata_only, ..source("t", &p, true) };
        let mut s = collectors::open_supervisor(config(state.path(), vec![src]), 1000).unwrap();
        append(&p, b"one\n");
        s.tick(1000, &Cancellation::default()).unwrap();
        // Renamed, with lines written after the last read, and a new file started.
        append(&p, b"two\n");
        let renamed = input.path().join("app.log.1");
        std::fs::rename(&p, &renamed).unwrap();
        log_file(input.path(), "app.log", b"three\n");
        s.tick(3000, &Cancellation::default()).unwrap();
        // Older than the copy below: the two written within one tick of the file system's
        // clock would be a tie, which is a gap (`tail.rs`, "between").
        let older = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
        std::fs::OpenOptions::new().write(true).open(&renamed).unwrap().set_modified(older).unwrap();
        // Copied, then truncated in place, again with an unread line.
        append(&p, b"four\n");
        let copy = input.path().join("app.log-20261111");
        std::fs::copy(&p, &copy).unwrap();
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::OpenOptions::new().write(true).truncate(true).open(&p).unwrap();
        append(&p, b"five\n");
        s.tick(5000, &Cancellation::default()).unwrap();
        let data = tail_data(&s);
        if metadata_only {
            assert_eq!(data.len(), 5, "one record per line, none lost");
            assert!(lines(&data).is_empty());
        } else {
            assert_eq!(lines(&data), ["one", "two", "three", "four", "five"]);
        }
        assert_eq!(gap_rows(&s), 0);
        assert_eq!(followed(&s), 2);
        // Each new file is the next epoch, as after a gap.
        let epochs: Vec<i64> = data.iter().filter_map(|d| d.get("epoch")?.as_i64()).collect();
        assert_eq!(epochs, [0, 0, 1, 1, 2]);
    }
}

/// A rotation that really loses lines stays a gap: the rotated file is gone, or it
/// fails a safety check (another directory, writable by anyone, a different file).
#[test]
fn a_rotation_that_cannot_be_followed_is_still_a_gap() {
    enum How {
        Removed,
        WorldWritable,
        OtherDirectory,
    }
    for how in [How::Removed, How::WorldWritable, How::OtherDirectory] {
        let state = private();
        let input = private();
        let elsewhere = private();
        let p = log_file(input.path(), "app.log", b"");
        let mut s = collectors::open_supervisor(config(state.path(), vec![source("t", &p, true)]), 1000).unwrap();
        append(&p, b"one\n");
        s.tick(1000, &Cancellation::default()).unwrap();
        append(&p, b"two\n");
        let rotated = input.path().join("app.log.1");
        match how {
            How::Removed => std::fs::remove_file(&p).unwrap(),
            How::WorldWritable => {
                std::fs::rename(&p, &rotated).unwrap();
                std::fs::set_permissions(&rotated, std::fs::Permissions::from_mode(0o666)).unwrap();
            }
            How::OtherDirectory => std::fs::rename(&p, elsewhere.path().join("app.log.1")).unwrap(),
        }
        log_file(input.path(), "app.log", b"three\n");
        s.tick(3000, &Cancellation::default()).unwrap();
        assert_eq!(lines(&tail_data(&s)), ["one", "three"]);
        assert_eq!(gap_rows(&s), 1);
        assert_eq!(followed(&s), 0);
    }
}

struct Refuse;
impl spud_agent::EventSink for Refuse {
    fn admit(&mut self, _: &[AgentEvent]) -> Result<spud_agent::Admission, SinkError> {
        Err(SinkError::Full)
    }
}

#[test]
fn the_position_is_saved_only_after_the_marker_is_admitted() {
    let dir = private();
    let p = log_file(dir.path(), "app.log", b"old\n");
    let mut db = state::open_state(dir.path(), 1).unwrap();
    let src = TailSource::new("t", &p, spud_store::fs::current_uid()).unwrap();
    let mut lines_out = LinesConsumer::new(Route::Alert);
    let r = tail::poll_bounded_from(&mut db, &src, &mut lines_out, &mut Refuse, 1, 16, 1 << 20, StartAt::End).unwrap();
    assert_eq!(r.status, "admission_or_checkpoint_failed");
    let device: Option<i64> = db.query_row("SELECT device FROM tail_cursors WHERE collector_id='t'", [], |r| r.get(0)).unwrap();
    assert_eq!(device, None, "still a new source: the next poll decides again");
    append(&p, b"new\n");
    let mut sink = spud_agent::event::MemorySink::with_capacity(8);
    let r = tail::poll_bounded_from(&mut db, &src, &mut lines_out, &mut sink, 2, 16, 1 << 20, StartAt::End).unwrap();
    assert_eq!(r.status, "ok");
    // The retry starts at the end as it is now, and its marker says so.
    assert_eq!(sink.events.len(), 1);
    assert_eq!(sink.events[0].source(), Source::Tail);
    let v = sink.events[0].to_value().unwrap();
    assert_eq!(v.get("data").and_then(|d| d.get("offset")).and_then(Value::as_i64), Some(8));
    assert_eq!(tail::health(&db, "t").unwrap().offset, 8);
}

#[test]
fn from_start_is_a_tail_option_only() {
    let state = private();
    let input = private();
    let p = log_file(input.path(), "audit.log", b"");
    let good = log_file(input.path(), "good.log", b"");
    let bad = SourceConfig { kind: Kind::AuditExec, boot_id: "boot".into(), line_text: false, ..source("a", &p, true) };
    let c = config(state.path(), vec![source("good", &good, false), bad]);
    assert_eq!(collectors::check(&c).err().map(|e| e.code()), Some("source_from_start"));
    let s = collectors::open_supervisor(c, 1000).unwrap();
    assert_eq!(s.failed_sources().get("a").map(|f| f.code), Some("source_from_start"));
    let parsed: SourceConfig = toml::from_str("id='t'\nkind='tail'\npath='/var/log/app.log'\nfrom_start=true\n").unwrap();
    assert!(parsed.from_start);
    let plain: SourceConfig = toml::from_str("id='t'\nkind='tail'\npath='/var/log/app.log'\n").unwrap();
    assert!(!plain.from_start);
}
