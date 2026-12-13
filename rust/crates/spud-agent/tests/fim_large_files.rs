//! The extended file watch on what real upgrades do: large files hashed over
//! several steps within a budget, content hashed only once its writer closed
//! it, one record for a file renamed onto a path, a removal followed by a new
//! file marked as a replacement, a new hard link keeping the hash, and an
//! agent with state saved by an older build; and, with hashing made slow by a test
//! hook, a journal read to its end in every turn all the same. All roots are
//! temporary directories; the clock is injected.
#![forbid(unsafe_code)]
use spud_agent::{
    event::{MemorySink, Route},
    fim_watch::{FimPack, MAX_HASH_FILE_BYTES, PackConfig, RootKind, RootSpec},
    journal::{NativeBatch, NativeItem, NativeJournalReader, NativeRead},
    state,
    supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor},
};
use spud_proto::Value;
use std::{
    collections::BTreeMap,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::SeqCst},
    },
};

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn sha(b: &[u8]) -> String {
    spud_proto::digest::sha256_hex(b).to_string()
}
/// Deterministic content of `n` bytes, different for each `seed`.
fn body(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[3] ^ seed).collect()
}
fn root(path: &Path) -> RootSpec {
    RootSpec {
        id: "w".into(),
        group: "test",
        path: path.into(),
        kind: RootKind::Dir { max_depth: 1 },
        hash: true,
        account: false,
    }
}

struct Fx {
    _state: tempfile::TempDir,
    tree: tempfile::TempDir,
    db: spud_store::Db,
    sink: MemorySink,
    pack: FimPack,
    now: i64,
}
impl Fx {
    fn build(prepare: impl FnOnce(&Path), tune: impl FnOnce(&mut PackConfig)) -> Fx {
        let state_dir = private();
        let tree = private();
        std::fs::create_dir(tree.path().join("w")).unwrap();
        prepare(&tree.path().join("w"));
        let db = state::open_state(state_dir.path(), 0).unwrap();
        let mut cfg = PackConfig::new(&"ab".repeat(32));
        tune(&mut cfg);
        let pack = FimPack::new(cfg, vec![root(&tree.path().join("w"))]).unwrap().with_detect(true);
        Fx { _state: state_dir, tree, db, sink: MemorySink::with_capacity(100_000), pack, now: 1_000_000 }
    }
    fn w(&self, name: &str) -> std::path::PathBuf {
        self.tree.path().join("w").join(name)
    }
    fn step(&mut self) {
        let r = self.pack.step(&self.db, &mut self.sink, self.now).unwrap();
        assert!(r.events <= 32);
        self.now += 1000;
    }
    /// Step until nothing is waiting or being hashed (at most `max` steps).
    fn quiet(&mut self, max: usize) {
        for _ in 0..max {
            let r = self.pack.step(&self.db, &mut self.sink, self.now).unwrap();
            self.now += 1000;
            if r.dirty == 0 && r.hashing == 0 && !r.scanning {
                return;
            }
        }
        panic!("the watch did not settle in {max} steps");
    }
    fn docs(&self) -> Vec<Value> {
        self.sink.documents().into_iter().map(|d| d.get("data").unwrap().clone()).collect()
    }
    fn records_for(&self, name: &str, since: usize) -> Vec<Value> {
        self.docs()
            .into_iter()
            .skip(since)
            .filter(|d| d.get("path").and_then(|p| p.get("value")).and_then(Value::as_str) == Some(name))
            .collect()
    }
}
fn s<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(v, |v, k| v.get(k)).and_then(Value::as_str)
}

#[test]
fn a_15_mb_program_replaced_by_rename_is_one_modification_with_both_hashes() {
    let old = body(15_000_000, 1);
    let new = body(15_000_000, 2);
    let mut fx = Fx::build(|w| std::fs::write(w.join("program"), &old).unwrap(), |_| {});
    fx.quiet(100);
    let base = fx.records_for("program", 0);
    assert_eq!(base.len(), 1);
    assert_eq!(s(&base[0], &["new", "sha256"]), Some(sha(&old).as_str()), "a 15 MB file is hashed");
    let n = fx.sink.len();
    let hashed = state::counter(&fx.db, "fim_hashed_bytes").unwrap();
    // Written beside, then renamed onto the path, as an installer does.
    std::fs::write(fx.w("program.new"), &new).unwrap();
    std::fs::rename(fx.w("program.new"), fx.w("program")).unwrap();
    fx.quiet(100);
    assert_eq!(state::counter(&fx.db, "fim_hashed_bytes").unwrap() - hashed, 15_000_000, "read exactly once");
    let after = fx.records_for("program", n);
    assert_eq!(after.len(), 1, "one record for the path: {after:?}");
    let r = &after[0];
    assert_eq!(s(r, &["change"]), Some("replaced"));
    assert_eq!(s(r, &["old", "sha256"]), Some(sha(&old).as_str()));
    assert_eq!(s(r, &["new", "sha256"]), Some(sha(&new).as_str()));
    assert_eq!(s(r, &["new", "hash_status"]), Some("hashed"));
    assert_eq!(s(r, &["replaces", "how"]), Some("rename"));
    assert_eq!(s(r, &["replaces", "sha256"]), Some(sha(&old).as_str()));
    assert_eq!(s(r, &["settled"]), Some("closed"));
    // The manager reads it as one modification carrying both hashes.
    let changed: Vec<&str> = r.get("changed").unwrap().as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(changed.contains(&"content") && changed.contains(&"inode"), "{changed:?}");
}

#[test]
fn a_file_written_slowly_in_pieces_is_hashed_once_complete() {
    let mut fx = Fx::build(|_| {}, |_| {});
    fx.quiet(20);
    let n = fx.sink.len();
    let mut f = std::fs::File::create(fx.w("slow")).unwrap();
    let mut written = Vec::new();
    for i in 0..6u8 {
        let piece = body(100_000, i);
        f.write_all(&piece).unwrap();
        written.extend_from_slice(&piece);
        // Five simulated seconds between pieces: far past the quiet second.
        for _ in 0..5 {
            fx.step();
        }
        assert!(fx.records_for("slow", n).is_empty(), "no record while the writer has the file open");
    }
    drop(f);
    fx.quiet(20);
    let recs = fx.records_for("slow", n);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(s(&recs[0], &["change"]), Some("created"));
    assert_eq!(s(&recs[0], &["new", "sha256"]), Some(sha(&written).as_str()), "the complete file");
    assert_eq!(s(&recs[0], &["settled"]), Some("closed"));
}

#[test]
fn a_writer_that_never_closes_is_hashed_after_a_quiet_wait_and_says_so() {
    let mut fx = Fx::build(|_| {}, |_| {});
    fx.quiet(20);
    let n = fx.sink.len();
    let mut f = std::fs::File::create(fx.w("held")).unwrap();
    f.write_all(b"partial content").unwrap();
    for _ in 0..25 {
        fx.step();
    }
    assert!(fx.records_for("held", n).is_empty());
    for _ in 0..10 {
        fx.step();
    }
    let recs = fx.records_for("held", n);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(s(&recs[0], &["settled"]), Some("open"), "the record says no close was seen");
    assert_eq!(s(&recs[0], &["new", "sha256"]), Some(sha(b"partial content").as_str()));
    drop(f);
}

#[test]
fn a_file_above_the_ceiling_is_oversize_and_the_ceiling_is_256_mib() {
    assert_eq!(MAX_HASH_FILE_BYTES, 256 * 1024 * 1024);
    assert_eq!(PackConfig::new(&"ab".repeat(32)).max_file_bytes, MAX_HASH_FILE_BYTES);
    let mut fx = Fx::build(
        |w| {
            std::fs::write(w.join("at"), body(1 << 20, 3)).unwrap();
            std::fs::write(w.join("above"), body((1 << 20) + 1, 4)).unwrap();
        },
        |c| c.max_file_bytes = 1 << 20,
    );
    fx.quiet(20);
    let at = fx.records_for("at", 0);
    let above = fx.records_for("above", 0);
    assert_eq!(s(&at[0], &["new", "hash_status"]), Some("hashed"));
    assert_eq!(s(&above[0], &["new", "hash_status"]), Some("oversize"));
    assert!(above[0].get("new").unwrap().get("sha256").unwrap().is_null());
}

#[test]
fn a_file_changing_under_the_hash_is_restarted_and_finally_reported() {
    // A small share per step, so a 1 MiB file takes sixteen steps to hash.
    let tune = |c: &mut PackConfig| c.hash_bytes_per_step = 64 * 1024;
    // Changed once while it is hashed: started again, one record, the final content.
    let mut fx = Fx::build(|_| {}, tune);
    fx.quiet(20);
    let n = fx.sink.len();
    std::fs::write(fx.w("f"), body(1 << 20, 5)).unwrap();
    fx.step();
    fx.step();
    fx.step();
    assert!(fx.records_for("f", n).is_empty(), "still being hashed");
    let last = body(1 << 20, 6);
    std::fs::write(fx.w("f"), &last).unwrap();
    fx.quiet(100);
    let recs = fx.records_for("f", n);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(s(&recs[0], &["new", "sha256"]), Some(sha(&last).as_str()));

    // Changed again and again: after four reads in all it is reported unstable, without a hash.
    let mut fx = Fx::build(|_| {}, tune);
    fx.quiet(20);
    let n = fx.sink.len();
    for i in 0..12u8 {
        std::fs::write(fx.w("g"), body(1 << 20, i)).unwrap();
        fx.step();
        fx.step();
        fx.step();
        if !fx.records_for("g", n).is_empty() {
            break;
        }
    }
    let recs = fx.records_for("g", n);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(s(&recs[0], &["new", "hash_status"]), Some("unstable"));
    assert!(recs[0].get("new").unwrap().get("sha256").unwrap().is_null());

    // Without inotify (the scan alone): a file changed between steps is seen
    // changed by the read itself, started again, then reported unstable.
    let mut fx = Fx::build(|w| std::fs::write(w.join("h"), body(1 << 20, 0)).unwrap(), |c| {
        tune(c);
        c.realtime = false;
    });
    for i in 1..40u8 {
        fx.step();
        if !fx.records_for("h", 0).is_empty() {
            break;
        }
        let mut f = std::fs::OpenOptions::new().write(true).open(fx.w("h")).unwrap();
        f.write_all(&[i]).unwrap();
    }
    let recs = fx.records_for("h", 0);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(s(&recs[0], &["new", "hash_status"]), Some("unstable"));
    assert_eq!(s(&recs[0], &["settled"]), Some("scan"));
}

#[test]
fn remove_then_add_is_marked_as_a_replacement_of_the_removed_file() {
    let mut fx = Fx::build(
        |w| {
            std::fs::write(w.join("a"), b"old a").unwrap();
            std::fs::write(w.join("c"), b"old c").unwrap();
            std::fs::write(w.join("d"), b"old d").unwrap();
        },
        |_| {},
    );
    fx.quiet(20);
    // Removed, then a new file five seconds later: two true records, the second marked.
    let n = fx.sink.len();
    std::fs::remove_file(fx.w("a")).unwrap();
    fx.quiet(20);
    for _ in 0..5 {
        fx.step();
    }
    std::fs::write(fx.w("a"), b"new a").unwrap();
    fx.quiet(20);
    let recs = fx.records_for("a", n);
    assert_eq!(recs.len(), 2, "{recs:?}");
    assert_eq!(s(&recs[0], &["change"]), Some("deleted"));
    assert!(recs[0].get("replaces").unwrap().is_null());
    assert_eq!(s(&recs[1], &["change"]), Some("created"));
    assert_eq!(s(&recs[1], &["replaces", "how"]), Some("remove_then_add"));
    assert_eq!(s(&recs[1], &["replaces", "sha256"]), Some(sha(b"old a").as_str()));
    assert!(recs[1].get("replaces").unwrap().get("removed_ms").unwrap().as_i64().is_some());
    // An unrelated new file is not a replacement.
    std::fs::write(fx.w("b"), b"b").unwrap();
    fx.quiet(20);
    assert!(fx.records_for("b", n)[0].get("replaces").unwrap().is_null());
    // Removed and recreated within the quiet second: one record, still marked.
    let n = fx.sink.len();
    std::fs::remove_file(fx.w("c")).unwrap();
    std::fs::write(fx.w("c"), b"new c").unwrap();
    fx.quiet(20);
    let recs = fx.records_for("c", n);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(s(&recs[0], &["change"]), Some("replaced"));
    assert_eq!(s(&recs[0], &["replaces", "how"]), Some("remove_then_add"));
    assert_eq!(s(&recs[0], &["old", "sha256"]), Some(sha(b"old c").as_str()));
    // Past the window (60 s) a new file is a new file.
    let n = fx.sink.len();
    std::fs::remove_file(fx.w("d")).unwrap();
    fx.quiet(20);
    for _ in 0..61 {
        fx.step();
    }
    std::fs::write(fx.w("d"), b"new d").unwrap();
    fx.quiet(20);
    let recs = fx.records_for("d", n);
    assert_eq!(recs.len(), 2);
    assert!(recs[1].get("replaces").unwrap().is_null());
}

#[test]
fn a_hard_link_added_to_a_file_keeps_its_hash() {
    let mut fx = Fx::build(|w| std::fs::write(w.join("program"), b"version 1").unwrap(), |_| {});
    fx.quiet(20);
    let n = fx.sink.len();
    // A dated copy kept as a hard link of the old file.
    std::fs::hard_link(fx.w("program"), fx.w("program.2026-11-11")).unwrap();
    fx.quiet(20);
    let recs = fx.records_for("program", n);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let r = &recs[0];
    assert_eq!(s(r, &["change"]), Some("metadata"));
    let changed: Vec<&str> = r.get("changed").unwrap().as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert_eq!(changed, ["nlink"]);
    assert_eq!(s(r, &["new", "hash_status"]), Some("hashed"));
    assert_eq!(s(r, &["new", "sha256"]), Some(sha(b"version 1").as_str()));
    assert_eq!(s(r, &["old", "sha256"]), s(r, &["new", "sha256"]), "the content is unchanged");
    // The dated copy is the same file under a new name: it carries the hash too.
    let copy = fx.records_for("program.2026-11-11", n);
    assert_eq!(s(&copy[0], &["change"]), Some("created"));
    assert_eq!(s(&copy[0], &["new", "sha256"]), Some(sha(b"version 1").as_str()));
    // The new program replaces the old one: old and new hashes, one record.
    let n = fx.sink.len();
    std::fs::write(fx.w("program.new"), b"version 2").unwrap();
    std::fs::rename(fx.w("program.new"), fx.w("program")).unwrap();
    fx.quiet(20);
    let recs = fx.records_for("program", n);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(s(&recs[0], &["old", "sha256"]), Some(sha(b"version 1").as_str()));
    assert_eq!(s(&recs[0], &["new", "sha256"]), Some(sha(b"version 2").as_str()));
}

#[test]
fn an_agent_with_saved_state_from_before_the_change_starts_and_reports_the_next_change() {
    let program = body(9 * 1024 * 1024, 7);
    // The older build: 8 MiB per file, 16 MiB a minute. Its baseline has the
    // 9 MiB program without a hash (`oversize`) and the small file hashed.
    let mut old = Fx::build(
        |w| {
            std::fs::write(w.join("program"), &program).unwrap();
            std::fs::write(w.join("app.conf"), b"setting=1\n").unwrap();
        },
        |c| {
            c.max_file_bytes = 8 * 1024 * 1024;
            c.hash_bytes_per_minute = 16 * 1024 * 1024;
            c.hash_bytes_per_step = 16 * 1024 * 1024;
        },
    );
    old.quiet(20);
    assert_eq!(s(&old.records_for("program", 0)[0], &["new", "hash_status"]), Some("oversize"));
    // The upgrade: the same state database, this build's defaults.
    let pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), vec![root(&old.tree.path().join("w"))])
        .unwrap()
        .with_detect(true);
    let mut fx = Fx { pack, sink: MemorySink::with_capacity(1000), ..old };
    fx.quiet(50);
    // At start the program is hashed for the first time: kept as evidence, no alert.
    let events: Vec<_> = fx.sink.events.clone();
    let docs = fx.docs();
    assert_eq!(docs.len(), 1, "only the first hash of the program: {docs:?}");
    assert_eq!(s(&docs[0], &["change"]), Some("metadata"));
    let changed: Vec<&str> =
        docs[0].get("changed").unwrap().as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert_eq!(changed, ["hash_status"]);
    assert_eq!(s(&docs[0], &["old", "hash_status"]), Some("oversize"));
    assert_eq!(s(&docs[0], &["new", "sha256"]), Some(sha(&program).as_str()));
    assert_eq!(events[0].route(), Route::RetainOnly);
    assert_eq!(docs[0].get("initial_baseline"), Some(&Value::Bool(false)));
    // The next changes are reported as usual.
    std::fs::write(fx.w("app.conf"), b"setting=2\n").unwrap();
    let next = body(9 * 1024 * 1024, 8);
    std::fs::write(fx.w("program.new"), &next).unwrap();
    std::fs::rename(fx.w("program.new"), fx.w("program")).unwrap();
    fx.quiet(50);
    let conf = fx.records_for("app.conf", 1);
    assert_eq!(s(&conf[0], &["change"]), Some("modified"));
    assert_eq!(s(&conf[0], &["new", "sha256"]), Some(sha(b"setting=2\n").as_str()));
    let prog = fx.records_for("program", 1);
    assert_eq!(prog.len(), 1);
    assert_eq!(s(&prog[0], &["old", "sha256"]), Some(sha(&program).as_str()));
    assert_eq!(s(&prog[0], &["new", "sha256"]), Some(sha(&next).as_str()));
    assert!(fx.sink.events.iter().skip(1).all(|e| e.route() == Route::Alert));
}

/// A start does not read again a file unchanged since its saved hash (same device, inode,
/// size, modification and change time); a file changed while the agent was stopped is read
/// and reported, even with its old modification time put back; the next full scan reads
/// everything, as before.
#[test]
fn a_start_keeps_the_hash_of_an_unchanged_file_and_reads_a_changed_one() {
    let program = body(3 * 1024 * 1024, 1);
    let mut old = Fx::build(
        |w| {
            std::fs::write(w.join("program"), &program).unwrap();
            std::fs::write(w.join("a.conf"), b"a=1\n").unwrap();
            std::fs::write(w.join("b.conf"), b"b=1\n").unwrap();
        },
        |c| c.scan_interval_ms = 3_600_000,
    );
    old.quiet(50);
    let hashed = |fx: &Fx| state::counter(&fx.db, "fim_hashed_bytes").unwrap();
    let first = hashed(&old);
    assert_eq!(first, program.len() as u64 + 8);
    // Stopped. Meanwhile b.conf is rewritten (same size) and its modification time put back.
    let b = old.w("b.conf");
    let mtime = std::fs::metadata(&b).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(&b, b"b=2\n").unwrap();
    std::fs::File::options().write(true).open(&b).unwrap().set_modified(mtime).unwrap();
    let start = |old: Fx| -> Fx {
        let pack = FimPack::new(
            PackConfig { scan_interval_ms: 3_600_000, ..PackConfig::new(&"ab".repeat(32)) },
            vec![root(&old.tree.path().join("w"))],
        )
        .unwrap()
        .with_detect(true);
        Fx { pack, sink: MemorySink::with_capacity(1000), ..old }
    };
    let mut fx = start(old);
    fx.quiet(50);
    // Only b.conf was read (4 bytes); the program and a.conf kept their hashes.
    assert_eq!(hashed(&fx) - first, 4);
    assert_eq!(state::counter(&fx.db, "fim_start_hashes_kept").unwrap(), 2);
    let docs = fx.docs();
    assert_eq!(docs.len(), 1, "{docs:?}");
    assert_eq!(s(&docs[0], &["path", "value"]), Some("b.conf"));
    assert_eq!(s(&docs[0], &["change"]), Some("modified"));
    assert_eq!(s(&docs[0], &["new", "sha256"]), Some(sha(b"b=2\n").as_str()));
    // The next full scan (an hour later) reads every file again.
    let before = hashed(&fx);
    fx.now += 3_600_000;
    fx.quiet(50);
    assert_eq!(hashed(&fx) - before, program.len() as u64 + 8);
    assert_eq!(state::counter(&fx.db, "fim_start_hashes_kept").unwrap(), 2);
    assert_eq!(fx.docs().len(), 1, "nothing changed");
}

// ------------------------------------------------------------ the turn budget

/// A journal stand-in: hands out the lines it holds, one per read, after the
/// committed cursor.
struct Lines(Arc<Mutex<Vec<String>>>);
impl NativeJournalReader for Lines {
    fn read(&mut self, after: Option<&str>, _max_bytes: usize) -> Result<NativeRead, spud_agent::AgentError> {
        let next = after
            .and_then(|c| c.split(';').find_map(|p| p.strip_prefix("i=")))
            .and_then(|i| i.parse::<u64>().ok())
            .map_or(0, |i| i + 1);
        let lines = self.0.lock().unwrap();
        Ok(match lines.get(usize::try_from(next).unwrap()) {
            Some(l) => NativeRead::Record(l.clone().into_bytes()),
            None => NativeRead::Idle,
        })
    }
    fn read_batch(
        &mut self,
        after: Option<&str>,
        _max_bytes: usize,
        max_records: usize,
    ) -> Result<NativeBatch, spud_agent::AgentError> {
        let next = after
            .and_then(|c| c.split(';').find_map(|p| p.strip_prefix("i=")))
            .and_then(|i| i.parse::<usize>().ok())
            .map_or(0, |i| i + 1);
        let lines = self.0.lock().unwrap();
        let items =
            lines.iter().skip(next).take(max_records).map(|l| NativeItem::Event(l.clone().into_bytes())).collect();
        Ok(NativeBatch { items, ..Default::default() })
    }
}
fn journal_line(i: u64) -> String {
    format!(
        r#"{{"__CURSOR":"s=fake;i={i};b=1;m=1;t=1;x=1","_BOOT_ID":"boot0","__REALTIME_TIMESTAMP":"1000","_COMM":"sudo","_EXE":"/usr/bin/sudo","_UID":"0","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"line {i}"}}"#
    )
}
fn source(id: &str, kind: Kind) -> SourceConfig {
    SourceConfig {
        argv_mode: Default::default(),
        id: id.into(),
        kind,
        path: None,
        expected_uid: spud_store::fs::current_uid(),
        boot_id: String::new(),
        root: None,
        root_id: String::new(),
        interval_ms: 1000,
        message_text: Vec::new(),
        line_text: false,
        detect: false,
        extra_roots: Vec::new(),
        from_start: false,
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

/// A journal stand-in whose every read takes `ms` of the supervisor's work clock.
struct SlowLines {
    lines: Lines,
    clock: Arc<AtomicU64>,
    ms: u64,
}
impl NativeJournalReader for SlowLines {
    fn read(&mut self, after: Option<&str>, max_bytes: usize) -> Result<NativeRead, spud_agent::AgentError> {
        self.clock.fetch_add(self.ms, SeqCst);
        self.lines.read(after, max_bytes)
    }
    fn read_batch(
        &mut self,
        after: Option<&str>,
        max_bytes: usize,
        max_records: usize,
    ) -> Result<NativeBatch, spud_agent::AgentError> {
        self.clock.fetch_add(self.ms, SeqCst);
        self.lines.read_batch(after, max_bytes, max_records)
    }
}
/// The line number of a journal source's committed cursor.
fn journal_at(sv: &Supervisor, stream: &str) -> Option<u64> {
    let cursor: Option<String> =
        sv.db().query_row("SELECT cursor FROM journal_state WHERE stream=?1", [stream], |r| r.get(0)).ok();
    cursor?.split(';').find_map(|p| p.strip_prefix("i="))?.parse().ok()
}
/// The fairness turn a source was last served in.
fn served_turn(sv: &Supervisor, source: &str) -> i64 {
    sv.db().query_row("SELECT turn FROM endpoint_source_fair WHERE source=?1", [source], |r| r.get(0)).unwrap()
}

/// Every read of the 200 MB file's content takes longer than a whole turn's wall time
/// (the supervisor's clock moves 600 ms on each, its wall budget is 500 ms): the
/// journal is read first in every turn, and to its end, all the same.
#[test]
fn the_budget_keeps_a_200_mb_hash_from_delaying_a_journal_source() {
    let state_dir = private();
    let tree = private();
    std::fs::create_dir(tree.path().join("w")).unwrap();
    // 200 MB without using the disk (a sparse file reads as zeros).
    std::fs::File::create(tree.path().join("w/large")).unwrap().set_len(200_000_000).unwrap();
    let lines = Arc::new(Mutex::new((0..5).map(journal_line).collect::<Vec<_>>()));
    let mut readers: BTreeMap<String, Box<dyn NativeJournalReader>> = BTreeMap::new();
    readers.insert("j".into(), Box::new(Lines(Arc::clone(&lines))));
    let config = Config {
        state_dir: state_dir.path().into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources: vec![source("fx", Kind::FimExtended), source("j", Kind::NativeJournal)],
        tick_ms: 1000,
        max_records: 16,
        max_bytes: 256 * 1024,
        turn: Default::default(),
        spool: Default::default(),
        blackbox: None,
        keep_local: Vec::new(),
        config_sha256: "03".repeat(32),
        uplink: None,
    };
    let clock = Arc::new(AtomicU64::new(0));
    let reads = Arc::new(AtomicU64::new(0));
    let slow = {
        let (clock, reads) = (Arc::clone(&clock), Arc::clone(&reads));
        Box::new(move |_bytes: u64| {
            reads.fetch_add(1, SeqCst);
            clock.fetch_add(600, SeqCst);
        })
    };
    let pack = FimPack::new(PackConfig::new(&"02".repeat(32)), vec![root(&tree.path().join("w"))])
        .unwrap()
        .with_hash_hook(slow);
    let mut sv = Supervisor::open(config, 10_000_000, readers).unwrap().with_fim_pack("fx", pack).unwrap();
    let work = Arc::clone(&clock);
    sv.set_work_clock(Box::new(move || work.load(SeqCst)));
    let rows = |sv: &Supervisor, source: &str| -> i64 {
        sv.db().query_row("SELECT count(*) FROM spool WHERE source=?1", [source], |r| r.get(0)).unwrap()
    };
    let hashed = |sv: &Supervisor| state::counter(sv.db(), "fim_hashed_bytes").unwrap();
    let large_done = |sv: &Supervisor| -> bool {
        let mut st = sv.db().prepare("SELECT body FROM spool WHERE source='fim'").unwrap();
        st.query_map([], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
            .any(|b| String::from_utf8_lossy(&b.unwrap()).contains("\"value\":\"large\""))
    };
    let mut now = 10_000_000;
    let mut turns = 0;
    let mut journal_written = 5u64;
    while !large_done(&sv) {
        // A new journal line before every turn (an idle journal is polled less
        // often by design; this one is never idle).
        lines.lock().unwrap().push(journal_line(journal_written));
        journal_written += 1;
        let before = hashed(&sv);
        let fx_before = served_turn(&sv, "fx");
        let t = sv.tick(now, &Cancellation::default()).unwrap();
        turns += 1;
        // The hash is slow and still goes on: the file watch is served every turn,
        // after the journal.
        assert!(served_turn(&sv, "fx") > fx_before, "turn {turns}: the file watch was served");
        assert!(served_turn(&sv, "fx") > served_turn(&sv, "j"), "turn {turns}: the journal first");
        assert_eq!(t.attempted, 2, "turn {turns}");
        // Every turn: the journal is read to its end, and the file watch hashed
        // at most its share of a step.
        assert_eq!(rows(&sv, "journal") as u64, journal_written, "turn {turns}");
        assert!(hashed(&sv) - before <= 2 * 1024 * 1024, "turn {turns} hashed {}", hashed(&sv) - before);
        now += 1000;
        assert!(turns < 1000, "the large file was never finished");
    }
    // 200 MB at 2 MiB a turn and 64 MiB a minute: about three minutes of turns.
    assert!(turns >= 96, "{turns}");
    assert!(hashed(&sv) >= 200_000_000);
    // Every read of the content was slow: far more turns' worth of wall time than ran.
    assert!(reads.load(SeqCst) >= turns as u64 / 2, "{} slow reads", reads.load(SeqCst));
}

/// A journal whose every read takes longer than the turn's wall time, with more always
/// waiting, next to a second journal and a file watch. The second journal still gets
/// its first slice and is read to its end in every turn (the wall time never stops a
/// first slice), and the file watch, which the slow journal leaves no time for, is
/// never skipped two turns running (a source not reached is served in the next turn
/// whatever is left of it).
#[test]
fn a_slow_source_never_costs_another_its_turn() {
    let state_dir = private();
    let tree = private();
    std::fs::create_dir(tree.path().join("w")).unwrap();
    std::fs::write(tree.path().join("w/a"), b"a").unwrap();
    let clock = Arc::new(AtomicU64::new(0));
    let slow = Arc::new(Mutex::new((0..100_000).map(journal_line).collect::<Vec<_>>()));
    let quick = Arc::new(Mutex::new((0..5).map(journal_line).collect::<Vec<_>>()));
    let mut readers: BTreeMap<String, Box<dyn NativeJournalReader>> = BTreeMap::new();
    readers.insert(
        "j1".into(),
        Box::new(SlowLines { lines: Lines(Arc::clone(&slow)), clock: Arc::clone(&clock), ms: 600 }),
    );
    readers.insert("j2".into(), Box::new(Lines(Arc::clone(&quick))));
    let config = Config {
        state_dir: state_dir.path().into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources: vec![source("fx", Kind::FimExtended), source("j1", Kind::NativeJournal), source("j2", Kind::NativeJournal)],
        tick_ms: 1000,
        max_records: 16,
        max_bytes: 256 * 1024,
        turn: Default::default(),
        spool: Default::default(),
        blackbox: None,
        keep_local: Vec::new(),
        config_sha256: "03".repeat(32),
        uplink: None,
    };
    let pack = FimPack::new(PackConfig::new(&"02".repeat(32)), vec![root(&tree.path().join("w"))]).unwrap();
    let mut sv = Supervisor::open(config, 10_000_000, readers).unwrap().with_fim_pack("fx", pack).unwrap();
    let work = Arc::clone(&clock);
    sv.set_work_clock(Box::new(move || work.load(SeqCst)));
    let mut now = 10_000_000;
    let mut written = 5u64;
    let (mut fx_skipped, mut fx_skipped_most, mut fx_served, mut exhausted) = (0, 0, 0, 0);
    for turn in 1..=40 {
        quick.lock().unwrap().push(journal_line(written));
        written += 1;
        let fx_before = served_turn(&sv, "fx");
        let j1_before = journal_at(&sv, "j1");
        let t = sv.tick(now, &Cancellation::default()).unwrap();
        exhausted += usize::from(t.budget_exhausted);
        assert_eq!(journal_at(&sv, "j2"), Some(written - 1), "turn {turn}: the quick journal is read to its end");
        assert!(journal_at(&sv, "j1") > j1_before, "turn {turn}: the slow journal is read too");
        if served_turn(&sv, "fx") > fx_before {
            fx_served += 1;
            fx_skipped = 0;
        } else {
            fx_skipped += 1;
            fx_skipped_most = fx_skipped_most.max(fx_skipped);
        }
        now += 1000;
    }
    // The slow journal leaves no wall time in any turn: the file watch is reached only
    // because it was owed a turn, every other turn, and never skipped twice running.
    assert_eq!(exhausted, 40);
    assert_eq!(fx_skipped_most, 1);
    assert_eq!(fx_served, 20);
    assert!(state::counter(sv.db(), "turn_sources_deferred").unwrap() >= 20);
}
