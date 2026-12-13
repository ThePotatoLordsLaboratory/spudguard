//! Acceptance fixtures: inotify realtime FIM plus bounded reconciliation
//! for the extended persistence roots. All roots are temp directories; the
//! clock is injected, so nothing sleeps.
#![forbid(unsafe_code)]
use spud_agent::{
    event::MemorySink,
    fim_watch::{FaultAt, FimPack, PackConfig, RootKind, RootSpec, StepReport, metadata_only},
    state,
    supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor},
};
use spud_proto::Value;
use std::{
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn write(p: &Path, b: &[u8]) {
    std::fs::write(p, b).unwrap();
}
fn spec(id: &str, group: &'static str, path: &Path, kind: RootKind, hash: bool) -> RootSpec {
    RootSpec { id: id.into(), group, path: path.into(), kind, hash, account: false }
}
fn dir_root(id: &str, path: &Path, depth: u8) -> RootSpec {
    spec(id, "test", path, RootKind::Dir { max_depth: depth }, true)
}

struct Fx {
    _state: tempfile::TempDir,
    tree: tempfile::TempDir,
    db: spud_store::Db,
    sink: MemorySink,
    pack: FimPack,
    now: i64,
    /// The pack's monotonic clock (ms), moved by `step` as far as `now` moved forward since
    /// the last step; a test may move it itself.
    mono: Arc<AtomicU64>,
    last_wall: i64,
}
impl Fx {
    /// A monotonic clock that reads `mono` ([`FimPack::with_monotonic_clock`]).
    fn mono_clock(&self) -> spud_agent::fim_watch::MonoClock {
        let m = Arc::clone(&self.mono);
        Box::new(move || m.load(Ordering::SeqCst))
    }
    fn build(roots: impl FnOnce(&Path) -> Vec<RootSpec>, tune: impl FnOnce(&mut PackConfig)) -> Fx {
        let state_dir = private();
        let tree = private();
        let db = state::open_state(state_dir.path(), 0).unwrap();
        let mut cfg = PackConfig::new(&"ab".repeat(32));
        tune(&mut cfg);
        let mono = Arc::new(AtomicU64::new(0));
        let m = Arc::clone(&mono);
        let pack = FimPack::new(cfg, roots(tree.path())).unwrap().with_monotonic_clock(Box::new(move || m.load(Ordering::SeqCst)));
        Fx { _state: state_dir, tree, db, sink: MemorySink::with_capacity(200_000), pack, now: 1_000_000, mono, last_wall: 1_000_000 }
    }
    /// Move the monotonic clock as far as wall time moved forward since the last step.
    fn follow(&mut self) {
        if self.now > self.last_wall {
            self.mono.fetch_add((self.now - self.last_wall) as u64, Ordering::SeqCst);
        }
        self.last_wall = self.now;
    }
    fn step(&mut self) -> StepReport {
        self.follow();
        let r = self.pack.step(&self.db, &mut self.sink, self.now).unwrap();
        assert!(r.events <= 32, "per-step event ceiling");
        r
    }
    /// Quiet-period aware: step, then step again a debounce later; repeat.
    fn settle(&mut self, rounds: usize) {
        for _ in 0..rounds {
            self.step();
            self.now += 1100;
            self.step();
            self.now += 1100;
        }
    }
    fn docs(&self) -> Vec<Value> {
        self.sink.documents().into_iter().map(|d| d.get("data").unwrap().clone()).collect()
    }
    fn changes(&self) -> Vec<(String, String)> {
        self.docs()
            .iter()
            .map(|d| {
                (
                    d.get("change").and_then(Value::as_str).unwrap().to_owned(),
                    d.get("path").unwrap().get("value").and_then(Value::as_str).unwrap().to_owned(),
                )
            })
            .collect()
    }
    fn since(&self, n: usize) -> Vec<(String, String)> {
        self.changes().into_iter().skip(n).collect()
    }
    fn count(&self, name: &str) -> u64 {
        state::counter(&self.db, name).unwrap()
    }
    /// `fim_loss_state`: open, recovered last, re-read done.
    fn loss_state(&self) -> (Option<i64>, Option<i64>, Option<i64>) {
        self.db
            .query_row("SELECT open_ms,recovered_last_ms,reread_done_ms FROM fim_loss_state", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap()
    }
    /// `fim_watch_holes`: (root, reason).
    fn holes(&self) -> Vec<(String, String)> {
        let mut st = self.db.prepare("SELECT root_id,reason FROM fim_watch_holes ORDER BY root_id").unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
    }
}
fn has(list: &[(String, String)], change: &str, path: &str) -> bool {
    list.iter().any(|(c, p)| c == change && p == path)
}

#[test]
fn create_modify_chmod_rename_replace_delete_in_realtime() {
    let mut fx = Fx::build(
        |t| {
            std::fs::create_dir(t.join("cron.d")).unwrap();
            write(&t.join("cron.d/a"), b"TEST_SECRET one");
            vec![dir_root("cron", &t.join("cron.d"), 1)]
        },
        |_| {},
    );
    fx.settle(2);
    let base = fx.changes();
    assert!(has(&base, "baseline", "a") && has(&base, "baseline", "."), "{base:?}");
    assert_eq!(base.len(), 2);
    assert!(fx.pack.realtime_active() && fx.pack.watch_count() >= 1);
    let d = fx.tree.path().join("cron.d");
    let n = base.len();
    // Create.
    write(&d.join("b"), b"new job");
    fx.settle(1);
    assert!(has(&fx.since(n), "created", "b"), "{:?}", fx.since(n));
    // Modify in place: content change, hash changes, old/new carried.
    let n = fx.changes().len();
    write(&d.join("a"), b"TEST_SECRET two");
    fx.settle(1);
    let docs = fx.docs();
    let modified = docs.iter().skip(n).find(|v| v.get("change").and_then(Value::as_str) == Some("modified")).unwrap();
    assert!(modified.get("changed").unwrap().as_array().unwrap().iter().any(|c| c.as_str() == Some("content")));
    assert_ne!(modified.get("old").unwrap().get("sha256"), modified.get("new").unwrap().get("sha256"));
    assert_eq!(modified.get("attribution").and_then(Value::as_str), Some("none"));
    // chmod and setuid: metadata only, special_mode flagged.
    let n = fx.changes().len();
    std::fs::set_permissions(d.join("a"), std::fs::Permissions::from_mode(0o4755)).unwrap();
    fx.settle(1);
    let docs = fx.docs();
    let meta = docs.iter().skip(n).find(|v| v.get("change").and_then(Value::as_str) == Some("metadata")).unwrap();
    assert_eq!(meta.get("new").unwrap().get("special_mode"), Some(&Value::Bool(true)));
    assert_eq!(meta.get("old").unwrap().get("special_mode"), Some(&Value::Bool(false)));
    // Package-upgrade shape: write a sibling, rename it over the target. The
    // replaced target is still reported (a package manager is no suppression).
    let n = fx.changes().len();
    write(&d.join("a.dpkg-new"), b"packaged");
    std::fs::rename(d.join("a.dpkg-new"), d.join("a")).unwrap();
    fx.settle(1);
    let l = fx.since(n);
    assert!(has(&l, "replaced", "a"), "{l:?}");
    // Rename away and delete.
    let n = fx.changes().len();
    std::fs::rename(d.join("b"), d.join("c")).unwrap();
    fx.settle(1);
    let l = fx.since(n);
    assert!(has(&l, "deleted", "b") && has(&l, "created", "c"), "{l:?}");
    let n = fx.changes().len();
    std::fs::remove_file(d.join("c")).unwrap();
    fx.settle(1);
    assert!(has(&fx.since(n), "deleted", "c"));
    // Content and low-entropy hashes never leave: only sha256 of the file, no text.
    for e in &fx.sink.events {
        let raw = String::from_utf8(e.encoded().to_vec()).unwrap();
        assert!(!raw.contains("TEST_SECRET") && !raw.contains("one job"), "{raw}");
    }
    assert!(fx.count("fim_pack_events") as usize >= fx.sink.len());
    // Quiet again: a further settle emits nothing.
    let n = fx.sink.len();
    fx.settle(2);
    assert_eq!(fx.sink.len(), n);
}

#[test]
fn debounce_coalesces_a_burst_into_one_final_observation() {
    let mut fx = Fx::build(
        |t| {
            std::fs::create_dir(t.join("d")).unwrap();
            vec![dir_root("d", &t.join("d"), 1)]
        },
        |_| {},
    );
    fx.settle(2);
    let n = fx.sink.len();
    let f = fx.tree.path().join("d/f");
    for i in 0..50 {
        write(&f, format!("v{i}").as_bytes());
        fx.step(); // events are drained but the path is not yet quiet
        fx.now += 100;
    }
    assert_eq!(fx.sink.len(), n, "nothing is hashed while the path keeps changing");
    fx.settle(1);
    let l = fx.since(n);
    assert_eq!(l.iter().filter(|(_, p)| p == "f").count(), 1, "one coalesced event, not fifty: {l:?}");
}

#[test]
fn symlink_hardlink_substitution_and_path_escape_are_not_followed() {
    let mut outside_name = String::new();
    let mut fx = Fx::build(
        |t| {
            std::fs::create_dir(t.join("w")).unwrap();
            std::fs::create_dir(t.join("w/sub")).unwrap();
            write(&t.join("w/a"), b"root file");
            write(&t.join("w/sub/inner"), b"inner");
            std::fs::create_dir(t.join("outside")).unwrap();
            write(&t.join("outside/secret-outside"), b"TEST_SECRET outside");
            outside_name = "secret-outside".into();
            vec![dir_root("w", &t.join("w"), 2)]
        },
        |_| {},
    );
    fx.settle(2);
    assert!(has(&fx.changes(), "baseline", "sub/inner"));
    let t = fx.tree.path().to_path_buf();
    // A regular file replaced by a symlink to a file outside the root.
    let n = fx.changes().len();
    std::fs::remove_file(t.join("w/a")).unwrap();
    symlink(t.join("outside/secret-outside"), t.join("w/a")).unwrap();
    fx.settle(1);
    let docs = fx.docs();
    let ev = docs.iter().skip(n).find(|v| v.get("change").and_then(Value::as_str) == Some("type_changed")).unwrap();
    assert_eq!(ev.get("new").unwrap().get("kind").and_then(Value::as_str), Some("symlink"));
    assert!(ev.get("new").unwrap().get("sha256").unwrap().is_null(), "the link target's content is never read");
    assert!(ev.get("new").unwrap().get("link_sha256").unwrap().as_str().is_some());
    // A subdirectory swapped for a symlink to an outside directory: not descended.
    let n = fx.changes().len();
    std::fs::remove_dir_all(t.join("w/sub")).unwrap();
    symlink(t.join("outside"), t.join("w/sub")).unwrap();
    fx.settle(2);
    let l = fx.since(n);
    assert!(has(&l, "deleted", "sub/inner"), "{l:?}");
    assert!(!l.iter().any(|(_, p)| p.contains(&outside_name)), "nothing outside the root is observed: {l:?}");
    // Reconciliation scans do not descend the link either.
    fx.db.execute("UPDATE fim_roots SET last_scan_ms=NULL", []).unwrap();
    fx.settle(3);
    assert!(!fx.changes().iter().any(|(_, p)| p.contains(&outside_name)));
    // Hardlink substitution: a new name for the same inode is visible as a link-count change.
    write(&t.join("w/orig"), b"payload");
    fx.settle(1);
    let n = fx.changes().len();
    std::fs::hard_link(t.join("w/orig"), t.join("w/alias")).unwrap();
    fx.settle(2);
    let docs = fx.docs();
    let l = fx.since(n);
    assert!(has(&l, "created", "alias"), "{l:?}");
    let alias = docs
        .iter()
        .skip(n)
        .find(|v| v.get("path").unwrap().get("value").and_then(Value::as_str) == Some("alias"))
        .unwrap();
    // A new name for a file already hashed in this root discloses nothing new:
    // it carries that same hash.
    assert_eq!(
        alias.get("new").unwrap().get("sha256").and_then(Value::as_str),
        Some(spud_proto::digest::sha256_hex(b"payload").as_str())
    );
    // The original name is looked at again for its link count (the kernel
    // reports the new link only on the new name).
    let orig = docs
        .iter()
        .skip(n)
        .find(|v| v.get("path").unwrap().get("value").and_then(Value::as_str) == Some("orig"))
        .expect("a record for the original name");
    assert!(orig.get("changed").unwrap().as_array().unwrap().iter().any(|c| c.as_str() == Some("nlink")));
    // A hard link to a file whose content is never hashed (a key) exports no
    // digest under an innocuous name.
    write(&t.join("w/server.key"), b"TEST_SECRET key");
    fx.settle(1);
    let n = fx.changes().len();
    std::fs::hard_link(t.join("w/server.key"), t.join("w/innocuous")).unwrap();
    fx.settle(1);
    let docs = fx.docs();
    let link = docs
        .iter()
        .skip(n)
        .find(|v| v.get("path").unwrap().get("value").and_then(Value::as_str) == Some("innocuous"))
        .unwrap();
    assert!(link.get("new").unwrap().get("sha256").is_none_or(|v| v == &Value::Null), "hardlinks to unhashed files export no digest");
}

#[test]
fn oversize_unstable_and_metadata_only_files() {
    let mut fx = Fx::build(
        |t| {
            std::fs::create_dir(t.join("k")).unwrap();
            write(&t.join("k/big"), &vec![7u8; 4096]);
            write(&t.join("k/shadow"), b"root:$6$TEST_SECRET:19000::::::");
            write(&t.join("k/id_ed25519"), b"-----BEGIN OPENSSH PRIVATE KEY----- TEST_SECRET");
            write(&t.join("k/authorized_keys"), b"ssh-ed25519 AAAA test");
            vec![dir_root("k", &t.join("k"), 1)]
        },
        |c| c.max_file_bytes = 2048,
    );
    fx.settle(2);
    let docs = fx.docs();
    let status = |name: &str| {
        let d =
            docs.iter().find(|v| v.get("path").unwrap().get("value").and_then(Value::as_str) == Some(name)).unwrap();
        (
            d.get("new").unwrap().get("hash_status").and_then(Value::as_str).unwrap().to_owned(),
            d.get("new").unwrap().get("sha256").unwrap().as_str().map(str::to_owned),
        )
    };
    assert_eq!(status("big"), ("oversize".into(), None));
    assert_eq!(status("shadow"), ("metadata_only".into(), None));
    assert_eq!(status("id_ed25519"), ("metadata_only".into(), None));
    let (st, sha) = status("authorized_keys");
    assert_eq!(st, "hashed");
    assert_eq!(sha.unwrap(), spud_proto::digest::sha256_hex(b"ssh-ed25519 AAAA test").as_str());
    assert!(metadata_only(b"shadow") && !metadata_only(b"authorized_keys"));
    // Metadata-only content changes are visible without hashing the content.
    let n = fx.changes().len();
    write(&fx.tree.path().join("k/shadow"), b"root:$6$OTHER_TEST_SECRET:19000::::::  ");
    fx.settle(1);
    let docs = fx.docs();
    let ev = docs
        .iter()
        .skip(n)
        .find(|v| v.get("path").unwrap().get("value").and_then(Value::as_str) == Some("shadow"))
        .unwrap();
    assert_eq!(ev.get("change").and_then(Value::as_str), Some("modified"));
    assert!(ev.get("changed").unwrap().as_array().unwrap().iter().any(|c| c.as_str() == Some("content_unverified")));
    for e in &fx.sink.events {
        assert!(!String::from_utf8_lossy(e.encoded()).contains("TEST_SECRET"));
    }

    // Change during hash: a writer keeps appending while the file is read.
    let mut fx = Fx::build(
        |t| {
            std::fs::create_dir(t.join("u")).unwrap();
            vec![dir_root("u", &t.join("u"), 1)]
        },
        |_| {},
    );
    fx.settle(2);
    let target = fx.tree.path().join("u/moving");
    write(&target, &vec![1u8; 6 * 1024 * 1024]);
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let t2 = target.clone();
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(t2).unwrap();
        while !flag.load(Ordering::Relaxed) {
            let _ = f.write_all(b"x");
        }
    });
    fx.now += 1100;
    fx.step();
    fx.now += 6000; // past the old five-second cap: a file still being written is not hashed
    fx.step();
    let moving = |fx: &Fx| {
        fx.docs().into_iter().find(|v| v.get("path").unwrap().get("value").and_then(Value::as_str) == Some("moving"))
    };
    assert!(moving(&fx).is_none(), "no record while the writer has not closed the file");
    // Past the write cap: the file is read, keeps changing, is started again a
    // bounded number of times and reported unstable, without a hash.
    fx.now += 300_000;
    for _ in 0..20 {
        fx.step();
        fx.now += 1000;
        if moving(&fx).is_some() {
            break;
        }
    }
    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
    let moving = moving(&fx).expect("an event for the busy file");
    assert_eq!(moving.get("new").unwrap().get("hash_status").and_then(Value::as_str), Some("unstable"));
    assert!(moving.get("new").unwrap().get("sha256").unwrap().is_null());
    assert_eq!(moving.get("settled").and_then(Value::as_str), Some("open"));
}

#[test]
fn hash_work_is_rate_limited_per_minute_and_deferred_not_dropped() {
    let mut fx = Fx::build(
        |t| {
            std::fs::create_dir(t.join("h")).unwrap();
            for i in 0..6 {
                write(&t.join(format!("h/f{i}")), &vec![i as u8; 4096]);
            }
            vec![dir_root("h", &t.join("h"), 1)]
        },
        |c| c.hash_bytes_per_minute = 10 * 1024,
    );
    let start = fx.now;
    let mut worst = 0;
    // The start scan reads the six files. A scan may not take the events' unused
    // quarter: 7,680 bytes a minute, so 24,576 bytes take about 3.2 minutes.
    while fx.now < start + 250_000 {
        fx.step();
        worst = worst.max(fx.pack.hashed_in_window(fx.now));
        fx.now += 1000;
    }
    assert!(worst <= 10 * 1024, "hashed {worst} bytes in a 60 s window");
    let hashed = fx
        .docs()
        .iter()
        .filter(|v| v.get("new").and_then(|n| n.get("hash_status")).and_then(Value::as_str) == Some("hashed"))
        .count();
    assert_eq!(hashed, 6, "all files are eventually hashed, none skipped");
    assert!(fx.count("fim_hash_deferred") > 0);
}

#[test]
fn event_flood_overflow_and_capacity_are_reported_with_bounded_memory() {
    let queue: usize = std::fs::read_to_string("/proc/sys/fs/inotify/max_queued_events")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(16384);
    let files = queue / 2 + 2000; // CREATE + CLOSE_WRITE per file exceeds the kernel queue
    let mut fx = Fx::build(
        |t| {
            std::fs::create_dir(t.join("flood")).unwrap();
            vec![dir_root("flood", &t.join("flood"), 1)]
        },
        |c| {
            c.max_entries = 512;
            c.max_dirty = 256;
            c.scan_batch = 64;
            c.max_dir_entries = 1024;
        },
    );
    fx.settle(1);
    for i in 0..files {
        write(&fx.tree.path().join(format!("flood/f{i:05}")), b"x");
    }
    let mut max_dirty = 0;
    let mut worst_events = 0;
    for _ in 0..60 {
        let r = fx.step();
        max_dirty = max_dirty.max(fx.pack.dirty_count());
        worst_events = worst_events.max(r.events);
        fx.now += 1100;
    }
    assert!(max_dirty <= 256, "dirty set is bounded: {max_dirty}");
    assert!(worst_events <= 32);
    assert!(fx.count("fim_dirty_overflow") >= 1, "dropping dirty entries is a visible loss");
    assert!(fx.count("fim_inotify_overflow") >= 1, "{files} files must overflow a {queue}-event kernel queue");
    assert!(fx.count("fim_inventory_full") >= 1 || fx.count("fim_scan_truncated") >= 1, "capacity is reported");
    let baseline: i64 = fx.db.query_row("SELECT count(*) FROM fim_baseline", [], |r| r.get(0)).unwrap();
    assert!(baseline <= 512, "inventory ceiling: {baseline}");
    assert!(state::latches(&fx.db).unwrap().iter().any(|l| l == "fim_loss"));
    let gaps: i64 = fx.db.query_row("SELECT count(*) FROM gaps WHERE source='fim'", [], |r| r.get(0)).unwrap();
    assert!(gaps >= 3);
}

#[test]
fn watch_invalidation_latches_and_reconciliation_recovers() {
    let mut fx = Fx::build(
        |t| {
            std::fs::create_dir(t.join("v")).unwrap();
            write(&t.join("v/old"), b"old");
            vec![dir_root("v", &t.join("v"), 1)]
        },
        |_| {},
    );
    fx.settle(2);
    let gen0 = fx.pack.generation();
    let n = fx.changes().len();
    let v = fx.tree.path().join("v");
    std::fs::remove_dir_all(&v).unwrap();
    std::fs::create_dir(&v).unwrap();
    write(&v.join("new"), b"new");
    fx.settle(3);
    assert!(fx.pack.generation() > gen0, "watch generation advances on invalidation");
    assert!(fx.count("fim_watch_invalidated") >= 1);
    let l = fx.since(n);
    assert!(has(&l, "deleted", "old"), "{l:?}");
    assert!(l.iter().any(|(c, p)| p == "new" && (c == "created")), "{l:?}");
    // The re-established watch sees later changes in realtime again.
    let n = fx.changes().len();
    write(&v.join("later"), b"x");
    fx.settle(1);
    assert!(has(&fx.since(n), "created", "later"));
    // An absent root is not an error and is picked up by a scheduled scan.
    let mut fx = Fx::build(|t| vec![dir_root("absent", &t.join("not-yet"), 1)], |_| {});
    fx.settle(2);
    assert!(fx.changes().is_empty());
    std::fs::create_dir(fx.tree.path().join("not-yet")).unwrap();
    write(&fx.tree.path().join("not-yet/f"), b"x");
    fx.settle(2);
    assert!(fx.changes().is_empty(), "documented: an absent root is only found by the next scheduled scan");
    fx.now += 13 * 3600 * 1000;
    fx.settle(3);
    assert!(has(&fx.changes(), "created", "f"), "{:?}", fx.changes());
}

#[test]
fn file_roots_ignore_unrelated_siblings_and_see_atomic_replacement() {
    let mut fx = Fx::build(
        |t| {
            write(&t.join("ld.so.preload"), b"");
            write(&t.join("unrelated"), b"x");
            vec![spec("ld", "loader", &t.join("ld.so.preload"), RootKind::File, true)]
        },
        |_| {},
    );
    fx.settle(2);
    assert_eq!(fx.changes(), vec![("baseline".to_owned(), "ld.so.preload".to_owned())]);
    let n = fx.changes().len();
    write(&fx.tree.path().join("unrelated"), b"changed");
    write(&fx.tree.path().join("noise"), b"changed");
    fx.settle(1);
    assert_eq!(fx.changes().len(), n, "siblings of a file root are not evidence");
    // Planting a loader preload: the empty file becomes non-empty.
    write(&fx.tree.path().join("ld.so.preload"), b"/tmp/evil.so\n");
    fx.settle(1);
    assert!(has(&fx.since(n), "modified", "ld.so.preload"));
    let n = fx.changes().len();
    write(&fx.tree.path().join("ld.so.new"), b"/tmp/other.so\n");
    std::fs::rename(fx.tree.path().join("ld.so.new"), fx.tree.path().join("ld.so.preload")).unwrap();
    fx.settle(1);
    assert!(has(&fx.since(n), "replaced", "ld.so.preload"));
    std::fs::remove_file(fx.tree.path().join("ld.so.preload")).unwrap();
    fx.settle(1);
    assert!(fx.changes().iter().any(|(c, p)| c == "deleted" && p == "ld.so.preload"));
}

#[test]
fn systemd_unit_variants_timers_dropins_and_user_units() {
    let mut fx = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("system/x.service.d")).unwrap();
            std::fs::create_dir_all(t.join("home/.config/systemd/user")).unwrap();
            write(&t.join("system/x.service"), b"[Service]\nExecStart=/bin/true\n");
            vec![dir_root("sys", &t.join("system"), 3), dir_root("usr", &t.join("home/.config/systemd/user"), 3)]
        },
        |_| {},
    );
    fx.settle(2);
    let t = fx.tree.path().to_path_buf();
    let n = fx.changes().len();
    write(&t.join("system/x.timer"), b"[Timer]\nOnBootSec=1\n");
    write(&t.join("system/x.service.d/override.conf"), b"[Service]\nExecStart=/tmp/evil\n");
    write(&t.join("home/.config/systemd/user/persist.service"), b"[Service]\nExecStart=/tmp/evil\n");
    fx.settle(2);
    let l = fx.since(n);
    assert!(has(&l, "created", "x.timer"), "{l:?}");
    assert!(has(&l, "created", "x.service.d/override.conf"), "{l:?}");
    assert!(has(&l, "created", "persist.service"), "{l:?}");
    // A symlinked unit (enablement) is recorded as a link, never followed.
    let n = fx.changes().len();
    symlink("/etc/passwd", t.join("system/evil.service")).unwrap();
    fx.settle(1);
    let docs = fx.docs();
    let ev = docs
        .iter()
        .skip(n)
        .find(|v| v.get("path").unwrap().get("value").and_then(Value::as_str) == Some("evil.service"))
        .unwrap();
    assert_eq!(ev.get("new").unwrap().get("kind").and_then(Value::as_str), Some("symlink"));
    assert!(ev.get("new").unwrap().get("sha256").unwrap().is_null());
}

fn supervisor_config(state: &Path) -> Config {
    Config {
        state_dir: state.into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources: vec![SourceConfig {
            argv_mode: Default::default(),
            id: "fx".into(),
            kind: Kind::FimExtended,
            path: None,
            expected_uid: 0,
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
        }],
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

#[test]
fn supervisor_runs_the_pack_only_when_registered_and_reports_a_missing_one() {
    let state_dir = private();
    let tree = private();
    std::fs::create_dir(tree.path().join("e")).unwrap();
    write(&tree.path().join("e/f"), b"x");
    // Default off: configured but no pack registered is a visible incomplete source.
    let mut s = Supervisor::open(supervisor_config(state_dir.path()), 0, Default::default()).unwrap();
    let t = s.tick(0, &Cancellation::default()).unwrap();
    assert!(t.incomplete);
    let status: String =
        s.db().query_row("SELECT status FROM endpoint_sources WHERE id='fx'", [], |r| r.get(0)).unwrap();
    assert_eq!(status, "fim_pack_missing");
    let unconfigured =
        FimPack::new(PackConfig::new(&"02".repeat(32)), vec![dir_root("e", &tree.path().join("e"), 1)]).unwrap();
    assert!(s.with_fim_pack("other", unconfigured).is_err());
    let pack = FimPack::new(PackConfig::new(&"02".repeat(32)), vec![dir_root("e", &tree.path().join("e"), 1)]).unwrap();
    let mut s = Supervisor::open(supervisor_config(state_dir.path()), 10_000, Default::default())
        .unwrap()
        .with_fim_pack("fx", pack)
        .unwrap();
    for n in 0..4 {
        s.tick(10_000 + n * 2000, &Cancellation::default()).unwrap();
    }
    let rows: i64 = s.db().query_row("SELECT count(*) FROM spool WHERE source='fim'", [], |r| r.get(0)).unwrap();
    assert_eq!(rows, 2, "baseline events for the directory and its file");
    assert!(state::counter(s.db(), "fim_pack_events").unwrap() >= 2);
}

/// Changed on purpose: a lost watch is an event loss.
/// Its gap is recorded at once, as before; the `fim_loss` latch now waits on the re-read,
/// and a re-read that finishes is reported as recovered instead.
#[test]
fn moved_watch_root_is_a_loss_recovered_by_the_reread() {
    let mut f = Fx::build(
        |p| {
            std::fs::create_dir(p.join("watched")).unwrap();
            vec![dir_root("moved", &p.join("watched"), 2)]
        },
        |_| {},
    );
    f.settle(3);
    std::fs::rename(f.tree.path().join("watched"), f.tree.path().join("old")).unwrap();
    std::fs::create_dir(f.tree.path().join("watched")).unwrap();
    write(&f.tree.path().join("watched/new"), b"new");
    f.settle(5);
    assert!(f.count("fim_watch_invalidated") > 0);
    let gaps: i64 = f
        .db
        .query_row("SELECT count(*) FROM gaps WHERE source='fim' AND reason='fim_watch_invalidated'", [], |r| r.get(0))
        .unwrap();
    assert!(gaps > 0, "the loss is still reported");
    let latches = state::latches(&f.db).unwrap();
    assert!(!latches.iter().any(|x| x == "fim_loss" || x == "source_loss"), "{latches:?}");
    assert!(f.count("fim_loss_recovered") >= 1);
    let (open, last, done) = f.loss_state();
    assert_eq!(open, None);
    assert!(last.is_some_and(|l| done.is_some_and(|d| d >= l)), "{last:?} {done:?}");
    let n: i64 = f
        .db
        .query_row("SELECT count(*) FROM fim_baseline WHERE root_id='moved' AND path=?1", [b"new".as_slice()], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(n, 1);
}

#[test]
fn moved_in_nested_tree_gets_descendant_watches() {
    let mut f = Fx::build(
        |p| {
            std::fs::create_dir(p.join("watched")).unwrap();
            vec![dir_root("nested", &p.join("watched"), 3)]
        },
        |_| {},
    );
    f.settle(2);
    std::fs::create_dir_all(f.tree.path().join("incoming/deep")).unwrap();
    write(&f.tree.path().join("incoming/deep/file"), b"one");
    std::fs::rename(f.tree.path().join("incoming"), f.tree.path().join("watched/new")).unwrap();
    f.settle(5);
    let n = f.docs().len();
    write(&f.tree.path().join("watched/new/deep/file"), b"two");
    f.settle(3);
    assert!(has(&f.since(n), "modified", "new/deep/file"));
}

/// Changed on purpose: a folder of the root table that
/// is not on the machine is not a loss (it latched `fim_loss` at every start and scan, on
/// many machines for good). It is listed as absent, looked for every minute, and watched
/// and re-read as soon as it appears, so what was put in it before the watch is found.
#[test]
fn missing_root_is_absent_not_a_loss_and_is_picked_up_when_it_appears() {
    let mut f = Fx::build(|p| vec![dir_root("missing", &p.join("absent"), 2)], |_| {});
    f.step();
    f.now += 1100;
    f.step();
    assert_eq!((f.count("fim_watch_absent"), f.count("fim_watch_unresolvable")), (1, 0), "once per start");
    assert!(state::latches(&f.db).unwrap().is_empty());
    assert_eq!(f.pack.watch_count(), 0);
    assert_eq!(f.holes(), vec![("missing".to_owned(), "absent".to_owned())]);
    let dir = f.tree.path().join("absent");
    std::fs::create_dir(&dir).unwrap();
    write(&dir.join("early"), b"put there before the watch");
    f.now += spud_agent::fim_watch::ABSENT_RETRY_MS;
    f.settle(3);
    assert!(f.pack.watch_count() >= 1);
    assert_eq!(f.count("fim_watch_appeared"), 1);
    assert!(f.holes().is_empty());
    assert!(f.changes().iter().any(|(_, p)| p == "early"), "{:?}", f.changes());
    let n = f.changes().len();
    write(&dir.join("later"), b"x");
    f.settle(1);
    assert!(has(&f.since(n), "created", "later"), "realtime from then on");
    assert!(state::latches(&f.db).unwrap().is_empty());
}

/// An event loss (a full dirty list) whose re-read finishes: reported, recovered, not a
/// fault; every file the lost events were about is found by the re-read.
#[test]
fn an_event_loss_followed_by_a_finished_reread_is_recovered_not_latched() {
    let mut fx = Fx::build(
        |t| {
            std::fs::create_dir(t.join("d")).unwrap();
            vec![dir_root("d", &t.join("d"), 1)]
        },
        |c| c.max_dirty = 4,
    );
    fx.settle(2);
    let n = fx.changes().len();
    for i in 0..12 {
        write(&fx.tree.path().join(format!("d/f{i:02}")), b"x");
    }
    fx.settle(4);
    assert!(fx.count("fim_dirty_overflow") >= 1);
    assert!(state::latches(&fx.db).unwrap().is_empty(), "{:?}", state::latches(&fx.db).unwrap());
    assert_eq!(fx.count("fim_loss_recovered"), 1);
    assert_eq!(fx.count("fim_loss_unrecovered"), 0);
    let created = fx.since(n);
    for i in 0..12 {
        assert!(created.iter().any(|(_, p)| *p == format!("f{i:02}")), "f{i:02} missing: {created:?}");
    }
    let (open, last, done) = fx.loss_state();
    assert!(open.is_none() && last.is_some() && done.is_some());
}

/// An event loss whose re-read does not finish in time, or before the sensor stops, keeps
/// the latch's meaning: `fim_loss` (and `source_loss`), counted `fim_loss_unrecovered`.
#[test]
fn an_event_loss_not_reread_in_time_or_before_a_restart_is_latched() {
    let roots = |t: &Path| {
        std::fs::create_dir_all(t.join("d")).unwrap();
        vec![dir_root("d", &t.join("d"), 1)]
    };
    let slow = |c: &mut PackConfig| {
        c.max_dirty = 4;
        c.scan_batch = 1;
    };
    // Too late.
    let mut fx = Fx::build(roots, slow);
    fx.settle(3);
    for i in 0..12 {
        write(&fx.tree.path().join(format!("d/f{i:02}")), b"x");
    }
    fx.step();
    assert!(fx.count("fim_dirty_overflow") >= 1);
    assert!(fx.loss_state().0.is_some(), "the re-read is under way");
    assert!(state::latches(&fx.db).unwrap().is_empty());
    fx.now += spud_agent::fim_watch::LOSS_RECOVERY_MS;
    fx.step();
    let latches = state::latches(&fx.db).unwrap();
    assert!(latches.iter().any(|l| l == "fim_loss") && latches.iter().any(|l| l == "source_loss"), "{latches:?}");
    assert_eq!((fx.count("fim_loss_unrecovered"), fx.count("fim_loss_recovered")), (1, 0));
    // Stopped first: the next start latches it.
    let mut fx = Fx::build(roots, slow);
    fx.settle(3);
    for i in 0..12 {
        write(&fx.tree.path().join(format!("d/f{i:02}")), b"x");
    }
    fx.step();
    assert!(state::latches(&fx.db).unwrap().is_empty());
    let mut cfg = PackConfig::new(&"ab".repeat(32));
    slow(&mut cfg);
    fx.pack = FimPack::new(cfg, vec![dir_root("d", &fx.tree.path().join("d"), 1)]).unwrap();
    fx.now += 1100;
    fx.step();
    assert!(state::latches(&fx.db).unwrap().iter().any(|l| l == "fim_loss"));
    assert_eq!(fx.count("fim_loss_unrecovered"), 1);
    assert_eq!(fx.loss_state().0, None);
}

#[test]
fn defender_configuration_is_an_explicit_bounded_root() {
    let roots = spud_agent::fim_watch::standard_roots(&[]);
    let root = roots.iter().find(|r| r.id == "defender-config").unwrap();
    assert_eq!(root.path, std::path::Path::new("/etc/spudguard"));
    assert_eq!(root.group, "defender");
    assert!(!root.hash, "configuration secrets must not become exported hashes");
    assert!(matches!(root.kind, spud_agent::fim_watch::RootKind::Dir { max_depth: 2 }));
}

#[test]
fn events_carry_the_absolute_watched_root_beside_the_relative_path() {
    let mut fx = Fx::build(
        |t| {
            std::fs::create_dir(t.join("cron.d")).unwrap();
            write(&t.join("cron.d/a"), b"one");
            write(&t.join("single"), b"two");
            vec![
                dir_root("cron", &t.join("cron.d"), 1),
                spec("single", "test", &t.join("single"), RootKind::File, true),
            ]
        },
        |_| {},
    );
    fx.settle(2);
    let tree = fx.tree.path().to_str().unwrap().to_owned();
    let docs = fx.docs();
    let root_of = |id: &str, rel: &str| -> String {
        docs.iter()
            .find(|d| {
                d.get("root_id").and_then(Value::as_str) == Some(id)
                    && d.get("path").unwrap().get("value").and_then(Value::as_str) == Some(rel)
            })
            .and_then(|d| d.get("root_path").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_default()
    };
    assert_eq!(root_of("cron", "a"), format!("{tree}/cron.d"));
    assert_eq!(root_of("cron", "."), format!("{tree}/cron.d"));
    // A file root: whatever relative name the event carries, the root is the file itself.
    let single: Vec<&Value> =
        docs.iter().filter(|d| d.get("root_id").and_then(Value::as_str) == Some("single")).collect();
    assert!(!single.is_empty());
    assert!(
        single.iter().all(|d| d.get("root_path").and_then(Value::as_str) == Some(format!("{tree}/single").as_str()))
    );
    assert!(docs.iter().all(|d| d.get("root_path").and_then(Value::as_str).is_some_and(|p| p.starts_with('/'))));
}

// ---- extra roots (`[[sources.extra_roots]]`) ----

fn extra(path: &str, kind: &str, depth: Option<u8>) -> spud_agent::fim_watch::ExtraRoot {
    let kind = match kind {
        "file" => spud_agent::fim_watch::ExtraKind::File,
        _ => spud_agent::fim_watch::ExtraKind::Tree,
    };
    spud_agent::fim_watch::ExtraRoot { path: path.into(), group: "custom".into(), kind, max_depth: depth, hash: true }
}
fn with_extra(state: &Path, roots: Vec<spud_agent::fim_watch::ExtraRoot>) -> Config {
    let mut c = supervisor_config(state);
    c.sources[0].extra_roots = roots;
    c
}

#[test]
fn no_extra_roots_leaves_the_fixed_table_exactly_as_it_was() {
    let plain: Vec<(String, std::path::PathBuf, bool)> =
        spud_agent::fim_watch::standard_roots(&[]).into_iter().map(|r| (r.id, r.path, r.hash)).collect();
    let same: Vec<(String, std::path::PathBuf, bool)> = spud_agent::fim_watch::roots_with_extra(&[], &[])
        .unwrap()
        .into_iter()
        .map(|r| (r.id, r.path, r.hash))
        .collect();
    assert_eq!(plain, same);
    assert!(supervisor_config(Path::new("/var/lib/example")).sources[0].extra_roots.is_empty());
}

#[test]
fn extra_roots_are_bounded_and_refuse_unsafe_places() {
    let state = private();
    let ok = |r: Vec<spud_agent::fim_watch::ExtraRoot>| with_extra(state.path(), r).validate();
    assert!(ok(vec![extra("/srv/example/app", "tree", Some(3)), extra("/srv/example/app.conf", "file", None)]).is_ok());
    assert!(ok(vec![extra("/srv/example/app", "tree", None)]).is_ok(), "depth defaults to 1");
    let refused: Vec<(&str, spud_agent::fim_watch::ExtraRoot)> = vec![
        ("root", extra("/", "tree", Some(1))),
        ("proc", extra("/proc/sys", "tree", Some(1))),
        ("sys", extra("/sys", "tree", Some(1))),
        ("dev", extra("/dev/shm", "tree", Some(1))),
        ("tmp", extra("/tmp/x", "tree", Some(1))),
        ("vartmp", extra("/var/tmp", "tree", Some(1))),
        ("relative", extra("srv/example", "tree", Some(1))),
        ("dotdot", extra("/srv/example/../etc", "tree", Some(1))),
        ("depth0", extra("/srv/example", "tree", Some(0))),
        ("depth5", extra("/srv/example", "tree", Some(5))),
        ("file with depth", extra("/srv/example/f", "file", Some(1))),
        ("non-ascii", extra("/srv/exämple", "tree", Some(1))),
        ("inside state", extra(&format!("{}/sub", state.path().display()), "tree", Some(1))),
        ("state itself", extra(state.path().to_str().unwrap(), "tree", Some(1))),
        ("above state", extra(state.path().parent().unwrap().to_str().unwrap(), "tree", Some(1))),
        (
            "group",
            spud_agent::fim_watch::ExtraRoot { group: "defender".into(), ..extra("/srv/example", "tree", Some(1)) },
        ),
    ];
    for (why, root) in refused {
        assert_eq!(ok(vec![root]).unwrap_err().code(), "fim_extra_root", "{why}");
    }
    let nine: Vec<_> = (0..9).map(|n| extra(&format!("/srv/example/r{n}"), "tree", Some(1))).collect();
    assert!(ok(nine[..8].to_vec()).is_ok());
    assert!(ok(nine).is_err());
    assert!(ok(vec![extra("/srv/example/a", "tree", Some(1)), extra("/srv/example/a", "file", None)]).is_err());
    // Only a fim_extended source takes them.
    let mut c = with_extra(state.path(), vec![extra("/srv/example/a", "tree", Some(1))]);
    c.sources[0].kind = Kind::NativeJournal;
    assert!(c.validate().is_err());
    // A root that is also in the fixed table cannot start a pack twice over one path:
    // the configuration check refuses it (so `--check` does), and so does building the table.
    assert_eq!(ok(vec![extra("/etc/ssh", "tree", Some(1))]).unwrap_err().code(), "fim_extra_root");
    let dup = spud_agent::fim_watch::roots_with_extra(&[], &[extra("/etc/ssh", "tree", Some(1))]);
    assert_eq!(dup.err().map(|e| e.code()), Some("fim_extra_root"));
}

#[test]
fn a_remote_policy_cannot_add_change_or_drop_an_extra_root() {
    let state = private();
    let host = with_extra(state.path(), vec![extra("/srv/example/app", "tree", Some(2))]);
    assert!(host.narrow(&host).is_ok());
    // Adding one to a source that had none.
    let none = with_extra(state.path(), Vec::new());
    assert_eq!(none.narrow(&host).unwrap_err().code(), "policy_escalation");
    // Adding a second, deepening, or changing group / hashing.
    let mut more = host.sources[0].extra_roots.clone();
    more.push(extra("/srv/example/other", "tree", Some(1)));
    assert_eq!(host.narrow(&with_extra(state.path(), more)).unwrap_err().code(), "policy_escalation");
    let mut deeper = host.sources[0].extra_roots.clone();
    deeper[0].max_depth = Some(4);
    assert_eq!(host.narrow(&with_extra(state.path(), deeper)).unwrap_err().code(), "policy_escalation");
    // Taking one away is also a different source, so it is refused like every other change.
    assert_eq!(host.narrow(&none).unwrap_err().code(), "policy_escalation");
}

#[test]
fn extra_roots_parse_from_toml_and_unknown_keys_are_refused() {
    let state = private();
    let cfg = state.path().join("agent.toml");
    let text = |extra: &str| {
        format!(
            "state_dir={:?}\ndevice='{}'\nepoch=1\npolicy_digest='{}'\n[[sources]]\nid='fx'\nkind='fim_extended'\n{extra}",
            state.path().join("state"),
            "01".repeat(32),
            "02".repeat(32)
        )
    };
    let load = |extra: &str| {
        std::fs::write(&cfg, text(extra)).unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
        Config::load(&cfg)
    };
    assert!(load("").unwrap().sources[0].extra_roots.is_empty());
    let c = load("[[sources.extra_roots]]\npath='/srv/example/app'\ngroup='custom'\nkind='tree'\nmax_depth=2\n[[sources.extra_roots]]\npath='/srv/example/app.conf'\ngroup='custom'\nkind='file'\nhash=false\n").unwrap();
    let r = &c.sources[0].extra_roots;
    assert_eq!((r.len(), r[0].max_depth, r[0].hash, r[1].hash), (2, Some(2), true, false));
    assert!(
        load("[[sources.extra_roots]]\npath='/srv/example/app'\ngroup='custom'\nkind='tree'\nfollow=true\n").is_err()
    );
}

#[test]
fn an_extra_root_is_watched_with_its_group_depth_and_hash_choice() {
    let tree = private();
    std::fs::create_dir_all(tree.path().join("app/sub/deeper")).unwrap();
    write(&tree.path().join("app/top.conf"), b"one");
    write(&tree.path().join("app/sub/in.conf"), b"two");
    write(&tree.path().join("app/sub/deeper/out.conf"), b"three");
    write(&tree.path().join("single"), b"four");
    let mut metadata_only = extra(tree.path().join("single").to_str().unwrap(), "file", None);
    metadata_only.hash = false;
    let specs: Vec<_> = spud_agent::fim_watch::roots_with_extra(
        &[],
        &[extra(tree.path().join("app").to_str().unwrap(), "tree", Some(2)), metadata_only],
    )
    .unwrap()
    .into_iter()
    .skip(spud_agent::fim_watch::standard_roots(&[]).len())
    .collect();
    assert_eq!(specs.len(), 2);
    assert!(specs.iter().all(|s| s.group == "custom" && s.id.starts_with("x-") && s.id.len() <= 24));
    let state = private();
    let db = state::open_state(state.path(), 0).unwrap();
    let mut sink = MemorySink::with_capacity(1000);
    let mut pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), specs).unwrap();
    let mut now = 1_000_000;
    for _ in 0..4 {
        pack.step(&db, &mut sink, now).unwrap();
        now += 1100;
    }
    let docs: Vec<Value> = sink.documents().into_iter().map(|d| d.get("data").unwrap().clone()).collect();
    let path_of = |d: &Value| d.get("path").unwrap().get("value").and_then(Value::as_str).unwrap().to_owned();
    let paths: Vec<String> = docs.iter().map(path_of).collect();
    assert!(paths.iter().any(|p| p == "top.conf") && paths.iter().any(|p| p == "sub/in.conf"), "{paths:?}");
    assert!(!paths.iter().any(|p| p.contains("out.conf")), "beyond max_depth: {paths:?}");
    assert!(docs.iter().all(|d| d.get("group").and_then(Value::as_str) == Some("custom")));
    let single = docs.iter().find(|d| path_of(d) == "single").unwrap();
    assert!(single.get("new").unwrap().get("sha256").is_none_or(Value::is_null), "hash = false is metadata only");
}

// ---- inventory shares: system roots versus account roots ------------------

fn account_root(id: &str, path: &Path, depth: u8) -> RootSpec {
    RootSpec { account: true, ..dir_root(id, path, depth) }
}
/// 64 entries: account roots 16 together and 4 each (the default 1,024 and 256
/// of 4,096, in proportion); the other 48 are for system roots only.
fn shares(c: &mut PackConfig) {
    c.max_entries = 64;
    c.scan_interval_ms = 60_000;
    c.scan_batch = 64;
    // The test's folders stand for root's: it owns them and nobody else can write them.
    c.system_owner = my_uid();
}
/// The user id this test runs as (the owner of its own `/proc` entry).
fn my_uid() -> u32 {
    std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap())
}
impl Fx {
    fn gaps(&self, root: &str, reason: &str) -> i64 {
        self.db
            .query_row(
                "SELECT count(*) FROM gaps WHERE source='fim' AND collector_id=?1 AND reason=?2",
                [root, reason],
                |r| r.get(0),
            )
            .unwrap()
    }
    fn entries(&self, root: &str) -> i64 {
        self.db.query_row("SELECT count(*) FROM fim_baseline WHERE root_id=?1", [root], |r| r.get(0)).unwrap()
    }
    fn stored(&self, root: &str, path: &str) -> bool {
        self.db
            .query_row(
                "SELECT count(*) FROM fim_baseline WHERE root_id=?1 AND path=?2",
                spud_store::rusqlite::params![root, path.as_bytes()],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
            == 1
    }
    /// Records after the first `n` for `root`.
    fn records_of(&self, n: usize, root: &str) -> Vec<Value> {
        self.docs().into_iter().skip(n).filter(|d| d.get("root_id").and_then(Value::as_str) == Some(root)).collect()
    }
    /// A creation record after the first `n` for `path` in `root` carrying the content hash.
    fn created_with_hash(&self, n: usize, root: &str, path: &str) -> bool {
        self.records_of(n, root).iter().any(|d| {
            d.get("change").and_then(Value::as_str) == Some("created")
                && d.get("path").unwrap().get("value").and_then(Value::as_str) == Some(path)
                && d.get("new").unwrap().get("sha256").and_then(Value::as_str).is_some_and(|h| h.len() == 64)
        })
    }
    /// Run until every root has been scanned again (the scan interval is 60 s).
    fn rescan(&mut self) {
        self.now += 61_000;
        self.settle(4);
    }
}

#[test]
fn the_default_shares_are_1024_for_accounts_and_256_per_account_root() {
    let c = PackConfig::new(&"ab".repeat(32));
    assert_eq!((c.max_entries, c.account_entries(), c.account_root_entries()), (4096, 1024, 256));
    let mut small = c.clone();
    shares(&mut small);
    assert_eq!((small.account_entries(), small.account_root_entries()), (16, 4));
}

#[test]
fn an_account_flooding_its_root_never_hides_a_new_system_file() {
    let mut fx = Fx::build(
        |t| {
            for d in ["cron.d", "home/.ssh", "home/units"] {
                std::fs::create_dir_all(t.join(d)).unwrap();
            }
            write(&t.join("home/.ssh/authorized_keys"), b"key one");
            vec![
                dir_root("cron-d", &t.join("cron.d"), 1),
                account_root("user0-ssh", &t.join("home/.ssh"), 1),
                account_root("user0-units", &t.join("home/units"), 3),
            ]
        },
        shares,
    );
    fx.settle(3);
    assert_eq!((fx.entries("cron-d"), fx.entries("user0-ssh"), fx.entries("user0-units")), (1, 2, 1));
    // The account creates ten times its root's share (4 entries, 2 already used).
    let n = fx.docs().len();
    let t = fx.tree.path().to_owned();
    for i in 0..40 {
        write(&t.join(format!("home/.ssh/flood{i:02}")), b"x");
    }
    write(&t.join("cron.d/persist"), b"* * * * * root /bin/true");
    fx.settle(3);
    // (a) The new system file is recorded with its path, metadata and hash, and kept.
    assert!(fx.created_with_hash(n, "cron-d", "persist"), "{:?}", fx.since(n));
    assert!(fx.stored("cron-d", "persist"));
    // (c) The flooded root holds its share, sent at most the records that fit in it,
    // and reported one gap for the whole flood.
    assert_eq!(fx.entries("user0-ssh"), 4);
    assert!(fx.records_of(n, "user0-ssh").len() <= 2, "{:?}", fx.since(n));
    assert_eq!(fx.gaps("user0-ssh", "fim_inventory_full"), 1);
    assert!(fx.count("fim_account_share_refused") >= 38);
    // (b) Another account root still works within its own share.
    let n = fx.docs().len();
    write(&t.join("home/units/backdoor.service"), b"[Service]\nExecStart=/bin/true\n");
    fx.settle(2);
    assert!(fx.created_with_hash(n, "user0-units", "backdoor.service"), "{:?}", fx.since(n));
    // A tracked file in the flooded root is still watched.
    write(&t.join("home/.ssh/authorized_keys"), b"key two");
    fx.settle(2);
    assert!(has(&fx.since(n), "modified", "authorized_keys"), "{:?}", fx.since(n));
    // Later scans: a new system file is still recorded, and the flooded root gives
    // one gap per scan, not one record per file.
    for round in 0..2 {
        let n = fx.docs().len();
        write(&t.join(format!("cron.d/later{round}")), b"* * * * * root /bin/true");
        fx.rescan();
        assert!(fx.created_with_hash(n, "cron-d", &format!("later{round}")), "{:?}", fx.since(n));
        // Only entries the root already holds may say anything (its directory's times).
        let flood = |d: &Value| {
            d.get("path").unwrap().get("value").and_then(Value::as_str).is_some_and(|p| p.starts_with("flood"))
        };
        assert!(!fx.records_of(n, "user0-ssh").iter().any(flood), "{:?}", fx.since(n));
        assert_eq!(fx.gaps("user0-ssh", "fim_inventory_full"), 2 + round);
    }
    assert_eq!(fx.gaps("user0-units", "fim_inventory_full"), 0);
    assert_eq!(fx.gaps("cron-d", "fim_baseline_not_stored") + fx.gaps("cron-d", "fim_inventory_full"), 0);
}

#[test]
fn accounts_together_stay_within_their_share() {
    // Five account roots of 4 each would be 20; together they keep to 16.
    let mut fx = Fx::build(
        |t| {
            (0..5)
                .map(|i| {
                    let d = t.join(format!("acct{i}"));
                    std::fs::create_dir(&d).unwrap();
                    for f in 0..6 {
                        write(&d.join(format!("f{f}")), b"x");
                    }
                    account_root(&format!("acct{i}"), &d, 1)
                })
                .collect()
        },
        shares,
    );
    fx.settle(4);
    let together: i64 = (0..5).map(|i| fx.entries(&format!("acct{i}"))).sum();
    assert_eq!(together, 16);
    assert!((0..5).all(|i| fx.entries(&format!("acct{i}")) <= 4));
}

#[test]
fn a_full_inventory_still_records_a_new_system_file_and_says_it_was_not_kept() {
    // Two system roots fill all 64 entries (each root's own scan listing stays
    // within the 64 a scan lists).
    let mut fx = Fx::build(
        |t| {
            for (d, n) in [("etc", 39), ("etc2", 23)] {
                std::fs::create_dir(t.join(d)).unwrap();
                for i in 0..n {
                    write(&t.join(format!("{d}/f{i:02}")), b"x");
                }
            }
            vec![dir_root("etc", &t.join("etc"), 1), dir_root("etc2", &t.join("etc2"), 1)]
        },
        shares,
    );
    fx.settle(3);
    assert_eq!(fx.entries("etc") + fx.entries("etc2"), 64);
    for round in 0..2 {
        let n = fx.docs().len();
        if round == 0 {
            write(&fx.tree.path().join("etc/persist"), b"new");
            fx.settle(2);
        } else {
            fx.rescan();
        }
        // Recorded with its hash every time it is seen, never kept, and each time said so.
        assert!(fx.created_with_hash(n, "etc", "persist"), "{round}: {:?}", fx.since(n));
        assert!(!fx.stored("etc", "persist"));
        assert_eq!(fx.entries("etc") + fx.entries("etc2"), 64);
        assert_eq!(fx.gaps("etc", "fim_baseline_not_stored"), 1 + round);
    }
}

#[test]
fn a_full_inventory_sends_no_record_for_files_in_a_folder_an_ordinary_account_can_write() {
    if my_uid() == 0 {
        return; // As root every test folder is the system's own; nothing to tell apart.
    }
    // The same full inventory, but the folders are not the system's own (the
    // test's account owns them and `system_owner` stays 0), as with an
    // operator's extra root that some service account can write.
    let mut fx = Fx::build(
        |t| {
            for (d, n) in [("etc", 39), ("etc2", 23)] {
                std::fs::create_dir(t.join(d)).unwrap();
                for i in 0..n {
                    write(&t.join(format!("{d}/f{i:02}")), b"x");
                }
            }
            vec![dir_root("etc", &t.join("etc"), 1), dir_root("etc2", &t.join("etc2"), 1)]
        },
        |c| {
            shares(c);
            c.system_owner = 0;
        },
    );
    fx.settle(3);
    assert_eq!(fx.entries("etc") + fx.entries("etc2"), 64);
    for round in 0..2 {
        let n = fx.docs().len();
        if round == 0 {
            for i in 0..20 {
                write(&fx.tree.path().join(format!("etc/flood{i:02}")), b"new");
            }
            fx.settle(3);
        } else {
            fx.rescan();
        }
        // Not one record for the twenty files, nothing kept, and one gap for the scan.
        // (The folder's own entry is in the inventory, so its change is still recorded.)
        let flood = fx
            .records_of(n, "etc")
            .iter()
            .filter(|d| d.get("path").unwrap().get("value").and_then(Value::as_str).is_some_and(|p| p.contains("flood")))
            .count();
        assert_eq!(flood, 0, "{round}: {:?}", fx.since(n));
        assert!(!fx.stored("etc", "flood00"));
        assert_eq!(fx.entries("etc") + fx.entries("etc2"), 64);
        assert_eq!(fx.gaps("etc", "fim_baseline_not_stored"), 0);
        assert!(fx.gaps("etc", "fim_inventory_full") >= 1, "{round}");
    }
    assert!(fx.gaps("etc", "fim_inventory_full") <= 3, "one gap a scan, not one a file");
    // Files the root already holds are still watched.
    let n = fx.docs().len();
    write(&fx.tree.path().join("etc/f00"), b"changed");
    fx.settle(3);
    assert!(fx.records_of(n, "etc").iter().any(|d| d.get("change").and_then(Value::as_str) == Some("modified")));
}

#[test]
fn a_state_saved_under_the_shared_ceiling_loads_and_system_roots_still_get_room() {
    // The previous build: every root shared the ceiling, so the account's root took
    // 62 of 64 entries.
    let mut fx = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("home/.ssh")).unwrap();
            std::fs::create_dir(t.join("cron.d")).unwrap();
            for i in 0..62 {
                write(&t.join(format!("home/.ssh/k{i:02}")), b"x");
            }
            vec![dir_root("cron-d", &t.join("cron.d"), 1), dir_root("user0-ssh", &t.join("home/.ssh"), 1)]
        },
        shares,
    );
    fx.settle(3);
    assert_eq!((fx.entries("cron-d"), fx.entries("user0-ssh")), (1, 63));
    let t = fx.tree.path().to_owned();
    // This build opens that state with the account's root marked as an account root.
    let mut cfg = PackConfig::new(&"ab".repeat(32));
    shares(&mut cfg);
    fx.pack = FimPack::new(
        cfg,
        vec![dir_root("cron-d", &t.join("cron.d"), 1), account_root("user0-ssh", &t.join("home/.ssh"), 1)],
    )
    .unwrap();
    let n = fx.docs().len();
    fx.settle(3);
    // (d) Nothing is dropped and nothing new is said about the old entries ...
    assert_eq!((fx.entries("cron-d"), fx.entries("user0-ssh")), (1, 63));
    assert!(fx.since(n).is_empty(), "{:?}", fx.since(n));
    assert_eq!(fx.gaps("user0-ssh", "fim_inventory_evicted"), 0);
    // ... and they are still watched.
    write(&t.join("home/.ssh/k05"), b"changed");
    fx.settle(2);
    assert!(has(&fx.since(n), "modified", "k05"), "{:?}", fx.since(n));
    // A system root needs room the total no longer has: the newest account entry
    // beyond its share gives way, counted and reported for its root.
    let n = fx.docs().len();
    write(&t.join("cron.d/persist"), b"* * * * * root /bin/true");
    write(&t.join("cron.d/second"), b"* * * * * root /bin/true");
    fx.settle(2);
    assert!(fx.created_with_hash(n, "cron-d", "persist") && fx.created_with_hash(n, "cron-d", "second"));
    assert!(fx.stored("cron-d", "persist") && fx.stored("cron-d", "second"));
    assert_eq!((fx.entries("cron-d"), fx.entries("user0-ssh")), (3, 61));
    assert!(!fx.stored("user0-ssh", "k05"), "the most recently updated entry gives way first");
    assert_eq!(fx.gaps("user0-ssh", "fim_inventory_evicted"), 2);
    assert_eq!(fx.count("fim_inventory_evicted"), 2);
    assert_eq!(fx.gaps("cron-d", "fim_baseline_not_stored"), 0);
    assert!(fx.records_of(n, "user0-ssh").is_empty(), "giving way sends no record: {:?}", fx.since(n));
    // A new file in the over-share account root is refused, once per scan.
    write(&t.join("home/.ssh/k99"), b"x");
    fx.settle(2);
    assert!(!fx.stored("user0-ssh", "k99"));
    assert_eq!(fx.gaps("user0-ssh", "fim_inventory_full"), 1);
}

#[test]
fn the_saved_state_keeps_its_shape_in_both_directions() {
    // (e) The shares are worked out from the roots each start; nothing about them
    // is saved. A state this build wrote has exactly the tables and columns of a
    // fresh one, so the previous build still opens it, and a state the previous
    // build wrote (here: rows it would have written, including a latched full
    // root) opens and runs.
    let schema = |db: &spud_store::rusqlite::Connection| -> Vec<(String, String)> {
        let mut st = db.prepare("SELECT name, coalesce(sql,'') FROM sqlite_master ORDER BY name").unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
    };
    let fresh_dir = private();
    let fresh = state::open_state(fresh_dir.path(), 0).unwrap();
    let mut fx = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("home/.ssh")).unwrap();
            vec![account_root("user0-ssh", &t.join("home/.ssh"), 1)]
        },
        shares,
    );
    fx.db
        .execute_batch(
            "INSERT INTO fim_roots(root_id,path,established_ms,last_scan_ms,entries,inventory_full)
                 VALUES('user0-ssh','/old',1,1,9,1),('gone-root','/old/gone',1,1,1,0);
             INSERT INTO fim_baseline(root_id,path,kind,device,inode,mode,uid,gid,nlink,size,mtime_ns,ctime_ns,
                 sha256,hash_status,link_sha256,version,policy_digest,updated_ms)
                 VALUES('gone-root',X'61','regular',1,1,33188,0,0,1,1,1,1,NULL,'metadata_only',NULL,1,'old',1);",
        )
        .unwrap();
    fx.settle(3);
    write(&fx.tree.path().join("home/.ssh/authorized_keys"), b"key");
    fx.settle(2);
    assert!(fx.stored("user0-ssh", "authorized_keys"));
    assert!(fx.stored("gone-root", "a"), "rows of a root this pack does not watch are left alone");
    assert_eq!(schema(&fx.db), schema(&fresh));
}

/// A folder the sensor's account may not read is a standing lack of coverage, not a loss
/// of events: it stays in the hole list, its gap is recorded once (not at every start),
/// and it does not latch `fim_loss` (which marked the sensor faulty for a day after each
/// restart). Counters still count each start.
#[test]
fn a_denied_folder_is_a_standing_hole_not_a_loss_at_every_start() {
    let roots = |t: &Path| {
        std::fs::create_dir_all(t.join("d/locked")).unwrap();
        std::fs::create_dir_all(t.join("closed/inner")).unwrap();
        write(&t.join("d/open"), b"x");
        std::fs::set_permissions(t.join("d/locked"), std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::set_permissions(t.join("closed"), std::fs::Permissions::from_mode(0o000)).unwrap();
        vec![dir_root("d", &t.join("d"), 2), dir_root("u", &t.join("closed/inner"), 1)]
    };
    let mut f = Fx::build(roots, |_| {});
    let unlock = |t: &Path| {
        for p in ["d/locked", "closed"] {
            std::fs::set_permissions(t.join(p), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    };
    if std::fs::read_dir(f.tree.path().join("d/locked")).is_ok() {
        // The test runs with every permission: nothing is denied to it.
        unlock(f.tree.path());
        return;
    }
    for start in 0..3 {
        if start > 0 {
            f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), roots_again(f.tree.path())).unwrap();
        }
        f.settle(2);
        assert_eq!(
            f.holes(),
            vec![("d".to_owned(), "fim_watch_failed".to_owned()), ("u".to_owned(), "fim_watch_unresolvable".to_owned())],
            "start {start}"
        );
        assert!(state::latches(&f.db).unwrap().is_empty(), "start {start}: {:?}", state::latches(&f.db).unwrap());
        assert_eq!((f.gaps("d", "fim_watch_failed"), f.gaps("u", "fim_watch_unresolvable")), (1, 1), "once, start {start}");
        // Counted at every start (and at every attempt to watch again).
        assert!(f.count("fim_watch_failed_denied") > start);
        assert!(f.count("fim_watch_unresolvable_denied") > start);
        // Once per start and folder, whatever the scans tried again: one folder each.
        let once = start + 1;
        assert_eq!(f.count("fim_watch_failed_denied_folders"), once, "start {start}");
        assert_eq!(f.count("fim_watch_unresolvable_denied_folders"), once, "start {start}");
        // A later scan of the same start tries the watch again: attempts grow, folders do not.
        let attempts = f.count("fim_watch_failed_denied");
        f.now += 13 * 3600 * 1000;
        f.settle(2);
        assert!(f.count("fim_watch_failed_denied") > attempts, "a scan tried again");
        assert_eq!(f.count("fim_watch_failed_denied_folders"), once, "start {start}, after a scan");
        assert_eq!(f.count("fim_watch_unresolvable_denied_folders"), once, "start {start}, after a scan");
    }
    // Readable again: watched, no longer a hole; denied again later: one new gap.
    unlock(f.tree.path());
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), roots_again(f.tree.path())).unwrap();
    f.settle(2);
    assert!(f.holes().is_empty(), "{:?}", f.holes());
    std::fs::set_permissions(f.tree.path().join("d/locked"), std::fs::Permissions::from_mode(0o000)).unwrap();
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), roots_again(f.tree.path())).unwrap();
    f.settle(2);
    assert_eq!(f.gaps("d", "fim_watch_failed"), 2);
    assert!(state::latches(&f.db).unwrap().is_empty());
    std::fs::set_permissions(f.tree.path().join("d/locked"), std::fs::Permissions::from_mode(0o755)).unwrap();
}
fn roots_again(t: &Path) -> Vec<RootSpec> {
    vec![dir_root("d", &t.join("d"), 2), dir_root("u", &t.join("closed/inner"), 1)]
}

/// A folder the sensor may not enter is a hole only while it is there. Made while the
/// sensor runs, it is a hole (one gap row, no latch); removed, the hole ends at once (the
/// parent's watch reports the removal) and is not listed again; made again and still
/// closed, it is a hole again with a gap row of its own. No "gap closed" goes to the
/// manager: the gap row says once that a place cannot be seen, and the next rich health
/// record no longer lists the hole. Removed while the sensor's events were lost (no event),
/// the next scan of the root finds it gone. A hole that still exists stays.
#[test]
fn a_hole_ends_when_its_folder_is_gone_and_comes_back_with_the_folder() {
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d/sub")).unwrap();
            write(&t.join("d/open"), b"x");
            vec![dir_root("d", &t.join("d"), 3)]
        },
        |_| {},
    );
    f.settle(2);
    assert!(f.holes().is_empty());
    let d = f.tree.path().join("d");
    let lock = |p: &Path, on: bool| std::fs::set_permissions(p, std::fs::Permissions::from_mode(if on { 0o000 } else { 0o755 })).unwrap();
    std::fs::create_dir(d.join("locked")).unwrap();
    lock(&d.join("locked"), true);
    if std::fs::read_dir(d.join("locked")).is_ok() {
        // The test runs with every permission: nothing is denied to it.
        lock(&d.join("locked"), false);
        return;
    }
    let rows = |f: &Fx| -> i64 {
        f.db.query_row(
            "SELECT count(*) FROM gaps WHERE source='fim' AND reason IN ('fim_watch_failed','fim_watch_unresolvable')",
            [],
            |r| r.get(0),
        )
            .unwrap()
    };
    f.settle(2);
    let hole = f.holes();
    assert_eq!(hole.len(), 1, "made: a hole {hole:?}");
    assert_eq!(rows(&f), 1);
    assert!(state::latches(&f.db).unwrap().is_empty());
    // Removed: the hole ends, and stays ended through a later scan.
    std::fs::remove_dir(d.join("locked")).unwrap();
    f.settle(2);
    assert!(f.holes().is_empty(), "removed: {:?}", f.holes());
    assert_eq!(f.count("fim_watch_hole_gone"), 1);
    f.now += 13 * 3600 * 1000;
    f.settle(2);
    assert!(f.holes().is_empty());
    // Made again and still closed: a hole again, with a new gap row.
    std::fs::create_dir(d.join("locked")).unwrap();
    lock(&d.join("locked"), true);
    f.settle(2);
    assert_eq!(f.holes(), hole, "made again");
    assert_eq!(rows(&f), 2);
    // A closed folder deeper down, removed with the folder above it: its hole ends too.
    // The closed folder that is still there stays a hole, through a restart as well.
    std::fs::create_dir_all(d.join("sub/deep")).unwrap();
    lock(&d.join("sub/deep"), true);
    f.settle(2);
    assert_eq!(f.holes().len(), 2, "{:?}", f.holes());
    lock(&d.join("sub/deep"), false);
    std::fs::remove_dir_all(d.join("sub")).unwrap();
    f.settle(2);
    assert_eq!(f.holes(), hole, "only the folder still there");
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), vec![dir_root("d", &d, 3)]).unwrap();
    f.settle(2);
    assert_eq!(f.holes(), hole, "a restart keeps it: it is there");
    assert!(state::latches(&f.db).unwrap().is_empty(), "{:?}", state::latches(&f.db).unwrap());
    // One gap row for each time a closed folder appeared; none for a hole that ended.
    assert_eq!(rows(&f), 3);
    lock(&d.join("locked"), false);
}

/// `fim_loss` says it recovered only after the file watch read every root again in full
/// later, and in this build never says so: a listing cut short latches it and makes it "not
/// recovered" while it lasts (every scan latches again); once the listing fits and a scan read
/// everything, the sensor no longer knows anything wrong and says nothing. A folder that cannot
/// be watched (a symlink) is "not recovered" while it is there; gone, nothing again. The latch
/// stays latched all along.
#[test]
fn a_file_watch_loss_is_not_recovered_while_known_and_never_claimed_recovered() {
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            std::fs::create_dir_all(t.join("e")).unwrap();
            for i in 0..6 {
                write(&t.join(format!("d/f{i}")), b"x");
            }
            vec![dir_root("d", &t.join("d"), 2), dir_root("e", &t.join("e"), 1)]
        },
        |c| c.max_dir_entries = 4,
    );
    let fim_loss = |f: &Fx| fim_loss_answer(&f.db);
    f.settle(3);
    assert_eq!(fim_loss(&f), Some(false), "cut short at the first pass");
    let half_day = 12 * 3600 * 1000 + 1;
    f.now += half_day;
    f.settle(3);
    assert_eq!(fim_loss(&f), Some(false), "cut short again");
    for i in 0..3 {
        std::fs::remove_file(f.tree.path().join(format!("d/f{i}"))).unwrap();
    }
    f.settle(2);
    assert_eq!(fim_loss(&f), Some(false), "fits now, but not read again in full yet");
    f.now += half_day;
    f.settle(3);
    assert_eq!(fim_loss(&f), None, "nothing known wrong now: no answer, never recovered");
    assert!(state::latches(&f.db).unwrap().contains(&"fim_loss".to_owned()), "still latched");
    // A root that cannot be watched (its path is now a symlink): latched at the start, and
    // not recovered while it lasts, whatever the scans read.
    let t = f.tree.path().to_path_buf();
    let restart = |f: &mut Fx| {
        let mut c = PackConfig::new(&"ab".repeat(32));
        c.max_dir_entries = 4;
        f.pack = FimPack::new(c, vec![dir_root("d", &t.join("d"), 2), dir_root("e", &t.join("e"), 1)]).unwrap();
    };
    std::fs::rename(t.join("e"), t.join("e-real")).unwrap();
    std::os::unix::fs::symlink(t.join("e-real"), t.join("e")).unwrap();
    restart(&mut f);
    f.settle(3);
    assert_eq!(f.holes(), vec![("e".to_owned(), "fim_watch_unresolvable".to_owned())]);
    assert_eq!(fim_loss(&f), Some(false), "a hole that latches");
    f.now += half_day;
    f.settle(3);
    assert_eq!(fim_loss(&f), Some(false), "still there after a full pass");
    // Put back: watched again; the next full pass recovers it.
    std::fs::remove_file(t.join("e")).unwrap();
    std::fs::rename(t.join("e-real"), t.join("e")).unwrap();
    restart(&mut f);
    f.settle(3);
    assert!(f.holes().is_empty(), "{:?}", f.holes());
    assert_eq!(fim_loss(&f), None, "gone, and read in full since: still no claim");
}

/// The rich health record of `f`'s state: `(fim_loss_causes, fim_loss_roots, fim_loss_last)`.
fn loss_causes(db: &spud_store::Db, now: i64) -> (Option<Value>, Option<Value>, Option<Value>) {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,next_ms INTEGER NOT NULL DEFAULT 0,
            backoff_ms INTEGER NOT NULL DEFAULT 1000,status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0)",
    )
    .unwrap();
    let mut sink = MemorySink::with_capacity(1 << 20);
    spud_agent::health::runtime_report(db, &mut sink, now, true, &"03".repeat(32)).unwrap();
    let data = sink.documents().pop().unwrap().get("data").unwrap().clone();
    (data.get("fim_loss_causes").cloned(), data.get("fim_loss_roots").cloned(), data.get("fim_loss_last").cloned())
}
fn n(v: &Option<Value>, k: &str) -> Option<u64> {
    v.as_ref()?.get(k)?.as_u64()
}
fn text(v: &Option<Value>, k: &str) -> Option<String> {
    Some(v.as_ref()?.get(k)?.as_str()?.to_owned())
}

/// Why the file watch latched `fim_loss`, by reason, with the root of the latest occurrence
/// and the latest reason and its time: a listing cut short, a scan cut short, a path over the
/// length bound, a root that cannot be watched. Nothing counted: the members are absent. The
/// counts add up to the latch's own count, and they go when the latch retires.
#[test]
fn the_record_says_why_the_file_watch_latched_a_loss() {
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("ok")).unwrap();
            std::fs::create_dir_all(t.join("p/sub")).unwrap();
            vec![dir_root("ok", &t.join("ok"), 1), dir_root("p", &t.join("p"), 2)]
        },
        |c| c.max_dir_entries = 4,
    );
    f.settle(2);
    assert_eq!(loss_causes(&f.db, f.now), (None, None, None), "nothing counted");
    // A path over the length bound, seen by the watch: latched now, with its root.
    write(&f.tree.path().join("p/sub").join("a".repeat(254)), b"x");
    f.now += 1100;
    f.step();
    let at = f.now;
    let (causes, roots, last) = loss_causes(&f.db, f.now);
    // Each event on it latches (a creation, a write, a close: three here).
    assert!(n(&causes, "fim_path_too_long").is_some_and(|c| c >= 1), "{causes:?}");
    assert_eq!(text(&roots, "fim_path_too_long").as_deref(), Some("p"));
    assert_eq!(last, Some(Value::Array(vec![Value::from("fim_path_too_long"), Value::from(at)])));
    // A folder over its entry bound: its listing and the root's scan are cut short.
    for i in 0..6 {
        write(&f.tree.path().join(format!("ok/f{i}")), b"x");
    }
    f.now += 13 * 3600 * 1000;
    f.settle(3);
    let (causes, roots, last) = loss_causes(&f.db, f.now);
    assert!(n(&causes, "fim_scan_truncated").is_some_and(|c| c >= 1), "{causes:?}");
    // Both roots' scans are cut short (the long path is still in "p"): the latest one is named.
    assert!(matches!(text(&roots, "fim_scan_truncated").as_deref(), Some("ok" | "p")), "{roots:?}");
    assert!(n(&causes, "fim_dir_truncated").is_some_and(|c| c >= 1), "{causes:?}");
    assert_eq!(text(&roots, "fim_dir_truncated").as_deref(), Some("ok"));
    assert!(last.is_some());
    // A root that cannot be watched (a symlink), at the next start.
    let t = f.tree.path().to_path_buf();
    std::fs::rename(t.join("ok"), t.join("ok-real")).unwrap();
    std::os::unix::fs::symlink(t.join("ok-real"), t.join("ok")).unwrap();
    f.pack = FimPack::new(
        {
            let mut c = PackConfig::new(&"ab".repeat(32));
            c.max_dir_entries = 4;
            c
        },
        vec![dir_root("ok", &t.join("ok"), 1), dir_root("p", &t.join("p"), 2)],
    )
    .unwrap();
    f.settle(2);
    let (causes, roots, _) = loss_causes(&f.db, f.now);
    assert_eq!(n(&causes, "fim_watch_unresolvable"), Some(1), "{causes:?}");
    assert_eq!(text(&roots, "fim_watch_unresolvable").as_deref(), Some("ok"));
    // No folder name anywhere in the members: only root ids and codes.
    let all = format!("{causes:?}{roots:?}");
    assert!(!all.contains("aaaa") && !all.contains("sub"), "{all}");
    // The counts add up to the latch's own count.
    let row = state::latch_rows(&f.db, 64).unwrap().into_iter().find(|l| l.name == "fim_loss").unwrap();
    let Some(Value::Object(m)) = &causes else { panic!() };
    assert_eq!(m.values().map(|v| v.as_u64().unwrap()).sum::<u64>(), row.count);
    assert!(m.keys().all(|k| spud_agent::fim_watch::FIM_LOSS_REASONS.contains(&k.as_str())));
    // Retired after a quiet day of running: the causes go with it; a new one counts afresh.
    std::fs::remove_file(t.join("ok")).unwrap();
    std::fs::rename(t.join("ok-real"), t.join("ok")).unwrap();
    for i in 0..6 {
        std::fs::remove_file(t.join(format!("ok/f{i}"))).unwrap();
    }
    std::fs::remove_file(t.join("p/sub").join("a".repeat(254))).unwrap();
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), vec![dir_root("ok", &t.join("ok"), 1), dir_root("p", &t.join("p"), 2)])
        .unwrap();
    f.settle(2);
    state::add_run_time(&f.db, state::LATCH_QUIET_RUN_MS as u64).unwrap();
    assert!(state::retire_quiet_latches(&f.db, f.now).unwrap().contains(&"fim_loss".to_owned()));
    assert_eq!(loss_causes(&f.db, f.now), (None, None, None), "retired: counted afresh from here");
    write(&f.tree.path().join("p/sub").join("b".repeat(254)), b"x");
    f.now += 1100;
    f.step();
    let (causes, _, _) = loss_causes(&f.db, f.now);
    let Some(Value::Object(m)) = &causes else { panic!("{causes:?}") };
    assert_eq!(m.len(), 1);
    assert!(n(&causes, "fim_path_too_long").is_some_and(|c| c >= 1));
}

/// A loss whose re-read did not finish says so: too late (`fim_reread_late`), or the sensor
/// stopped first (`fim_reread_open_at_start`), with no root (it is the whole watch's).
#[test]
fn a_loss_not_reread_says_why() {
    let roots = |t: &Path| {
        std::fs::create_dir_all(t.join("d")).unwrap();
        vec![dir_root("d", &t.join("d"), 1)]
    };
    let slow = |c: &mut PackConfig| {
        c.max_dirty = 4;
        c.scan_batch = 1;
    };
    let mut fx = Fx::build(roots, slow);
    fx.settle(3);
    for i in 0..12 {
        write(&fx.tree.path().join(format!("d/f{i:02}")), b"x");
    }
    fx.step();
    fx.now += spud_agent::fim_watch::LOSS_RECOVERY_MS;
    fx.step();
    let (causes, at_root, last) = loss_causes(&fx.db, fx.now);
    assert_eq!(n(&causes, "fim_reread_late"), Some(1), "{causes:?}");
    assert_eq!(text(&at_root, "fim_reread_late"), None);
    assert_eq!(last.unwrap().as_array().unwrap()[0].as_str(), Some("fim_reread_late"));
    let mut fx = Fx::build(roots, slow);
    fx.settle(3);
    for i in 0..12 {
        write(&fx.tree.path().join(format!("d/f{i:02}")), b"x");
    }
    fx.step();
    let mut cfg = PackConfig::new(&"ab".repeat(32));
    slow(&mut cfg);
    fx.pack = FimPack::new(cfg, vec![dir_root("d", &fx.tree.path().join("d"), 1)]).unwrap();
    fx.now += 1100;
    fx.step();
    let (causes, _, _) = loss_causes(&fx.db, fx.now);
    assert_eq!(n(&causes, "fim_reread_open_at_start"), Some(1), "{causes:?}");
}

/// The sensor's answer for `fim_loss` (it must be latched): `Some(false)` not recovered,
/// `None` no answer; never `Some(true)` in this build.
fn fim_loss_answer(db: &spud_store::Db) -> Option<bool> {
    let row = state::latch_rows(db, 64).unwrap().into_iter().find(|l| l.name == "fim_loss").expect("latched");
    let answer = spud_agent::recovery::recovered(db, &row).unwrap();
    assert_ne!(answer, Some(true), "fim_loss never says recovered");
    answer
}
/// Both records' members: the short record's `fault_recovered` and the rich record's
/// `latch_recovered.fim_loss` (each built on the state as it is, then rolled back).
fn said(db: &spud_store::Db, now: i64) -> (Option<Value>, Option<Value>) {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,next_ms INTEGER NOT NULL DEFAULT 0,
            backoff_ms INTEGER NOT NULL DEFAULT 1000,status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0)",
    )
    .unwrap();
    let body = |rich: bool| -> Value {
        db.execute_batch("BEGIN").unwrap();
        let mut sink = MemorySink::with_capacity(1 << 20);
        spud_agent::health::runtime_report(db, &mut sink, now, rich, &"03".repeat(32)).unwrap();
        db.execute_batch("ROLLBACK").unwrap();
        sink.documents().pop().unwrap().get("data").unwrap().clone()
    };
    let short = body(false).get("fault_recovered").cloned();
    let rich = body(true).get("latch_recovered").and_then(|m| m.get("fim_loss")).cloned();
    (short, rich)
}

/// A good run at a late clock time; the sensor restarts with its clock set
/// back and a root it cannot watch (it latches `fim_loss` at the start). Both records say not
/// recovered, through later passes, while the hole lasts; once it is gone they no longer
/// answer for `fim_loss` (this build never claims it recovered).
#[test]
fn a_clock_set_back_does_not_let_an_old_pass_answer_a_new_loss() {
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            std::fs::create_dir_all(t.join("e")).unwrap();
            vec![dir_root("d", &t.join("d"), 1), dir_root("e", &t.join("e"), 1)]
        },
        |_| {},
    );
    f.now = 1_900_000_000_000;
    f.settle(2);
    let t = f.tree.path().to_path_buf();
    let restart = |f: &mut Fx| {
        f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), vec![dir_root("d", &t.join("d"), 1), dir_root("e", &t.join("e"), 1)])
            .unwrap();
    };
    std::fs::rename(t.join("e"), t.join("e-real")).unwrap();
    std::os::unix::fs::symlink(t.join("e-real"), t.join("e")).unwrap();
    f.now = 1_000_000;
    restart(&mut f);
    f.settle(2);
    assert_eq!(fim_loss_answer(&f.db), Some(false));
    assert_eq!(said(&f.db, f.now), (Some(Value::Bool(false)), Some(Value::Bool(false))));
    f.now += 13 * 3600 * 1000;
    f.settle(2);
    assert_eq!(fim_loss_answer(&f.db), Some(false), "a later pass, the root still not watched");
    std::fs::remove_file(t.join("e")).unwrap();
    std::fs::rename(t.join("e-real"), t.join("e")).unwrap();
    restart(&mut f);
    f.settle(2);
    assert_eq!(fim_loss_answer(&f.db), None);
    // The rich record no longer names it; the short one still says false: the hole's gap
    // rows latched `source_loss`, which waits for the manager's acknowledgement (no spool here).
    assert_eq!(said(&f.db, f.now), (Some(Value::Bool(false)), None));
}

/// A recovery scan that could not list a folder is not recovery evidence,
/// proves no deletion, is counted and latched with its own cause; a later good scan delivers
/// what the failed one missed before `fim_loss` says recovered.
#[test]
fn a_listing_error_in_a_recovery_scan_is_not_a_whole_pass() {
    let failing = Arc::new(AtomicBool::new(false));
    let fault = {
        let failing = Arc::clone(&failing);
        move || -> spud_agent::fim_watch::ReadFault {
            let failing = Arc::clone(&failing);
            Box::new(move |at: FaultAt, rel: &[u8]| at == FaultAt::ScanList && rel == b"sub" && failing.load(Ordering::SeqCst))
        }
    };
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 2)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d/sub")).unwrap();
            write(&t.join("d/sub/kept"), b"x");
            roots(t)
        },
        |_| {},
    );
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), roots(f.tree.path())).unwrap().with_read_fault(fault());
    f.settle(2);
    // A loss.
    state::latch(&f.db, "fim_loss", f.now).unwrap();
    assert_eq!(fim_loss_answer(&f.db), None, "nothing known wrong");
    // The folder cannot be listed; a file is added there meanwhile, unseen by the watch (the
    // sensor is stopped and starts again).
    failing.store(true, Ordering::SeqCst);
    write(&f.tree.path().join("d/sub/new"), b"y");
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), roots(f.tree.path())).unwrap().with_read_fault(fault());
    let n = f.changes().len();
    f.settle(3);
    assert_eq!(fim_loss_answer(&f.db), Some(false), "a scan that could not list a folder");
    assert!(f.count("fim_scan_unread") >= 1 && f.count("fim_scan_unread_reads") >= 1);
    let gaps: i64 =
        f.db.query_row("SELECT count(*) FROM gaps WHERE reason='fim_scan_unread'", [], |r| r.get(0)).unwrap();
    assert!(gaps >= 1);
    let causes: i64 = f
        .db
        .query_row("SELECT count FROM fim_loss_causes WHERE reason='fim_scan_unread'", [], |r| r.get(0))
        .unwrap();
    assert!(causes >= 1);
    assert!(!has(&f.since(n), "deleted", "sub/kept"), "absence proves nothing: {:?}", f.since(n));
    assert!(!has(&f.since(n), "created", "sub/new"));
    // Listed again: the next scan reads it and sends what was missed; then nothing is known
    // wrong (and nothing is claimed).
    failing.store(false, Ordering::SeqCst);
    f.now += 13 * 3600 * 1000;
    f.settle(3);
    assert!(has(&f.since(n), "created", "sub/new"), "{:?}", f.since(n));
    assert_eq!(fim_loss_answer(&f.db), None);
}

/// The spool refuses a recovery scan's batch. The entries go back to the
/// scan; the scan does not finish without them; the next steps send them each once. `fim_loss`
/// never says recovered meanwhile.
#[test]
fn a_refused_batch_of_a_recovery_scan_is_sent_again_before_recovery() {
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            roots(t)
        },
        |c| c.scan_batch = 4,
    );
    f.settle(2);
    state::latch(&f.db, "fim_loss", f.now).unwrap();
    // Files made while the sensor was stopped: only its next scan can find them.
    for i in 0..10 {
        write(&f.tree.path().join(format!("d/f{i:02}")), b"x");
    }
    let mut cfg = PackConfig::new(&"ab".repeat(32));
    cfg.scan_batch = 4;
    f.pack = FimPack::new(cfg, roots(f.tree.path())).unwrap();
    let n = f.changes().len();
    f.sink.fail_next = Some(spud_agent::event::SinkError::Full);
    assert!(f.pack.step(&f.db, &mut f.sink, f.now).is_err(), "the spool refused the step's records");
    assert_eq!(f.count("fim_scan_batches_given_back"), 1);
    assert_eq!(fim_loss_answer(&f.db), None);
    f.settle(4);
    let created: Vec<String> =
        f.since(n).into_iter().filter(|(c, _)| c == "created").map(|(_, p)| p).collect();
    for i in 0..10 {
        let p = format!("f{i:02}");
        assert_eq!(created.iter().filter(|c| **c == p).count(), 1, "{p} sent once: {created:?}");
    }
    assert_eq!(fim_loss_answer(&f.db), None);
}

/// The scan's listing succeeds, then reading one entry's metadata fails
/// (an I/O error). The scan is not whole: `fim_loss` says not recovered, the read is counted
/// and latched once per scan and root (`fim_scan_unread`), and no deletion is reported for
/// the entry it could not read. A later scan that reads it sends its change.
#[test]
fn an_entry_that_cannot_be_read_after_the_listing_makes_the_scan_not_whole() {
    let failing = Arc::new(AtomicBool::new(false));
    let fault = {
        let failing = Arc::clone(&failing);
        move || -> spud_agent::fim_watch::ReadFault {
            let failing = Arc::clone(&failing);
            Box::new(move |at: FaultAt, rel: &[u8]| {
                at == FaultAt::Observe && rel.starts_with(b"f") && failing.load(Ordering::SeqCst)
            })
        }
    };
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            write(&t.join("d/f1"), b"one");
            write(&t.join("d/f2"), b"two");
            roots(t)
        },
        |_| {},
    );
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), roots(f.tree.path())).unwrap().with_read_fault(fault());
    f.settle(2);
    state::latch(&f.db, "fim_loss", f.now).unwrap();
    assert_eq!(fim_loss_answer(&f.db), None);
    // Stopped; a file changes; started again with its entries unreadable after the listing.
    write(&f.tree.path().join("d/f1"), b"changed while stopped");
    failing.store(true, Ordering::SeqCst);
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), roots(f.tree.path())).unwrap().with_read_fault(fault());
    let n = f.changes().len();
    f.settle(3);
    assert_eq!(fim_loss_answer(&f.db), Some(false), "a scan that could not read an entry");
    assert!(f.count("fim_scan_unread_reads") >= 2, "both entries counted");
    let latched: i64 = f
        .db
        .query_row("SELECT count FROM fim_loss_causes WHERE reason='fim_scan_unread'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(latched, 1, "once for this scan and root");
    assert!(f.since(n).is_empty(), "no record, and no deletion: {:?}", f.since(n));
    // Readable again: the next scan sends the change; nothing known wrong after it.
    failing.store(false, Ordering::SeqCst);
    f.now += 13 * 3600 * 1000;
    f.settle(3);
    assert!(has(&f.since(n), "modified", "f1"), "{:?}", f.since(n));
    assert!(!has(&f.since(n), "deleted", "f2"));
    assert_eq!(fim_loss_answer(&f.db), None);
}

/// Making the watches, the listing of a folder fails (an I/O error),
/// while the scan's own listing right after succeeds. The child folder below has no watch and
/// no hole: the sensor knows the watch is not whole (`fim_loss` not recovered), counts the
/// read, records a gap and latches `fim_watch_unread` once for that establishment and root.
/// A later establishment that succeeds makes the watch known whole again.
#[test]
fn a_watch_that_could_not_be_made_in_full_is_known_not_whole() {
    let failing = Arc::new(AtomicBool::new(false));
    let fault = {
        let failing = Arc::clone(&failing);
        move || -> spud_agent::fim_watch::ReadFault {
            let failing = Arc::clone(&failing);
            Box::new(move |at: FaultAt, rel: &[u8]| {
                at == FaultAt::WatchList && (rel == b"sub" || rel == b"other") && failing.load(Ordering::SeqCst)
            })
        }
    };
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 3)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d/sub/deep")).unwrap();
            std::fs::create_dir_all(t.join("d/other")).unwrap();
            roots(t)
        },
        |_| {},
    );
    f.settle(2);
    state::latch(&f.db, "fim_loss", f.now).unwrap();
    failing.store(true, Ordering::SeqCst);
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), roots(f.tree.path())).unwrap().with_read_fault(fault());
    f.settle(2);
    assert!(f.holes().is_empty(), "no hole for the unwatched child: {:?}", f.holes());
    assert_eq!(fim_loss_answer(&f.db), Some(false), "the watch is known not whole");
    // Two folders failed in each establishment (the start's, and the first scan's re-watch):
    // each read counted, one gap and one latch per establishment.
    let gaps: i64 =
        f.db.query_row("SELECT count(*) FROM gaps WHERE reason='fim_watch_unread'", [], |r| r.get(0)).unwrap();
    let latched: i64 = f
        .db
        .query_row("SELECT count FROM fim_loss_causes WHERE reason='fim_watch_unread'", [], |r| r.get(0))
        .unwrap();
    assert!(gaps >= 1);
    assert_eq!(latched, gaps, "one latch per establishment");
    assert_eq!(f.count("fim_watch_unread_reads"), 2 * gaps as u64, "every failed read counted");
    // A change in the unwatched child is not seen in real time.
    let n = f.changes().len();
    write(&f.tree.path().join("d/sub/deep/new"), b"x");
    f.settle(2);
    assert!(!has(&f.since(n), "created", "sub/deep/new"), "unwatched: {:?}", f.since(n));
    // The next establishment (the next scan of the root) succeeds: known whole again.
    failing.store(false, Ordering::SeqCst);
    f.now += 13 * 3600 * 1000;
    f.settle(3);
    assert!(has(&f.since(n), "created", "sub/deep/new"), "the scan finds it: {:?}", f.since(n));
    assert_eq!(fim_loss_answer(&f.db), None);
    let n = f.changes().len();
    write(&f.tree.path().join("d/sub/deep/newer"), b"x");
    f.settle(2);
    assert!(has(&f.since(n), "created", "sub/deep/newer"), "watched again: {:?}", f.since(n));
}

/// `fim_known_broken` for the tests below, and the stored outcome of the last re-read.
fn episode(db: &spud_store::Db) -> Option<String> {
    db.query_row("SELECT last_episode FROM fim_loss_state", [], |r| r.get(0)).unwrap()
}

/// A re-read after lost events that did not finish (cut by a stop, late,
/// cut short) makes `fim_loss` say not recovered; once every root has had a scan that began
/// after it ended and finished whole, a full scan has stood in for it: no answer any more
/// (never "recovered"), and the latch and its history stay.
#[test]
fn a_failed_reread_is_covered_by_a_later_full_scan() {
    let roots = |t: &Path| {
        std::fs::create_dir_all(t.join("d")).unwrap();
        std::fs::create_dir_all(t.join("e")).unwrap();
        vec![dir_root("d", &t.join("d"), 1), dir_root("e", &t.join("e"), 1)]
    };
    let slow = |c: &mut PackConfig| {
        c.max_dirty = 4;
        c.scan_batch = 1;
    };
    let pack = |t: &Path| {
        let mut c = PackConfig::new(&"ab".repeat(32));
        slow(&mut c);
        FimPack::new(c, vec![dir_root("d", &t.join("d"), 1), dir_root("e", &t.join("e"), 1)]).unwrap()
    };
    let half_day = 12 * 3600 * 1000 + 1;
    // Cut by a stop: a loss, its re-read under way, the sensor stopped and started again.
    let mut f = Fx::build(roots, slow);
    f.settle(3);
    for i in 0..12 {
        write(&f.tree.path().join(format!("d/f{i:02}")), b"x");
    }
    f.step();
    f.pack = pack(f.tree.path());
    f.now += 1100;
    f.step();
    assert_eq!(episode(&f.db).as_deref(), Some("open_at_start"));
    assert_eq!(fim_loss_answer(&f.db), Some(false));
    // The start's own scans read every root whole: they began after the failure.
    f.settle(30);
    assert_eq!(episode(&f.db).as_deref(), Some("covered"));
    assert_eq!(fim_loss_answer(&f.db), None, "a full scan stood in for the re-read: no answer");
    assert!(state::latches(&f.db).unwrap().contains(&"fim_loss".to_owned()), "the latch stays");
    assert_eq!(f.count("fim_loss_unrecovered"), 1, "and its count");
    // Late: the re-read under way an hour after the loss; only a scan begun later covers it.
    let mut f = Fx::build(roots, slow);
    f.settle(3);
    for i in 0..12 {
        write(&f.tree.path().join(format!("d/f{i:02}")), b"x");
    }
    f.step();
    f.now += spud_agent::fim_watch::LOSS_RECOVERY_MS;
    f.step();
    assert_eq!(episode(&f.db).as_deref(), Some("late"));
    assert_eq!(fim_loss_answer(&f.db), Some(false));
    f.settle(30);
    assert_eq!(fim_loss_answer(&f.db), Some(false), "the scans under way began before it ended");
    f.now += half_day;
    f.settle(40);
    assert_eq!(episode(&f.db).as_deref(), Some("covered"));
    assert_eq!(fim_loss_answer(&f.db), None);
    // Cut short: the re-read's listing is over a folder's entry bound.
    let mut f = Fx::build(roots, |c| {
        slow(c);
        c.max_dir_entries = 8;
    });
    f.settle(3);
    for i in 0..12 {
        write(&f.tree.path().join(format!("d/f{i:02}")), b"x");
    }
    f.settle(30);
    assert_eq!(episode(&f.db).as_deref(), Some("cut_short"));
    assert_eq!(fim_loss_answer(&f.db), Some(false));
    // Removed while the sensor is stopped (no event, so no new loss and re-read), then started.
    for i in 0..12 {
        std::fs::remove_file(f.tree.path().join(format!("d/f{i:02}"))).unwrap();
    }
    let mut c = PackConfig::new(&"ab".repeat(32));
    slow(&mut c);
    c.max_dir_entries = 8;
    f.pack = FimPack::new(c, vec![dir_root("d", &f.tree.path().join("d"), 1), dir_root("e", &f.tree.path().join("e"), 1)])
        .unwrap();
    f.now += half_day;
    f.settle(40);
    assert_eq!(f.count("fim_loss_recovered"), 0, "no new loss re-read: the scan covered it");
    assert_eq!(episode(&f.db).as_deref(), Some("covered"));
    assert_eq!(fim_loss_answer(&f.db), None);
}

/// A folder loses its search permission after a good listing and before
/// its entries are looked at. That folder (not each entry) is a hole, nothing under it is
/// reported gone, and the hole ends when the folder can be watched again.
#[test]
fn a_folder_closed_after_the_listing_is_a_hole_not_a_loss() {
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 2)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d/sub")).unwrap();
            for n in ["a", "b", "c"] {
                write(&t.join("d/sub").join(n), b"x");
            }
            roots(t)
        },
        |c| c.scan_batch = 1,
    );
    f.settle(3);
    let sub = f.tree.path().join("d/sub");
    let mut c = PackConfig::new(&"ab".repeat(32));
    c.scan_batch = 1;
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap();
    let n = f.changes().len();
    // The start: watches made and the listing read, one entry looked at.
    f.step();
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o644)).unwrap();
    if std::fs::metadata(sub.join("a")).is_ok() {
        // Every permission: nothing can be closed to this test.
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    f.settle(10);
    assert_eq!(f.holes(), vec![("d".to_owned(), "fim_watch_unresolvable".to_owned())]);
    let hole: Vec<u8> = f.db.query_row("SELECT rel FROM fim_watch_holes", [], |r| r.get(0)).unwrap();
    assert_eq!(hole, b"sub".to_vec(), "the closed folder, not each entry");
    assert!(!f.since(n).iter().any(|(c, p)| c == "deleted" && p.starts_with("sub/")), "{:?}", f.since(n));
    // Open again: watched at the next scan, the hole ends.
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();
    f.now += 13 * 3600 * 1000;
    f.settle(10);
    assert!(f.holes().is_empty(), "{:?}", f.holes());
    assert!(!f.since(n).iter().any(|(c, _)| c == "deleted"), "{:?}", f.since(n));
}

/// A path seen by an event cannot be read; it stays pending and is tried
/// again (5 reads, 1 to 8 s apart). Readable again with no further event: the change is sent.
/// Unreadable on every try: the loss is recorded (a gap, a latch with `fim_event_unread`), the
/// root is read again at once (that read, still failing, is not whole), and the root's next
/// scan sends the change once it can be read.
#[test]
fn a_change_whose_read_fails_is_tried_again_or_its_loss_recorded() {
    let failing = Arc::new(AtomicBool::new(false));
    let fault = {
        let failing = Arc::clone(&failing);
        move || -> spud_agent::fim_watch::ReadFault {
            let failing = Arc::clone(&failing);
            Box::new(move |at: FaultAt, rel: &[u8]| at == FaultAt::Observe && rel == b"f" && failing.load(Ordering::SeqCst))
        }
    };
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            write(&t.join("d/f"), b"one");
            roots(t)
        },
        |_| {},
    );
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), roots(f.tree.path())).unwrap().with_read_fault(fault());
    f.settle(2);
    // Tried again: the read fails twice, then works with no new event.
    let n = f.changes().len();
    failing.store(true, Ordering::SeqCst);
    write(&f.tree.path().join("d/f"), b"two");
    f.settle(1);
    f.now += 1500;
    f.step();
    assert!(f.since(n).is_empty() && f.pack.dirty_count() == 1, "still pending: {:?}", f.since(n));
    failing.store(false, Ordering::SeqCst);
    f.now += 5_000;
    f.settle(1);
    assert!(has(&f.since(n), "modified", "f"), "{:?}", f.since(n));
    assert_eq!(f.count("fim_event_unread_paths"), 0);
    // Never readable on its tries: the loss is recorded; the root's read soon after sends it.
    let n = f.changes().len();
    failing.store(true, Ordering::SeqCst);
    write(&f.tree.path().join("d/f"), b"three");
    for _ in 0..12 {
        f.now += 4_000;
        f.step();
    }
    assert_eq!(f.count("fim_event_unread_paths"), 1);
    let gaps: i64 =
        f.db.query_row("SELECT count(*) FROM gaps WHERE reason='fim_event_unread'", [], |r| r.get(0)).unwrap();
    assert_eq!(gaps, 1);
    // The root is read again (soon, not in 12 hours); still unreadable, that scan is not whole.
    f.settle(3);
    assert_eq!(fim_loss_answer(&f.db), Some(false), "the root's scan could not read it either");
    // Readable again: the loss stays recorded; the root's next scheduled scan sends it.
    failing.store(false, Ordering::SeqCst);
    f.now += 13 * 3600 * 1000;
    f.settle(4);
    assert!(has(&f.since(n), "modified", "f"), "the next scan sends it: {:?}", f.since(n));
    assert_eq!(fim_loss_answer(&f.db), None);
}

/// A folder moved in with folders inside it; listing it while its watch
/// is made fails. Counted, a gap and `fim_watch_unread`, the root's watch known not whole, and
/// the root's watches are made again soon (not at the next 12-hour scan): then a change in a
/// folder inside it is seen as it happens.
#[test]
fn a_moved_in_folder_whose_listing_fails_is_watched_again_soon() {
    let failing = Arc::new(AtomicBool::new(false));
    let fault = {
        let failing = Arc::clone(&failing);
        move || -> spud_agent::fim_watch::ReadFault {
            let failing = Arc::clone(&failing);
            Box::new(move |at: FaultAt, rel: &[u8]| at == FaultAt::WatchList && rel == b"new" && failing.load(Ordering::SeqCst))
        }
    };
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 3)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            std::fs::create_dir_all(t.join("staging/new/inner")).unwrap();
            write(&t.join("staging/new/inner/x"), b"x");
            roots(t)
        },
        |_| {},
    );
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), roots(f.tree.path())).unwrap().with_read_fault(fault());
    f.settle(2);
    state::latch(&f.db, "fim_loss", f.now).unwrap();
    failing.store(true, Ordering::SeqCst);
    std::fs::rename(f.tree.path().join("staging/new"), f.tree.path().join("d/new")).unwrap();
    f.now += 1100;
    f.step();
    failing.store(false, Ordering::SeqCst);
    // The new folder's listing, and the root's watches made again in the same step: each counted.
    assert!(f.count("fim_watch_unread_reads") >= 1);
    let whole: Option<bool> =
        f.db.query_row("SELECT watch_whole FROM fim_roots WHERE root_id='d'", [], |r| r.get(0)).unwrap();
    assert_eq!(whole, Some(false));
    assert_eq!(fim_loss_answer(&f.db), Some(false));
    // Soon (minutes, not 12 hours): the root's watches are made again. Two failed in that
    // step (the new folder's listing and the root's re-watch), so the wait has doubled once.
    f.now += 2 * spud_agent::fim_watch::REWATCH_MS;
    f.settle(3);
    let whole: Option<bool> =
        f.db.query_row("SELECT watch_whole FROM fim_roots WHERE root_id='d'", [], |r| r.get(0)).unwrap();
    assert_eq!(whole, Some(true));
    let n = f.docs().len();
    write(&f.tree.path().join("d/new/inner/y"), b"y");
    f.settle(2);
    let docs: Vec<Value> = f.docs().into_iter().skip(n).collect();
    let y = docs
        .iter()
        .find(|d| d.get("path").and_then(|p| p.get("value")).and_then(Value::as_str) == Some("new/inner/y"))
        .expect("seen");
    assert_ne!(y.get("settled").and_then(Value::as_str), Some("scan"), "seen as it happened: {y:?}");
}

/// The start reaches every root that left the pack, however many rows
/// come before it: a broken one beyond 1,024 earlier ids is cleared; the rows stay.
#[test]
fn the_start_clears_every_root_that_left_the_pack() {
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            vec![dir_root("d", &t.join("d"), 1)]
        },
        |_| {},
    );
    for i in 0..1100 {
        f.db.execute("INSERT INTO fim_roots(root_id,path) VALUES(?1,'/old')", [format!("a-{i:04}")]).unwrap();
    }
    f.db.execute_batch(
        "INSERT INTO fim_roots(root_id,path,last_scan_whole,watch_whole) VALUES('zz-gone','/old',0,0);
         INSERT INTO fim_watch_holes VALUES('zz-gone',x'61','fim_watch_failed',1);",
    )
    .unwrap();
    f.settle(2);
    let row: (Option<i64>, Option<i64>) = f
        .db
        .query_row("SELECT last_scan_whole,watch_whole FROM fim_roots WHERE root_id='zz-gone'", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(row, (None, None));
    assert!(f.holes().is_empty(), "{:?}", f.holes());
    assert!(!spud_agent::recovery::fim_known_broken(&f.db).unwrap());
    let rows: i64 = f.db.query_row("SELECT count(*) FROM fim_roots", [], |r| r.get(0)).unwrap();
    assert!(rows >= 1102, "history kept");
}

fn watch_whole(db: &spud_store::Db, root: &str) -> Option<bool> {
    db.query_row("SELECT watch_whole FROM fim_roots WHERE root_id=?1", [root], |r| r.get(0)).unwrap()
}

/// Watch evidence that no longer applies is invalidated. A failed folder
/// watch, then a start with real-time watching off: "does not apply" (null), and `fim_loss`
/// gets no answer with every path readable. A folder root whose watch failed, then the same id
/// as a file root: the same.
#[test]
fn watch_evidence_that_no_longer_applies_is_invalidated() {
    let failing = Arc::new(AtomicBool::new(true));
    let fault = {
        let failing = Arc::clone(&failing);
        move || -> spud_agent::fim_watch::ReadFault {
            let failing = Arc::clone(&failing);
            Box::new(move |at: FaultAt, rel: &[u8]| at == FaultAt::WatchList && rel == b"sub" && failing.load(Ordering::SeqCst))
        }
    };
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d/sub")).unwrap();
            write(&t.join("d/f"), b"x");
            vec![dir_root("d", &t.join("d"), 2)]
        },
        |_| {},
    );
    let d = f.tree.path().join("d");
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), vec![dir_root("d", &d, 2)]).unwrap().with_read_fault(fault());
    f.settle(2);
    assert_eq!(watch_whole(&f.db, "d"), Some(false));
    assert_eq!(fim_loss_answer(&f.db), Some(false));
    // Real-time watching off at the next start: no watch is made, the evidence does not apply.
    let mut c = PackConfig::new(&"ab".repeat(32));
    c.realtime = false;
    f.pack = FimPack::new(c, vec![dir_root("d", &d, 2)]).unwrap();
    f.settle(3);
    assert_eq!(watch_whole(&f.db, "d"), None);
    assert_eq!(fim_loss_answer(&f.db), None, "every path readable: nothing known wrong");
    // The failure again, then the same id as a file root.
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), vec![dir_root("d", &d, 2)]).unwrap().with_read_fault(fault());
    f.settle(2);
    assert_eq!(watch_whole(&f.db, "d"), Some(false));
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), vec![spec("d", "test", &d.join("f"), RootKind::File, true)])
        .unwrap()
        .with_read_fault(fault());
    f.settle(3);
    assert_eq!(watch_whole(&f.db, "d"), None);
    assert_eq!(fim_loss_answer(&f.db), None);
}

/// A failed read while hashing is told as a failed read, never as a
/// file that kept changing. (a) The look after the content was read fails: `unreadable`, and
/// the scan is not whole. (b) A hash spread over several steps whose content read fails:
/// `unreadable`. (c) Content that cannot be read with the metadata unchanged and a hash in the
/// baseline: no record (the old hash kept, as for a file that is metadata only now), but the
/// scan is not whole and it is counted.
#[test]
fn a_failed_read_while_hashing_is_unreadable_and_the_scan_not_whole() {
    let fault_at = Arc::new(std::sync::Mutex::new(None::<FaultAt>));
    let fault = {
        let fault_at = Arc::clone(&fault_at);
        move || -> spud_agent::fim_watch::ReadFault {
            let fault_at = Arc::clone(&fault_at);
            Box::new(move |at: FaultAt, rel: &[u8]| rel == b"big" && *fault_at.lock().unwrap() == Some(at))
        }
    };
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            write(&t.join("d/big"), &vec![b'a'; 300_000]);
            roots(t)
        },
        |_| {},
    );
    let pack = |t: &Path, step: u64| {
        let mut c = PackConfig::new(&"ab".repeat(32));
        c.hash_bytes_per_step = step;
        FimPack::new(c, roots(t)).unwrap().with_read_fault(fault())
    };
    f.pack = pack(f.tree.path(), 1 << 20);
    f.settle(3);
    let status_of = |f: &Fx, n: usize| -> Vec<String> {
        f.docs()
            .into_iter()
            .skip(n)
            .filter(|d| d.get("path").and_then(|p| p.get("value")).and_then(Value::as_str) == Some("big"))
            .map(|d| d.get("new").and_then(|n| n.get("hash_status")).and_then(Value::as_str).unwrap_or("").to_owned())
            .collect()
    };
    let scan_whole = |f: &Fx| -> Option<bool> {
        f.db.query_row("SELECT last_scan_whole FROM fim_roots WHERE root_id='d'", [], |r| r.get(0)).unwrap()
    };
    // (a) Changed while stopped; at the start's scan the look after the read fails.
    write(&f.tree.path().join("d/big"), &vec![b'b'; 300_001]);
    *fault_at.lock().unwrap() = Some(FaultAt::HashFinal);
    f.pack = pack(f.tree.path(), 1 << 20);
    let n = f.docs().len();
    f.settle(3);
    assert_eq!(status_of(&f, n), ["unreadable"], "a failed look, not a changing file");
    assert_eq!(scan_whole(&f), Some(false));
    // (b) Readable again, then a change hashed over several steps whose content read fails.
    *fault_at.lock().unwrap() = None;
    f.now += 13 * 3600 * 1000;
    f.settle(3);
    assert_eq!(scan_whole(&f), Some(true));
    f.pack = pack(f.tree.path(), 64 * 1024);
    f.settle(2);
    let n = f.docs().len();
    write(&f.tree.path().join("d/big"), &vec![b'c'; 300_002]);
    f.now += 1100;
    f.step();
    f.now += 1100;
    f.step();
    *fault_at.lock().unwrap() = Some(FaultAt::HashRead);
    f.settle(3);
    assert_eq!(status_of(&f, n), ["unreadable"], "a failed read during a spread hash");
    // (c) Unchanged, its content unreadable at a scan: no record, the scan not whole, counted.
    *fault_at.lock().unwrap() = None;
    f.pack = pack(f.tree.path(), 1 << 20);
    f.now += 13 * 3600 * 1000;
    f.settle(3);
    f.now += 13 * 3600 * 1000;
    f.settle(3);
    assert_eq!(scan_whole(&f), Some(true));
    let n = f.docs().len();
    let kept = f.count("fim_hash_kept_unread");
    *fault_at.lock().unwrap() = Some(FaultAt::HashRead);
    f.now += 13 * 3600 * 1000;
    f.settle(3);
    assert!(status_of(&f, n).is_empty(), "the old hash kept, no record");
    assert!(f.count("fim_hash_kept_unread") > kept);
    assert!(f.count("fim_scan_content_unread") >= 1);
    assert_eq!(scan_whole(&f), Some(false), "it proves nothing about the content");
}

/// The watches of several roots due again are made again one root a step.
#[test]
fn watches_due_again_are_made_one_root_a_step() {
    let failing = Arc::new(AtomicBool::new(true));
    let fault = {
        let failing = Arc::clone(&failing);
        move || -> spud_agent::fim_watch::ReadFault {
            let failing = Arc::clone(&failing);
            Box::new(move |at: FaultAt, rel: &[u8]| at == FaultAt::WatchList && rel == b"sub" && failing.load(Ordering::SeqCst))
        }
    };
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 2), dir_root("e", &t.join("e"), 2)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d/sub")).unwrap();
            std::fs::create_dir_all(t.join("e/sub")).unwrap();
            roots(t)
        },
        |_| {},
    );
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), roots(f.tree.path())).unwrap().with_read_fault(fault());
    f.settle(2);
    let before = f.count("fim_rewatch");
    f.now += spud_agent::fim_watch::REWATCH_MAX_MS;
    f.step();
    assert_eq!(f.count("fim_rewatch"), before + 1, "one root in this step");
    f.step();
    assert_eq!(f.count("fim_rewatch"), before + 2, "the other in the next");
}

/// The rich record's `fim_coverage`, built on the state as it is (`None`: absent).
fn coverage(db: &spud_store::Db, now: i64) -> Option<String> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,next_ms INTEGER NOT NULL DEFAULT 0,
            backoff_ms INTEGER NOT NULL DEFAULT 1000,status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0)",
    )
    .unwrap();
    let mut sink = MemorySink::with_capacity(1 << 20);
    spud_agent::health::runtime_report(db, &mut sink, now, true, &"03".repeat(32)).unwrap();
    let data = sink.documents().pop().unwrap().get("data").unwrap().clone();
    data.get("fim_coverage").map(spud_proto::canonical::to_string)
}

/// With no latch at all, a file whose content the sensor may not read
/// (its metadata readable and unchanged) is told in the delivered rich record, scan after scan,
/// as what is true now; readable again, the next whole scan clears it, and the counters of
/// what happened stay. The short record never carries it.
#[test]
fn a_standing_limit_of_coverage_is_told_without_a_latch() {
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            write(&t.join("d/open"), b"x");
            write(&t.join("d/closed"), b"y");
            vec![dir_root("d", &t.join("d"), 1)]
        },
        |_| {},
    );
    let closed = f.tree.path().join("d/closed");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&closed).is_ok() {
        // Every permission: nothing is closed to this test.
        return;
    }
    f.settle(3);
    let told = r#"{"by_cause":{"content_unread":1},"content_unread_files":1,"reader_deferred_files":0,"roots_not_whole":1}"#;
    for _ in 0..2 {
        f.now += 13 * 3600 * 1000;
        f.settle(3);
        assert_eq!(coverage(&f.db, f.now).as_deref(), Some(told));
    }
    assert!(state::latches(&f.db).unwrap().is_empty(), "nothing latched: {:?}", state::latches(&f.db).unwrap());
    let counted = f.count("fim_scan_content_unread");
    assert!(counted >= 2);
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o644)).unwrap();
    f.now += 13 * 3600 * 1000;
    f.settle(3);
    assert_eq!(coverage(&f.db, f.now), None, "whole again: absent");
    assert_eq!(f.count("fim_scan_content_unread"), counted, "the counter of what happened stays");
}

/// A path's real-time tries are used up while a scan of its root that
/// passed it is still under way. The request to read the root again survives that scan's end;
/// the reads come back with no further event; the re-read runs (at once here: no re-read ran
/// in the last five minutes) and sends the change.
#[test]
fn a_requested_reread_survives_the_end_of_the_scan_under_way() {
    let failing = Arc::new(AtomicBool::new(false));
    let fault = {
        let failing = Arc::clone(&failing);
        move || -> spud_agent::fim_watch::ReadFault {
            let failing = Arc::clone(&failing);
            Box::new(move |at: FaultAt, rel: &[u8]| at == FaultAt::Observe && rel == b"f" && failing.load(Ordering::SeqCst))
        }
    };
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            write(&t.join("d/f"), b"one");
            for i in 0..30 {
                write(&t.join(format!("d/g{i:02}")), b"x");
            }
            roots(t)
        },
        |_| {},
    );
    f.settle(3);
    let mut c = PackConfig::new(&"ab".repeat(32));
    c.scan_batch = 1;
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_read_fault(fault());
    failing.store(true, Ordering::SeqCst);
    let n = f.changes().len();
    // The start's scan begins; the file changes; its reads fail until its tries are used up.
    f.step();
    write(&f.tree.path().join("d/f"), b"two");
    let mut scanning_at_give_up = false;
    for _ in 0..200 {
        f.now += 2_000;
        let r = f.step();
        if f.count("fim_event_unread_paths") == 1 && !scanning_at_give_up {
            scanning_at_give_up = r.scanning;
        }
        if f.count("fim_event_unread_paths") == 1 && !r.scanning {
            break;
        }
    }
    assert!(scanning_at_give_up, "given up while the scan was under way");
    assert!(!has(&f.since(n), "modified", "f"));
    // Readable again, no further event: the request survived the scan's end.
    failing.store(false, Ordering::SeqCst);
    f.settle(4);
    assert!(has(&f.since(n), "modified", "f"), "{:?}", f.since(n));
    assert_eq!(f.count("fim_event_rereads"), 1);
}

/// Many lost paths of one root share one window: the first asks a re-read
/// at once; every one that comes in the next five minutes shares the next re-read at the end of
/// those five minutes, counted from the start of the last re-read, never moved by more paths.
#[test]
fn many_lost_paths_share_one_reread_window() {
    let fault = || -> spud_agent::fim_watch::ReadFault {
        Box::new(|at: FaultAt, rel: &[u8]| at == FaultAt::Observe && rel.starts_with(b"f"))
    };
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            for i in 0..10 {
                write(&t.join(format!("d/f{i}")), b"x");
            }
            roots(t)
        },
        |_| {},
    );
    f.settle(3);
    f.pack = FimPack::new(PackConfig::new(&"ab".repeat(32)), roots(f.tree.path())).unwrap().with_read_fault(fault());
    f.settle(3);
    let start = f.now;
    let mut written = 0;
    let mut second_at = None;
    // Seven minutes in steps of 2 s; a file changes every 30 s in the first four minutes.
    while f.now < start + 7 * 60_000 {
        if written < 10 && f.now >= start + written as i64 * 30_000 {
            write(&f.tree.path().join(format!("d/f{written}")), b"y");
            written += 1;
        }
        f.now += 2_000;
        f.step();
        if second_at.is_none() && f.count("fim_event_rereads") == 2 {
            second_at = Some(f.now - start);
        }
    }
    assert!(f.count("fim_event_unread_paths") >= 9, "{}", f.count("fim_event_unread_paths"));
    assert_eq!(f.count("fim_event_rereads"), 2, "one re-read at once, one for all the rest");
    let second = second_at.expect("the second re-read ran");
    assert!(second <= 30_000 + spud_agent::fim_watch::EVENT_UNREAD_RESCAN_MS, "{second} ms: not pushed on by more paths");
}

fn last_scan(db: &spud_store::Db, root: &str) -> Option<i64> {
    db.query_row("SELECT last_scan_ms FROM fim_roots WHERE root_id=?1", [root], |r| r.get(0)).unwrap()
}

/// Re-reads that keep being asked for a slow root A cannot hold back an
/// overdue scheduled scan of root B for ever: once B is overdue by more than SCAN_OVERDUE_MS
/// (10 minutes) it starts at the next scan start, and A's requests are still served.
#[test]
fn an_overdue_scan_gets_its_turn_against_repeated_rereads() {
    let fault = || -> spud_agent::fim_watch::ReadFault {
        Box::new(|at: FaultAt, rel: &[u8]| at == FaultAt::Observe && rel.starts_with(b"lost"))
    };
    let roots = |t: &Path| vec![dir_root("a", &t.join("a"), 1), dir_root("b", &t.join("b"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("a")).unwrap();
            std::fs::create_dir_all(t.join("b")).unwrap();
            for i in 0..300 {
                write(&t.join(format!("a/f{i:03}")), b"x");
            }
            write(&t.join("b/one"), b"x");
            roots(t)
        },
        |_| {},
    );
    let mut c = PackConfig::new(&"ab".repeat(32));
    c.scan_batch = 1;
    c.scan_interval_ms = 60_000;
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_read_fault(fault());
    // Two hours in 2-second steps; a lost path in A every 30 s keeps re-reads of A asked for,
    // and A's scan (300 entries, one a step) takes about 10 minutes, longer than the window.
    let start = f.now;
    let mut b_scans: Vec<i64> = Vec::new();
    let mut k = 0;
    while f.now < start + 2 * 3600 * 1000 {
        if (f.now - start) % 30_000 < 2_000 {
            write(&f.tree.path().join(format!("a/lost{k}")), b"y");
            k += 1;
        }
        f.now += 2_000;
        f.step();
        if let Some(t) = last_scan(&f.db, "b")
            && b_scans.last() != Some(&t)
        {
            b_scans.push(t);
        }
    }
    assert!(f.count("fim_event_rereads") >= 3, "A's requests served: {}", f.count("fim_event_rereads"));
    // B's scan comes back while A keeps being asked for: never more than its interval, the
    // overdue bound and one of A's scans (about 10 minutes) apart.
    assert!(b_scans.len() >= 3, "{b_scans:?}");
    let longest = b_scans.windows(2).map(|w| w[1] - w[0]).max().unwrap();
    let bound = 60_000 + spud_agent::fim_watch::SCAN_OVERDUE_MS + 15 * 60_000;
    assert!(longest <= bound, "{longest} ms > {bound} ms: {b_scans:?}");
}

/// A scan does not finish while a hash it owns still runs; a content read
/// that fails in that hash belongs to that scan (not whole, `content_unread`), and a read that
/// fails in its second look too (`unread`). The delivered `fim_coverage` follows: told while the
/// failure lasts, scan after scan; absent after a good re-read.
#[test]
fn a_failed_spread_hash_belongs_to_its_scan_and_coverage_follows() {
    for cause in ["content_unread", "unread"] {
        let fault_on = Arc::new(AtomicBool::new(false));
        let fault = {
            let fault_on = Arc::clone(&fault_on);
            move || -> spud_agent::fim_watch::ReadFault {
                let fault_on = Arc::clone(&fault_on);
                Box::new(move |at: FaultAt, rel: &[u8]| {
                    rel == b"big"
                        && fault_on.load(Ordering::SeqCst)
                        && (at == FaultAt::HashRead || (cause == "unread" && at == FaultAt::Observe))
                })
            }
        };
        let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
        let mut f = Fx::build(
            |t| {
                std::fs::create_dir_all(t.join("d")).unwrap();
                write(&t.join("d/big"), &vec![b'a'; 300_000]);
                write(&t.join("d/small"), b"x");
                roots(t)
            },
            |_| {},
        );
        f.settle(3);
        let pack = |t: &Path| {
            let mut c = PackConfig::new(&"ab".repeat(32));
            c.hash_bytes_per_step = 64 * 1024;
            FimPack::new(c, roots(t)).unwrap().with_read_fault(fault())
        };
        // Changed while stopped: the start's scan hashes it over several steps.
        write(&f.tree.path().join("d/big"), &vec![b'b'; 300_001]);
        f.pack = pack(f.tree.path());
        let r = f.step();
        assert!(r.scanning);
        // The scan's list is done, its hash of `big` still runs: the scan stays open (before, it
        // finished here and a later failure fell to the root's stored result).
        f.now += 1_100;
        let r = f.step();
        assert!(r.scanning, "{cause}: open while its own hash runs");
        // The read now fails.
        fault_on.store(true, Ordering::SeqCst);
        for _ in 0..10 {
            f.now += 1_100;
            f.step();
        }
        let c = coverage(&f.db, f.now).unwrap_or_else(|| panic!("{cause}: told"));
        assert!(c.contains(&format!(r#""{cause}":1"#)), "{cause}: {c}");
        // Continued failure: the next scan reads it itself and still cannot.
        f.now += 13 * 3600 * 1000;
        f.settle(6);
        assert!(coverage(&f.db, f.now).is_some_and(|c| c.contains(&format!(r#""{cause}":1"#))), "{cause}: still");
        // A good re-read: absent.
        fault_on.store(false, Ordering::SeqCst);
        f.now += 13 * 3600 * 1000;
        f.settle(6);
        assert_eq!(coverage(&f.db, f.now), None, "{cause}: whole again");
    }
}

/// Coverage is current only when written by this very run. After a restart nothing stored counts until this run's own scan of the root has
/// finished: not after a rollback where the older build's scan wrote exactly the same time, and
/// not after a restored state file. Both ways: a repaired root and a newly limited one.
#[test]
fn coverage_from_before_this_run_is_not_known_until_its_own_scan() {
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            write(&t.join("d/closed"), b"y");
            for i in 0..20 {
                write(&t.join(format!("d/f{i:02}")), b"x");
            }
            vec![dir_root("d", &t.join("d"), 1)]
        },
        |_| {},
    );
    let closed = f.tree.path().join("d/closed");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&closed).is_ok() {
        return;
    }
    let d = f.tree.path().join("d");
    let slow_pack = |d: &Path| {
        let mut c = PackConfig::new(&"ab".repeat(32));
        c.scan_batch = 1;
        FimPack::new(c, vec![dir_root("d", d, 1)]).unwrap()
    };
    f.settle(3);
    assert!(coverage(&f.db, f.now).is_some(), "told by this run");
    state::latch(&f.db, "fim_loss", f.now).unwrap();
    assert_eq!(fim_loss_answer(&f.db), Some(false));
    // (a) Rolled back: the file is readable again; the older build finishes a scan writing
    // exactly the time this build wrote. Re-upgraded (a new run): not known until its scan.
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o644)).unwrap();
    f.db.execute("UPDATE fim_roots SET entries=entries WHERE root_id='d'", []).unwrap();
    f.pack = slow_pack(&d);
    f.now += 2_000;
    let r = f.step();
    assert!(r.scanning, "this run's scan under way");
    assert_eq!(coverage(&f.db, f.now), None, "not known: written before this run");
    assert_eq!(fim_loss_answer(&f.db), None, "no answer on that root's account");
    f.settle(20);
    assert_eq!(coverage(&f.db, f.now), None, "this run's scan: whole");
    // (b) A state file restored from when the root was limited, then started: the restored
    // limit is not known until this run's scan, which then says what is true (limited again).
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    f.now += 13 * 3600 * 1000;
    f.settle(20);
    let told = coverage(&f.db, f.now);
    assert!(told.is_some());
    let saved = private();
    let copy = saved.path().join(state::STATE_DB_NAME);
    f.db.execute_batch(&format!("VACUUM INTO '{}'", copy.display())).unwrap();
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o600)).unwrap();
    // Repaired since; the restored file still says limited.
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o644)).unwrap();
    f.db = state::open_state(saved.path(), f.now).unwrap();
    f.pack = slow_pack(&d);
    f.now += 2_000;
    f.step();
    assert_eq!(coverage(&f.db, f.now), None, "restored, not known");
    f.settle(20);
    assert_eq!(coverage(&f.db, f.now), None, "this run's scan: whole");
    // And the other way: restored whole, limited now: told after this run's scan.
    let saved2 = private();
    let copy2 = saved2.path().join(state::STATE_DB_NAME);
    f.db.execute_batch(&format!("VACUUM INTO '{}'", copy2.display())).unwrap();
    std::fs::set_permissions(&copy2, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    f.db = state::open_state(saved2.path(), f.now).unwrap();
    f.pack = slow_pack(&d);
    f.now += 2_000;
    f.step();
    assert_eq!(coverage(&f.db, f.now), None, "restored whole: not known either");
    f.settle(20);
    assert!(coverage(&f.db, f.now).is_some_and(|c| c.contains(r#""content_unread":1"#)));
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o644)).unwrap();
}

/// A member of the rich record built on the state as it is.
fn rich_member(db: &spud_store::Db, now: i64, name: &str) -> Option<Value> {
    coverage(db, now);
    let mut sink = MemorySink::with_capacity(1 << 20);
    spud_agent::health::runtime_report(db, &mut sink, now, true, &"03".repeat(32)).unwrap();
    sink.documents().pop().unwrap().get("data").unwrap().get(name).cloned()
}

/// An event makes the path dirty after a scan-owned hash started; the
/// hash's content read fails, and separately its look after it: the failure still reaches the
/// scan that owns the read (not whole), whatever the event does; coverage stays through the
/// continued failure and clears after a good scan.
#[test]
fn a_failure_reaches_the_owning_scan_even_after_an_event() {
    for cause in ["content_unread", "unread"] {
        let fault_on = Arc::new(AtomicBool::new(false));
        let fault = {
            let fault_on = Arc::clone(&fault_on);
            move || -> spud_agent::fim_watch::ReadFault {
                let fault_on = Arc::clone(&fault_on);
                Box::new(move |at: FaultAt, rel: &[u8]| {
                    rel == b"big"
                        && fault_on.load(Ordering::SeqCst)
                        && (at == FaultAt::HashRead || (cause == "unread" && at == FaultAt::Observe))
                })
            }
        };
        let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
        let mut f = Fx::build(
            |t| {
                std::fs::create_dir_all(t.join("d")).unwrap();
                write(&t.join("d/big"), &vec![b'a'; 300_000]);
                roots(t)
            },
            |_| {},
        );
        f.settle(3);
        write(&f.tree.path().join("d/big"), &vec![b'b'; 300_001]);
        let mut c = PackConfig::new(&"ab".repeat(32));
        c.hash_bytes_per_step = 64 * 1024;
        f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_read_fault(fault());
        assert!(f.step().scanning, "the scan's hash of `big` under way");
        // An event on the path, then the read fails.
        std::fs::set_permissions(f.tree.path().join("d/big"), std::fs::Permissions::from_mode(0o640)).unwrap();
        fault_on.store(true, Ordering::SeqCst);
        for _ in 0..12 {
            f.now += 1_100;
            f.step();
        }
        let c = coverage(&f.db, f.now).unwrap_or_else(|| panic!("{cause}: the owning scan is not whole"));
        assert!(c.contains(&format!(r#""{cause}":1"#)), "{cause}: {c}");
        f.now += 13 * 3600 * 1000;
        f.settle(6);
        assert!(coverage(&f.db, f.now).is_some_and(|c| c.contains(&format!(r#""{cause}":1"#))), "{cause}: continued");
        fault_on.store(false, Ordering::SeqCst);
        f.now += 13 * 3600 * 1000;
        f.settle(6);
        assert_eq!(coverage(&f.db, f.now), None, "{cause}: a good scan");
    }
}

/// A scan waiting for a hash it owns, while events keep coming: the hash makes progress (oldest hash first), the record tells the open
/// scan once it is open longer than 10 minutes (`fim_scan_open`), and 30 minutes after it
/// started (`SCAN_LIMIT_MS`) the scan ends not whole (`hash_unfinished`), its hash dropped;
/// another root's scan then starts.
#[test]
fn a_scan_waiting_for_its_hashes_is_told_and_ends_within_its_limit() {
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1), dir_root("e", &t.join("e"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            std::fs::create_dir_all(t.join("e")).unwrap();
            write(&t.join("d/big"), &vec![b'a'; 4 << 20]);
            write(&t.join("e/one"), b"x");
            roots(t)
        },
        |_| {},
    );
    f.settle(3);
    write(&f.tree.path().join("d/big"), &vec![b'b'; (4 << 20) + 1]);
    let mut c = PackConfig::new(&"ab".repeat(32));
    // 64 KiB a minute: the 4 MiB file would need about an hour.
    c.hash_bytes_per_minute = 64 * 1024;
    c.hash_bytes_per_step = 64 * 1024;
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_monotonic_clock(f.mono_clock());
    let start = f.now;
    let e_before = last_scan(&f.db, "e");
    let hashed_before = f.count("fim_hashed_bytes");
    let mut told = None;
    let mut k = 0;
    while f.now < start + 36 * 60_000 {
        // Event work keeps arriving in the same root.
        if (f.now - start) % 20_000 < 2_000 {
            write(&f.tree.path().join(format!("d/small{k}")), b"y");
            k += 1;
        }
        f.now += 2_000;
        f.step();
        if told.is_none() && f.now - start > 11 * 60_000 && f.now - start < 14 * 60_000 {
            told = rich_member(&f.db, f.now, "fim_scan_open");
        }
    }
    let told = told.expect("the open scan told between 10 and 15 minutes");
    assert_eq!(told.get("root_id").and_then(Value::as_str), Some("d"));
    assert!(told.get("open_s").and_then(Value::as_u64).is_some_and(|s| s > 600), "{told:?}");
    assert!(f.count("fim_hashed_bytes") > hashed_before + 64 * 1024, "the scan's hash made progress");
    assert_eq!(f.count("fim_scan_hash_unfinished"), 1, "ended at its limit, its hash dropped");
    assert!(coverage(&f.db, f.now).is_some_and(|c| c.contains(r#""hash_unfinished":1"#)), "{:?}", coverage(&f.db, f.now));
    assert_ne!(last_scan(&f.db, "e"), e_before, "another root's scan started and finished");
    assert_eq!(rich_member(&f.db, f.now, "fim_scan_open"), None, "no scan open that long now");
}

/// Two roots, `d` (scanned) and `e` (where events keep coming). `d/big` changed while
/// the sensor was stopped, so its scan must read it; every step a 64 KiB event file in `e`
/// asks for the step's whole byte allowance.
fn under_event_pressure(big: &[u8], tune: impl Fn(&mut PackConfig)) -> Fx {
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1), dir_root("e", &t.join("e"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            std::fs::create_dir_all(t.join("e")).unwrap();
            write(&t.join("d/big"), &vec![b'a'; big.len()]);
            roots(t)
        },
        |_| {},
    );
    f.settle(3);
    write(&f.tree.path().join("d/big"), big);
    let mut c = PackConfig::new(&"ab".repeat(32));
    c.hash_bytes_per_step = 64 * 1024;
    tune(&mut c);
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_monotonic_clock(f.mono_clock());
    f
}

/// One step 2 seconds later, after a new 64 KiB event file in `e` (16 names, used in turn).
fn pressure_step(f: &mut Fx, k: usize) {
    let mut body = vec![b'c'; 64 * 1024];
    body[..8].copy_from_slice(&(k as u64).to_le_bytes());
    write(&f.tree.path().join(format!("e/ev{:02}", k % 16)), &body);
    f.now += 2_000;
    f.step();
}

fn scan_state(db: &spud_store::Db, root: &str) -> (Option<i64>, Option<bool>, Option<i64>) {
    db.query_row("SELECT last_scan_ms,last_scan_whole,last_scan_causes FROM fim_roots WHERE root_id=?1", [root], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })
    .unwrap()
}

/// A scan with a queued content file and no hash of its
/// own yet, while event files ask for every byte of every step. A quarter of the step's bytes
/// and one hash slot are the scan's, so its file is read and the scan finishes whole, well
/// inside its limit.
#[test]
fn a_scan_under_event_pressure_still_reads_its_file_and_finishes() {
    let mut f = under_event_pressure(&vec![b'b'; 512 * 1024], |_| {});
    let (d_before, _, _) = scan_state(&f.db, "d");
    let start = f.now;
    let mut k = 0;
    while scan_state(&f.db, "d").0 == d_before && f.now < start + 10 * 60_000 {
        pressure_step(&mut f, k);
        k += 1;
    }
    let (d_after, whole, _) = scan_state(&f.db, "d");
    assert_ne!(d_after, d_before, "the scan of d finished under the events' pressure");
    assert_eq!(whole, Some(true), "and read everything");
    assert_eq!(f.count("fim_scan_limit_reached"), 0);
    // 512 KiB at no less than a quarter of 64 KiB a step: at most 32 steps of reading.
    assert!(f.now - start <= 40 * 2_000, "finished after {} ms", f.now - start);
    assert!(f.count("fim_hashed_bytes") >= 512 * 1024);
}

/// The same, with a file the scan cannot finish within its
/// limit (8 MiB at no more than 128 KiB a minute: over an hour). The scan ends at 30 minutes after it
/// started plus at most one step, not whole, for `hash_unfinished` (its walk was complete), its
/// hash dropped; another root's scan then completes.
#[test]
fn a_scan_that_cannot_finish_ends_at_its_limit_and_another_root_completes() {
    let mut f = under_event_pressure(&vec![b'b'; 8 << 20], |c| c.hash_bytes_per_minute = 128 * 1024);
    let (e_before, _, _) = scan_state(&f.db, "e");
    let start = f.now;
    let mut k = 0;
    while f.count("fim_scan_limit_reached") == 0 && f.now < start + 40 * 60_000 {
        pressure_step(&mut f, k);
        k += 1;
    }
    let limit = spud_agent::fim_watch::SCAN_LIMIT_MS;
    assert_eq!(f.count("fim_scan_limit_reached"), 1, "the scan reached its limit");
    assert!(f.now - start >= limit && f.now - start <= limit + 2_000, "ended {} ms after start", f.now - start);
    let (_, whole, causes) = scan_state(&f.db, "d");
    assert_eq!(whole, Some(false));
    assert_eq!(causes, Some(spud_agent::fim_watch::COVERAGE_HASH_UNFINISHED), "its walk was complete");
    assert_eq!(f.count("fim_scan_hash_unfinished"), 1, "its one hash dropped");
    let c = coverage(&f.db, f.now).unwrap();
    assert!(c.contains(r#""hash_unfinished":1"#) && !c.contains("walk_unfinished"), "{c}");
    // Another root's scan: under the same event pressure it waits for the events' reads of
    // the paths it passes at most 60 seconds after its own work.
    for _ in 0..60 {
        pressure_step(&mut f, k);
        k += 1;
    }
    assert_ne!(scan_state(&f.db, "e").0, e_before, "another root's scan completed");
}

/// A scan whose walk is held at a file it has no hash slot for (three slots, its most, taken by its own slow hashes),
/// while the spool refuses every step's records and the wall clock first stands still for 15
/// minutes of steps and then goes back a second at every step. The limit counts on the
/// monotonic clock (2 seconds a step here): the scan ends at the step where 30 minutes have
/// passed on it since the scan started, not whole for `walk_unfinished` (and its dropped
/// hashes), and a file removed while the sensor was stopped, which the walk never got to
/// prove, is not called removed. Then, the wall clock still going back, another root's scan
/// completes: it was due by the wall clock before the clock stood still (scheduling stays on
/// wall time; the clock jumped forward an hour once, before the scan's first step, so it stays
/// above that root's due time while it goes back).
#[test]
fn a_walk_cut_by_the_limit_proves_no_removal_whatever_the_clock_and_spool() {
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1), dir_root("e", &t.join("e"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            std::fs::create_dir_all(t.join("e")).unwrap();
            for i in 1..=5 {
                write(&t.join(format!("d/b{i}")), &vec![b'a'; 1 << 20]);
            }
            write(&t.join("d/gone"), b"g");
            write(&t.join("e/one"), b"x");
            roots(t)
        },
        |_| {},
    );
    f.settle(3);
    for i in 1..=5 {
        write(&f.tree.path().join(format!("d/b{i}")), &vec![b'b'; (1 << 20) + 1]);
    }
    std::fs::remove_file(f.tree.path().join("d/gone")).unwrap();
    let mut c = PackConfig::new(&"ab".repeat(32));
    // 1 KiB a step: no 1 MiB hash can finish in 900 steps, so the fourth file never gets a slot.
    c.hash_bytes_per_step = 1024;
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_monotonic_clock(f.mono_clock());
    let n = f.changes().len();
    let (e_before, _, _) = scan_state(&f.db, "e");
    let limit = spud_agent::fim_watch::SCAN_LIMIT_MS as u64;
    let m0 = f.mono.load(Ordering::SeqCst);
    let step = |f: &mut Fx, k: u64, refuse: bool| {
        f.mono.store(m0 + 2_000 * k, Ordering::SeqCst);
        f.sink.fail_next = refuse.then_some(spud_agent::event::SinkError::Full);
        let _ = f.pack.step(&f.db, &mut f.sink, f.now);
    };
    // The first step at the start's wall time: both roots due, d's scan starts.
    step(&mut f, 1, true);
    f.now += 3_600_000;
    let mut k = 1u64;
    let mut reached_at = None;
    while reached_at.is_none() && k < 2_000 {
        k += 1;
        // Still for 450 steps (15 minutes on the monotonic clock), then back a second a step.
        if k > 450 {
            f.now -= 1_000;
        }
        step(&mut f, k, true);
        if f.count("fim_scan_limit_reached") > 0 {
            reached_at = Some(2_000 * (k - 1));
        }
    }
    let elapsed = reached_at.expect("the scan reached its limit");
    assert!(elapsed >= limit && elapsed <= limit + 2_000, "ended {elapsed} ms (monotonic) after it started");
    let (_, whole, causes) = scan_state(&f.db, "d");
    assert_eq!(whole, Some(false));
    let walk = spud_agent::fim_watch::COVERAGE_WALK_UNFINISHED;
    assert!(causes.is_some_and(|c| c & walk != 0), "walk_unfinished: {causes:?}");
    assert_eq!(f.count("fim_scan_hash_unfinished"), 3, "its three hashes dropped");
    let c = coverage(&f.db, f.now).unwrap();
    assert!(c.contains(r#""walk_unfinished":1"#), "{c}");
    assert!(!has(&f.since(n), "deleted", "gone"), "no removal the walk did not prove");
    // The spool taking records again; the wall clock still going back.
    for _ in 0..20 {
        k += 1;
        f.now -= 1_000;
        step(&mut f, k, false);
    }
    assert_ne!(scan_state(&f.db, "e").0, e_before, "another root's scan completed");
}

/// Shares both ways. Scans of `d` run one after another
/// (eight 256 KiB files changed while the sensor was stopped, more than a scan can read in its
/// 30 minutes at 64 KiB a minute; each scan ends at its limit and the next begins), and have
/// taken all they may of the minute's window. A settled 40 KiB event in `e` still completes:
/// events are owed a quarter of the minute (16 KiB) the scans cannot take, so S bytes of an
/// event are read within ceil(S / 16 KiB) minutes (here 3), debounce and steps included.
#[test]
fn a_settled_event_completes_under_continuous_scans() {
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1), dir_root("e", &t.join("e"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            std::fs::create_dir_all(t.join("e")).unwrap();
            for i in 0..8 {
                write(&t.join(format!("d/f{i}")), &vec![b'a'; 256 * 1024]);
            }
            write(&t.join("e/ev"), b"old");
            roots(t)
        },
        |_| {},
    );
    f.settle(3);
    for i in 0..8 {
        write(&f.tree.path().join(format!("d/f{i}")), &vec![b'b'; 256 * 1024 + 1]);
    }
    let mut c = PackConfig::new(&"ab".repeat(32));
    c.hash_bytes_per_minute = 64 * 1024;
    c.hash_bytes_per_step = 64 * 1024;
    c.scan_interval_ms = 60_000;
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_monotonic_clock(f.mono_clock());
    // Two minutes of scans: the window holds all the scans may take.
    for _ in 0..60 {
        f.now += 2_000;
        f.step();
    }
    assert!(f.pack.hashed_in_window(f.now) >= 48 * 1024, "the scans took their part of the window");
    let n = f.changes().len();
    write(&f.tree.path().join("e/ev"), &vec![b'c'; 40 * 1024]);
    let at = f.now;
    while !has(&f.since(n), "modified", "ev") && f.now < at + 10 * 60_000 {
        f.now += 2_000;
        f.step();
    }
    assert!(has(&f.since(n), "modified", "ev"), "the event completed");
    assert!(f.now - at <= 3 * 60_000, "within ceil(40 KiB / 16 KiB) minutes: {} ms", f.now - at);
}

/// No side holds more than three of the four hash slots,
/// scan under way or not. Four large new files in `e` arrive while root `a` is scanned; events
/// get three slots, the fourth file waits, also in the steps between one scan's end and the next
/// scan's start. Then `d`'s scan, whose file changed while the sensor was stopped, starts behind
/// those three event hashes, which cannot finish for a long time: it finds the fourth slot, reads
/// its file and finishes whole, well inside its limit.
#[test]
fn a_scan_that_starts_behind_event_hashes_finds_its_slot() {
    let roots = |t: &Path| vec![dir_root("a", &t.join("a"), 1), dir_root("e", &t.join("e"), 1), dir_root("d", &t.join("d"), 1)];
    let mut f = Fx::build(
        |t| {
            for r in ["a", "d", "e"] {
                std::fs::create_dir_all(t.join(r)).unwrap();
            }
            for i in 0..6 {
                write(&t.join(format!("a/f{i}")), b"x");
            }
            write(&t.join("d/big"), &vec![b'a'; 64 * 1024]);
            roots(t)
        },
        |_| {},
    );
    f.settle(3);
    write(&f.tree.path().join("d/big"), &vec![b'b'; 64 * 1024 + 1]);
    let mut c = PackConfig::new(&"ab".repeat(32));
    c.hash_bytes_per_step = 4 * 1024;
    c.scan_batch = 1;
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_monotonic_clock(f.mono_clock());
    let (d_before, _, _) = scan_state(&f.db, "d");
    f.now += 2_000;
    f.step();
    for i in 0..4 {
        write(&f.tree.path().join(format!("e/big{i}")), &vec![b'e'; 512 * 1024]);
    }
    let start = f.now;
    while scan_state(&f.db, "d").0 == d_before && f.now < start + 20 * 60_000 {
        f.now += 2_000;
        assert!(f.step().hashing <= 4);
    }
    let (d_after, whole, _) = scan_state(&f.db, "d");
    assert_ne!(d_after, d_before, "d's scan finished");
    assert_eq!(whole, Some(true), "it read its file: it found a slot");
    assert_eq!(f.count("fim_scan_limit_reached"), 0);
}

/// A database error in the scan's turn, while it had taken entries,
/// does not drop the scan. The step fails; the next step ends that scan not whole (`cut_short`,
/// counted in `fim_scan_aborted`) and makes its root due again, so it is scanned again at once
/// and, the error gone, whole. (One entry a step, so each scan is seen between steps.)
#[test]
fn a_scan_whose_step_fails_in_the_database_ends_not_whole_and_is_due_again() {
    let failing = Arc::new(AtomicBool::new(true));
    let fault = {
        let failing = Arc::clone(&failing);
        Box::new(move |at: FaultAt, rel: &[u8]| at == FaultAt::Observe && rel == b"f1" && failing.load(Ordering::SeqCst))
    };
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            for i in 1..=5 {
                write(&t.join(format!("d/f{i}")), b"x");
            }
            roots(t)
        },
        |c| c.scan_batch = 1,
    );
    f.settle(4);
    let (before, whole, _) = scan_state(&f.db, "d");
    assert_eq!(whole, Some(true));
    // The scan's count of an unread entry fails in the database.
    f.db.execute_batch(
        "CREATE TEMP TRIGGER t6 BEFORE INSERT ON counters WHEN NEW.name='fim_scan_unread_reads'
            BEGIN SELECT RAISE(ABORT, 'test'); END;",
    )
    .unwrap();
    let mut c = PackConfig::new(&"ab".repeat(32));
    c.scan_batch = 1;
    f.pack = FimPack::new(c, roots(f.tree.path()))
        .unwrap()
        .with_read_fault(fault)
        .with_monotonic_clock(f.mono_clock());
    // One entry a step (the root's folder first): the step that reaches `f1` fails.
    let mut failed = false;
    for _ in 0..4 {
        f.now += 2_000;
        if f.pack.step(&f.db, &mut f.sink, f.now).is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed, "the scan's step failed in the database");
    f.db.execute_batch("DROP TRIGGER t6").unwrap();
    failing.store(false, Ordering::SeqCst);
    f.now += 2_000;
    f.step();
    assert_eq!(f.count("fim_scan_aborted"), 1);
    let (ended, whole, causes) = scan_state(&f.db, "d");
    assert_ne!(ended, before);
    assert_eq!(whole, Some(false), "ended not whole");
    // Cut short (and `unread`: the failed read it was counting is still told).
    let cut = spud_agent::fim_watch::COVERAGE_CUT_SHORT;
    assert!(causes.is_some_and(|c| c & cut != 0), "{causes:?}");
    // Due again after the back-off (10 minutes), not at once.
    let at = f.now;
    let mut k = 0;
    while scan_state(&f.db, "d").0 == ended {
        k += 1;
        assert!(k < 600, "due again: scanned again");
        f.now += 2_000;
        f.step();
    }
    assert!(f.now - at >= spud_agent::fim_watch::SCAN_RETRY_MS, "not before the back-off: {} ms", f.now - at);
    assert_eq!(scan_state(&f.db, "d").1, Some(true));
}

/// `d/big` changed while the sensor was stopped; the restart scan of `d` lists
/// everything in its first step and hands `big` to a hash spread over later steps (16 KiB a
/// step), so its walk and removals are done and only that hash keeps the scan open.
fn scan_waiting_on_one_hash(fault: Option<spud_agent::fim_watch::ReadFault>) -> Fx {
    scan_waiting_on_one_hash_marks(fault, true)
}

/// [`scan_waiting_on_one_hash`]; `marks` false switches the abort marks off.
fn scan_waiting_on_one_hash_marks(fault: Option<spud_agent::fim_watch::ReadFault>, marks: bool) -> Fx {
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            write(&t.join("d/big"), &vec![b'a'; 256 * 1024]);
            write(&t.join("d/small"), b"s");
            roots(t)
        },
        |_| {},
    );
    f.settle(3);
    write(&f.tree.path().join("d/big"), &vec![b'b'; 256 * 1024 + 1]);
    let mut c = PackConfig::new(&"ab".repeat(32));
    c.hash_bytes_per_step = 16 * 1024;
    let mut pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_monotonic_clock(f.mono_clock());
    if let Some(fault) = fault {
        pack = pack.with_read_fault(fault);
    }
    if !marks {
        pack = pack.without_abort_marks();
    }
    f.pack = pack;
    f.now += 2_000;
    f.follow();
    let first = f.pack.step(&f.db, &mut f.sink, f.now).unwrap();
    assert!(first.scanning && first.hashing == 1, "listed, its one hash under way: {first:?}");
    f
}

/// Step until a step fails (at most 100); every step before it does no listing or removal work.
fn step_until_err(f: &mut Fx) {
    for _ in 0..100 {
        f.now += 2_000;
        f.follow();
        match f.pack.step(&f.db, &mut f.sink, f.now) {
            Ok(r) => assert_eq!(r.processed, 0, "no listing or removal work in a later step"),
            Err(_) => return,
        }
    }
    panic!("no step failed");
}

/// After the failure is gone: the next step ends the scan not whole (`cut_short`); its root is
/// scanned again, and only that retry, which reads `big` again and writes its new hash, ends
/// whole.
fn retried_before_whole(f: &mut Fx, failed_at: Option<i64>) {
    // Counted from here: the step that ends the aborted scan may start the retry and its read.
    let hashed = f.count("fim_hashed_bytes");
    f.now += 2_000;
    f.step();
    assert_eq!(f.count("fim_scan_aborted"), 1, "the owning scan was aborted");
    let (ended, whole, causes) = scan_state(&f.db, "d");
    assert_ne!(ended, failed_at, "the aborted scan ended");
    assert_eq!(whole, Some(false), "not whole");
    let cut = spud_agent::fim_watch::COVERAGE_CUT_SHORT;
    assert!(causes.is_some_and(|c| c & cut != 0), "{causes:?}");
    assert!(coverage(&f.db, f.now).is_some_and(|c| c.contains("cut_short")));
    let mut k = 0;
    while scan_state(&f.db, "d").1 != Some(true) {
        k += 1;
        assert!(k < 600, "the retry ends whole");
        f.now += 2_000;
        f.step();
    }
    assert_ne!(scan_state(&f.db, "d").0, ended, "a later scan, not the aborted one");
    assert!(f.count("fim_hashed_bytes") >= hashed + 256 * 1024, "the retry read big again");
    let sha: Option<String> = f
        .db
        .query_row("SELECT sha256 FROM fim_baseline WHERE root_id='d' AND path=?1", [b"big".to_vec()], |r| r.get(0))
        .unwrap();
    assert_eq!(sha, Some(spud_proto::digest::sha256_hex(&vec![b'b'; 256 * 1024 + 1]).to_string()));
}

/// A scan-owned hash that started in an earlier step finishes in a
/// step with no listing or removal work, and that step's baseline transaction fails (on the
/// write of that very file). The result is lost; the scan must not end whole on it: it is
/// aborted, ends not whole, and is retried before any whole result.
#[test]
fn a_scans_hash_lost_with_a_failed_transaction_makes_the_scan_not_whole() {
    let mut f = scan_waiting_on_one_hash(None);
    let before = scan_state(&f.db, "d").0;
    f.db.execute_batch(
        "CREATE TEMP TRIGGER r16 BEFORE INSERT ON fim_baseline WHEN NEW.path = X'626967'
            BEGIN SELECT RAISE(ABORT, 'test'); END;",
    )
    .unwrap();
    step_until_err(&mut f);
    f.db.execute_batch("DROP TRIGGER r16").unwrap();
    assert_eq!(f.count("fim_scan_aborted"), 0);
    retried_before_whole(&mut f, before);
}

/// A database operation fails between a scan-owned hash leaving
/// `jobs` and the step's admission. The hash's content read fails in a later step, and the
/// count that tells the scan so (`fim_scan_content_unread`, written before the scan is marked)
/// fails in the database. The scan must not end whole: it is aborted and retried.
#[test]
fn a_database_error_after_a_scans_hash_left_its_jobs_makes_the_scan_not_whole() {
    let failing = Arc::new(AtomicBool::new(false));
    let fault = {
        let failing = Arc::clone(&failing);
        Box::new(move |at: FaultAt, rel: &[u8]| at == FaultAt::HashRead && rel == b"big" && failing.load(Ordering::SeqCst))
    };
    let mut f = scan_waiting_on_one_hash(Some(fault));
    let before = scan_state(&f.db, "d").0;
    f.db.execute_batch(
        "CREATE TEMP TRIGGER r16 BEFORE INSERT ON counters WHEN NEW.name='fim_scan_content_unread'
            BEGIN SELECT RAISE(ABORT, 'test'); END;",
    )
    .unwrap();
    failing.store(true, Ordering::SeqCst);
    step_until_err(&mut f);
    f.db.execute_batch("DROP TRIGGER r16").unwrap();
    failing.store(false, Ordering::SeqCst);
    retried_before_whole(&mut f, before);
}

fn baseline_sha(f: &Fx, path: &str) -> Option<String> {
    f.db.query_row("SELECT sha256 FROM fim_baseline WHERE root_id='d' AND path=?1", [path.as_bytes().to_vec()], |r| r.get(0))
        .unwrap()
}

/// A content event cancels the hash the scan owns,
/// after its listing and removals are done. (a) The event is kept unsettled (a writer holds
/// the file open for 6 seconds); (b) then the event's own read of the 256 KiB file is a hash
/// spread over many steps, done within the 60 seconds the scan waits for the event side.
/// At no step may the scan say whole unless the baseline already holds
/// the hash of what the file holds then (a read of it in full, committed); and it does end whole
/// once that read is committed.
#[test]
fn a_scan_whose_hash_an_event_cancels_is_not_whole_before_the_file_is_read() {
    let mut f = scan_waiting_on_one_hash(None);
    let (before, _, _) = scan_state(&f.db, "d");
    let old_sha = baseline_sha(&f, "big");
    // The writer: a content event that does not settle while the file is held open.
    let mut w = std::fs::OpenOptions::new().append(true).open(f.tree.path().join("d/big")).unwrap();
    std::io::Write::write_all(&mut w, b"more").unwrap();
    let check = |f: &Fx, k: usize| {
        let (at, whole, _) = scan_state(&f.db, "d");
        if at != before && whole == Some(true) {
            let now = std::fs::read(f.tree.path().join("d/big")).unwrap();
            assert_eq!(
                baseline_sha(f, "big"),
                Some(spud_proto::digest::sha256_hex(&now).to_string()),
                "step {k}: whole only after the file's read in full is committed"
            );
            true
        } else {
            false
        }
    };
    // (a) Unsettled for 6 seconds.
    for k in 0..3 {
        f.now += 2_000;
        let r = f.step();
        assert!(r.scanning, "step {k}: the scan waits for the read it handed over");
        assert!(!check(&f, k));
    }
    assert_eq!(baseline_sha(&f, "big"), old_sha, "nothing read yet");
    drop(w);
    // (b) Settled: the event's read is spread over steps; the scan stays open until it is
    // committed, and is whole then.
    let mut whole_seen = false;
    let mut pending_steps = 0;
    for k in 3..200 {
        f.now += 2_000;
        let r = f.step();
        if r.hashing > 0 {
            pending_steps += 1;
        }
        if check(&f, k) {
            whole_seen = true;
            break;
        }
    }
    assert!(pending_steps >= 3, "the event's own hash stayed pending for several steps");
    assert!(whole_seen, "whole once the read is committed");
    assert_eq!(f.count("fim_scan_reads_lost"), 0, "the read was handed over, not lost");
}

/// With the abort marks switched off, the counts alone keep a scan
/// whose read was lost from ending whole: the scan's hash finishes
/// in a step whose baseline transaction fails. The scan is not aborted (no mark); the next good
/// step ends it not whole (`hash_unfinished`, `fim_scan_reads_lost`), its root due again; the
/// retry reads the file in full and ends whole.
#[test]
fn the_counts_alone_keep_a_scan_with_a_lost_read_from_being_whole() {
    let mut f = scan_waiting_on_one_hash_marks(None, false);
    let (before, _, _) = scan_state(&f.db, "d");
    f.db.execute_batch(
        "CREATE TEMP TRIGGER r17 BEFORE INSERT ON fim_baseline WHEN NEW.path = X'626967'
            BEGIN SELECT RAISE(ABORT, 'test'); END;",
    )
    .unwrap();
    step_until_err(&mut f);
    f.db.execute_batch("DROP TRIGGER r17").unwrap();
    f.now += 2_000;
    f.step();
    assert_eq!(f.count("fim_scan_aborted"), 0, "no mark: not aborted");
    let (ended, whole, causes) = scan_state(&f.db, "d");
    assert_ne!(ended, before, "the scan ended");
    assert_eq!(whole, Some(false), "not whole: its read was not committed");
    let hu = spud_agent::fim_watch::COVERAGE_HASH_UNFINISHED;
    assert!(causes.is_some_and(|c| c & hu != 0), "{causes:?}");
    assert_eq!(f.count("fim_scan_reads_lost"), 1);
    let mut k = 0;
    while scan_state(&f.db, "d").1 != Some(true) {
        k += 1;
        assert!(k < 600, "the retry ends whole");
        f.now += 2_000;
        f.step();
    }
    assert_ne!(scan_state(&f.db, "d").0, ended, "a later scan");
    assert_eq!(baseline_sha(&f, "big"), Some(spud_proto::digest::sha256_hex(&vec![b'b'; 256 * 1024 + 1]).to_string()));
}

/// A scan passes a path whose event read is still pending (a writer holds it
/// open); after the scan's own work is done that read fails, again and again, until the event
/// gives up. The scan owes that read: it never says whole.
#[test]
fn a_scan_that_passed_a_pending_event_read_that_then_fails_is_never_whole() {
    let failing = Arc::new(AtomicBool::new(false));
    let fault = {
        let failing = Arc::clone(&failing);
        Box::new(move |at: FaultAt, rel: &[u8]| at == FaultAt::Observe && rel == b"x" && failing.load(Ordering::SeqCst))
    };
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            for n in ["a", "b", "x"] {
                write(&t.join(format!("d/{n}")), n.as_bytes());
            }
            roots(t)
        },
        |c| c.scan_batch = 1,
    );
    f.settle(4);
    let mut c = PackConfig::new(&"ab".repeat(32));
    c.scan_batch = 1;
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_read_fault(fault).with_monotonic_clock(f.mono_clock());
    let before = scan_state(&f.db, "d").0;
    f.now += 2_000;
    f.step();
    // The event: x written and held open, so its read waits (close wait).
    let mut w = std::fs::OpenOptions::new().append(true).open(f.tree.path().join("d/x")).unwrap();
    std::io::Write::write_all(&mut w, b"more").unwrap();
    let mut ends = Vec::new();
    let mut last = before;
    for k in 0..90 {
        if k == 6 {
            // The scan's own work is done by now; the read then fails until the event gives up.
            failing.store(true, Ordering::SeqCst);
            drop(std::mem::replace(&mut w, std::fs::OpenOptions::new().append(true).open(f.tree.path().join("d/a")).unwrap()));
        }
        f.now += 2_000;
        f.step();
        let (at, whole, causes) = scan_state(&f.db, "d");
        if at != last {
            ends.push((k, whole, causes));
            last = at;
        }
    }
    assert!(!ends.is_empty(), "the scan ended");
    for (k, whole, causes) in &ends {
        assert_eq!(*whole, Some(false), "step {k}: never whole ({causes:?})");
    }
    assert!(f.count("fim_event_unread_paths") >= 1, "the event gave up");
}

/// A file modified again and again (held open and appended at every step,
/// so its event never settles) holds the scan of its root at most 60 seconds after the scan's
/// own work: it ends not whole (`hash_unfinished`), another root's scan then runs, and the busy
/// root is not scanned again before 10 minutes, then 20, then 40. Once the file is left alone a
/// scan ends whole, the back-off goes back to normal (here a 2-hour interval), and the next
/// scan that ends not whole is followed by one 10 minutes later again.
#[test]
fn a_file_that_never_settles_costs_one_scan_per_back_off() {
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1), dir_root("e", &t.join("e"), 1)];
    let tune = |c: &mut PackConfig| {
        c.scan_batch = 1;
        c.close_wait_ms = 600_000;
        c.write_cap_ms = 3_600_000;
        c.scan_interval_ms = 7_200_000;
    };
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            std::fs::create_dir_all(t.join("e")).unwrap();
            for n in ["a1", "a2", "a3", "zz_busy"] {
                write(&t.join(format!("d/{n}")), b"x");
            }
            write(&t.join("e/one"), b"x");
            roots(t)
        },
        tune,
    );
    f.settle(3);
    let mut c = PackConfig::new(&"ab".repeat(32));
    tune(&mut c);
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_monotonic_clock(f.mono_clock());
    let start = f.now;
    let busy = f.tree.path().join("d/zz_busy");
    let mut writer: Option<std::fs::File> = None;
    let (mut d_ends, mut e_ends) = (Vec::new(), Vec::new());
    let (mut d_last, mut e_last) = (scan_state(&f.db, "d").0, scan_state(&f.db, "e").0);
    let min = 60_000i64;
    while f.now < start + 210 * min {
        let t = f.now - start;
        // Busy from the first step to minute 50, and again from minute 180.
        let want = (2_000..50 * min).contains(&t) || t >= 180 * min;
        if want && writer.is_none() {
            writer = Some(std::fs::OpenOptions::new().append(true).open(&busy).unwrap());
        }
        if !want {
            writer = None;
        }
        if let Some(w) = writer.as_mut() {
            std::io::Write::write_all(w, b"+").unwrap();
        }
        f.now += 2_000;
        f.step();
        let (at, whole, causes) = scan_state(&f.db, "d");
        if at != d_last {
            d_ends.push((f.now - start, whole, causes));
            d_last = at;
        }
        let (at, ..) = scan_state(&f.db, "e");
        if at != e_last {
            e_ends.push(f.now - start);
            e_last = at;
        }
    }
    let hu = spud_agent::fim_watch::COVERAGE_HASH_UNFINISHED;
    let wholes: Vec<Option<bool>> = d_ends.iter().map(|e| e.1).collect();
    assert_eq!(
        wholes,
        [Some(false), Some(false), Some(false), Some(true), Some(false), Some(false)],
        "d's scans: {d_ends:?}"
    );
    for (t, whole, causes) in &d_ends {
        if *whole == Some(false) {
            assert!(causes.is_some_and(|c| c & hu != 0), "at {t}: {causes:?}");
        }
    }
    // The first ends 60 seconds after its own work, within its first two minutes.
    assert!(d_ends[0].0 >= min && d_ends[0].0 <= 2 * min, "{d_ends:?}");
    // Another root's scan then runs.
    assert!(e_ends.iter().any(|t| *t > d_ends[0].0 && *t < d_ends[1].0), "e: {e_ends:?}, d: {d_ends:?}");
    let gap = |i: usize| d_ends[i + 1].0 - d_ends[i].0;
    // 10, 20 and 40 minutes (each scan then waits its 60 seconds again), then the normal
    // interval after the whole scan, then 10 minutes again.
    for (i, back_off) in [(0, 10), (1, 20), (2, 40), (3, 120), (4, 10)] {
        assert!(gap(i) >= back_off * min && gap(i) <= (back_off + 2) * min, "gap {i}: {} ms; {d_ends:?}", gap(i));
    }
}

/// With a fault that makes every scan abort (a database write it needs fails),
/// an hour of fake time starts scans at the back-off (at 0, 10 and 30 minutes: three), not one
/// scan after another.
#[test]
fn scans_that_always_abort_follow_the_back_off() {
    let fault = Box::new(|at: FaultAt, rel: &[u8]| at == FaultAt::Observe && rel == b"f1");
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            for i in 1..=3 {
                write(&t.join(format!("d/f{i}")), b"x");
            }
            roots(t)
        },
        |c| c.scan_batch = 1,
    );
    f.settle(3);
    f.db.execute_batch(
        "CREATE TEMP TRIGGER r18 BEFORE INSERT ON counters WHEN NEW.name='fim_scan_unread_reads'
            BEGIN SELECT RAISE(ABORT, 'test'); END;",
    )
    .unwrap();
    let mut c = PackConfig::new(&"ab".repeat(32));
    c.scan_batch = 1;
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_read_fault(fault).with_monotonic_clock(f.mono_clock());
    let start = f.now;
    let mut errors = 0;
    while f.now < start + 3_600_000 {
        f.now += 2_000;
        f.follow();
        if f.pack.step(&f.db, &mut f.sink, f.now).is_err() {
            errors += 1;
        }
    }
    assert_eq!(f.count("fim_scan_aborted"), 3, "scans at 0, 10 and 30 minutes");
    assert_eq!(errors, 3, "one failed step per scan, not one per step");
}

/// Every end of `d`'s scans seen while stepping `steps` times (2 s each): (step, whole, causes).
fn d_ends(f: &mut Fx, steps: usize, mut each: impl FnMut(&mut Fx, usize, &StepReport)) -> Vec<(usize, Option<bool>, Option<i64>)> {
    let mut last = scan_state(&f.db, "d").0;
    let mut ends = Vec::new();
    for k in 0..steps {
        f.now += 2_000;
        let r = f.step();
        each(f, k, &r);
        let (at, whole, causes) = scan_state(&f.db, "d");
        if at != last {
            ends.push((k, whole, causes));
            last = at;
        }
    }
    ends
}

fn assert_content_unread(f: &Fx, ends: &[(usize, Option<bool>, Option<i64>)]) {
    assert!(!ends.is_empty(), "the scan ended");
    for (k, whole, _) in ends {
        assert_eq!(*whole, Some(false), "step {k}: no whole result: {ends:?}");
    }
    let cu = spud_agent::fim_watch::COVERAGE_CONTENT_UNREAD;
    assert!(ends[0].2.is_some_and(|c| c & cu != 0), "content_unread stored: {ends:?}");
    let c = coverage(&f.db, f.now).unwrap();
    assert!(c.contains(r#""content_unread":"#), "content_unread exported: {c}");
}

/// Route 1: a content event takes over the hash the
/// scan owns; the event's own spread hash then fails to read the content (its metadata stays
/// readable). That end earns no credit: the scan is not whole, with `content_unread` in its
/// stored causes and in the exported coverage.
#[test]
fn a_handed_over_read_that_cannot_read_the_content_leaves_the_scan_not_whole() {
    let failing = Arc::new(AtomicBool::new(false));
    let fault = {
        let failing = Arc::clone(&failing);
        Box::new(move |at: FaultAt, rel: &[u8]| at == FaultAt::HashRead && rel == b"big" && failing.load(Ordering::SeqCst))
    };
    let mut f = scan_waiting_on_one_hash(Some(fault));
    write(&f.tree.path().join("d/big"), &vec![b'c'; 256 * 1024]);
    let ends = d_ends(&mut f, 120, |_, k, r| {
        // Once the event's own hash is under way (the scan's was cancelled), its reads fail.
        if k >= 2 && r.hashing > 0 {
            failing.store(true, Ordering::SeqCst);
        }
    });
    assert!(failing.load(Ordering::SeqCst), "the event's hash ran");
    assert_content_unread(&f, &ends);
}

/// Route 2: a path an event owns when the scan
/// passes it (held open by a writer); the event's read then fails to read the content, after
/// the scan's own work. No credit: not whole, `content_unread` stored and exported.
#[test]
fn a_read_met_on_the_way_that_cannot_read_the_content_leaves_the_scan_not_whole() {
    let failing = Arc::new(AtomicBool::new(false));
    let fault = {
        let failing = Arc::clone(&failing);
        Box::new(move |at: FaultAt, rel: &[u8]| at == FaultAt::HashRead && rel == b"x" && failing.load(Ordering::SeqCst))
    };
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            for n in ["a", "b", "x"] {
                write(&t.join(format!("d/{n}")), n.as_bytes());
            }
            roots(t)
        },
        |c| c.scan_batch = 1,
    );
    f.settle(4);
    let mut c = PackConfig::new(&"ab".repeat(32));
    c.scan_batch = 1;
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_read_fault(fault).with_monotonic_clock(f.mono_clock());
    f.now += 2_000;
    f.step();
    let mut w = Some(std::fs::OpenOptions::new().append(true).open(f.tree.path().join("d/x")).unwrap());
    std::io::Write::write_all(w.as_mut().unwrap(), b"more").unwrap();
    let ends = d_ends(&mut f, 60, |_, k, _| {
        if k == 6 {
            // Passed by now; the content read fails, the metadata stays readable.
            failing.store(true, Ordering::SeqCst);
            w = None;
        }
    });
    assert_content_unread(&f, &ends);
}

/// The removal list. `x` is in the baseline, missing
/// from the listing (removed while the sensor was stopped), and recreated during the listing:
/// its event hash (spread over steps) has started before the removal work reaches it. The scan
/// owes that read; the hash is kept pending, then fails. No whole result before a qualifying
/// committed outcome.
#[test]
fn the_removal_list_owes_a_path_an_event_is_hashing() {
    let failing = Arc::new(AtomicBool::new(false));
    let fault = {
        let failing = Arc::clone(&failing);
        Box::new(move |at: FaultAt, rel: &[u8]| at == FaultAt::HashRead && rel == b"x" && failing.load(Ordering::SeqCst))
    };
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            for i in 1..=5 {
                write(&t.join(format!("d/a{i}")), b"x");
            }
            write(&t.join("d/x"), &vec![b'a'; 256 * 1024]);
            roots(t)
        },
        |c| c.scan_batch = 1,
    );
    f.settle(4);
    assert!(f.stored("d", "x"));
    std::fs::remove_file(f.tree.path().join("d/x")).unwrap();
    let mut c = PackConfig::new(&"ab".repeat(32));
    c.scan_batch = 1;
    c.hash_bytes_per_step = 16 * 1024;
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_read_fault(fault).with_monotonic_clock(f.mono_clock());
    f.now += 2_000;
    f.step();
    // Recreated during the listing (one entry a step): its event hash starts before the removals.
    write(&f.tree.path().join("d/x"), &vec![b'b'; 256 * 1024]);
    let mut pending_steps = 0;
    let ends = d_ends(&mut f, 60, |_, k, r| {
        if r.hashing > 0 && k < 12 {
            pending_steps += 1;
        }
        if k == 12 {
            failing.store(true, Ordering::SeqCst);
        }
    });
    assert!(pending_steps >= 6, "the event's hash was pending while the removal work ran");
    assert!(f.stored("d", "x"), "the old row is kept: no removal was claimed");
    assert_content_unread(&f, &ends);
}

/// A scan's ending is accounted once. A scan is
/// aborted (a database write it needs fails); then the last root update of its ending fails 4
/// times before it is let through. The ending is counted once (`fim_scan_aborted`, the lost
/// reads, the back-off moved once): the counters equal those of the same run with no failed
/// ending, and the next scan of the root comes 10 minutes after the ending, not 160.
#[test]
fn a_scan_ending_that_fails_and_is_retried_is_accounted_once() {
    let run = |fails: usize| -> (u64, u64, u64, i64) {
        let failing = Arc::new(AtomicBool::new(true));
        let fault = {
            let failing = Arc::clone(&failing);
            Box::new(move |at: FaultAt, rel: &[u8]| at == FaultAt::Observe && rel == b"f1" && failing.load(Ordering::SeqCst))
        };
        let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
        let mut f = Fx::build(
            |t| {
                std::fs::create_dir_all(t.join("d")).unwrap();
                for i in 1..=3 {
                    write(&t.join(format!("d/f{i}")), b"x");
                }
                roots(t)
            },
            |c| c.scan_batch = 1,
        );
        f.settle(3);
        f.db.execute_batch(
            "CREATE TEMP TRIGGER f3a BEFORE INSERT ON counters WHEN NEW.name='fim_scan_unread_reads'
                BEGIN SELECT RAISE(ABORT, 'test'); END;",
        )
        .unwrap();
        let mut c = PackConfig::new(&"ab".repeat(32));
        c.scan_batch = 1;
        f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_read_fault(fault).with_monotonic_clock(f.mono_clock());
        let step = |f: &mut Fx| {
            f.now += 2_000;
            f.follow();
            f.pack.step(&f.db, &mut f.sink, f.now).is_ok()
        };
        // Until the scan's step fails (it reaches f1): the scan is marked aborted.
        let mut k = 0;
        while step(&mut f) {
            k += 1;
            assert!(k < 10);
        }
        f.db.execute_batch("DROP TRIGGER f3a").unwrap();
        failing.store(false, Ordering::SeqCst);
        if fails > 0 {
            f.db.execute_batch(
                "CREATE TEMP TRIGGER f3b BEFORE UPDATE OF last_scan_ms ON fim_roots
                    BEGIN SELECT RAISE(ABORT, 'test'); END;",
            )
            .unwrap();
            for _ in 0..fails {
                assert!(!step(&mut f), "the ending fails");
            }
            f.db.execute_batch("DROP TRIGGER f3b").unwrap();
        }
        let before = scan_state(&f.db, "d").0;
        assert!(step(&mut f), "the ending succeeds");
        let (ended, whole, _) = scan_state(&f.db, "d");
        assert_ne!(ended, before);
        assert_eq!(whole, Some(false));
        let end_at = f.now;
        let mut k = 0;
        while scan_state(&f.db, "d").0 == ended {
            k += 1;
            assert!(k < 10_000);
            step(&mut f);
        }
        (f.count("fim_scan_aborted"), f.count("fim_scan_reads_lost"), f.count("fim_scan_retry_backoff"), f.now - end_at)
    };
    let clean = run(0);
    let retried = run(4);
    assert_eq!((clean.0, clean.1, clean.2), (retried.0, retried.1, retried.2), "one ending accounted: {clean:?} {retried:?}");
    assert_eq!(retried.0, 1);
    assert_eq!(retried.2, 1, "the back-off moved once");
    let min = 60_000;
    assert!(retried.3 >= 10 * min && retried.3 <= 12 * min, "next scan 10 minutes later: {} ms", retried.3);
}

/// A link with a baseline row is removed between the look at its metadata and
/// the read of its target (the race, `FaultAt::LinkGone`). That path is not complete: the
/// scan is not whole (`hash_unfinished`), its old row is kept, no removal is claimed; once the
/// race is gone a later scan (after the back-off) is whole. `route`: 0 the scan's own look,
/// 1 an event holding the path when the scan passes it, 2 the scan's own look with real-time
/// events off.
fn link_race(route: u8) {
    let racing = Arc::new(AtomicBool::new(route != 1));
    let fault = {
        let racing = Arc::clone(&racing);
        Box::new(move |at: FaultAt, rel: &[u8]| at == FaultAt::LinkGone && rel == b"l" && racing.load(Ordering::SeqCst))
    };
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
    let tune = move |c: &mut PackConfig| {
        c.scan_batch = 1;
        c.realtime = route != 2;
        if route == 1 {
            c.debounce_ms = 20_000;
        }
    };
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            write(&t.join("d/a1"), b"x");
            write(&t.join("d/a2"), b"x");
            symlink("a1", t.join("d/l")).unwrap();
            roots(t)
        },
        tune,
    );
    f.settle(4);
    assert!(f.stored("d", "l"));
    let mut c = PackConfig::new(&"ab".repeat(32));
    tune(&mut c);
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_read_fault(fault).with_monotonic_clock(f.mono_clock());
    let n = f.changes().len();
    f.now += 2_000;
    f.step();
    if route == 1 {
        // The link is replaced: its events hold the path (debounce 20 s) when the scan passes it;
        // the race then meets the event's own look.
        std::fs::remove_file(f.tree.path().join("d/l")).unwrap();
        symlink("a2", f.tree.path().join("d/l")).unwrap();
    }
    let ends = d_ends(&mut f, 40, |_, k, _| {
        if route == 1 && k == 4 {
            racing.store(true, Ordering::SeqCst);
        }
    });
    assert!(!ends.is_empty(), "route {route}: the scan ended");
    let hu = spud_agent::fim_watch::COVERAGE_HASH_UNFINISHED;
    for (k, whole, causes) in &ends {
        assert_eq!(*whole, Some(false), "route {route}, step {k}: not whole: {ends:?}");
        assert!(causes.is_some_and(|c| c & hu != 0), "route {route}: {causes:?}");
    }
    assert!(!has(&f.since(n), "deleted", "l"), "route {route}: no removal claimed from the race");
    assert!(f.stored("d", "l"), "route {route}: the old row is kept");
    // The race gone: a later scan (after the 10-minute back-off) settles it and is whole.
    racing.store(false, Ordering::SeqCst);
    let ends = d_ends(&mut f, 600, |_, _, _| {});
    assert!(ends.iter().any(|e| e.1 == Some(true)), "route {route}: whole once settled: {ends:?}");
}

#[test]
fn a_link_race_in_the_scans_own_look_is_not_settled() {
    link_race(0);
}

#[test]
fn a_link_race_met_by_an_event_holding_an_owed_path_is_not_settled() {
    link_race(1);
}

#[test]
fn a_link_race_with_realtime_events_off_is_not_settled() {
    link_race(2);
}

/// An episode of lost events (a full dirty list) and its re-read scan of `d`, one entry a step.
/// `fault` is given the pack's faults; returns the fixture just after the loss.
fn episode_with_reread(fault: spud_agent::fim_watch::ReadFault) -> Fx {
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
    let tune = |c: &mut PackConfig| {
        c.max_dirty = 4;
        c.scan_batch = 1;
    };
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            roots(t)
        },
        tune,
    );
    f.settle(3);
    let mut c = PackConfig::new(&"ab".repeat(32));
    tune(&mut c);
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_read_fault(fault).with_monotonic_clock(f.mono_clock());
    f.settle(3);
    for i in 0..12 {
        write(&f.tree.path().join(format!("d/f{i:02}")), b"x");
    }
    f
}

/// Fault points armed by a test: where, which path, how many more times.
type FaultPoints = Arc<std::sync::Mutex<Vec<(FaultAt, Vec<u8>, usize)>>>;

fn faults(points: FaultPoints) -> spud_agent::fim_watch::ReadFault {
    Box::new(move |at: FaultAt, rel: &[u8]| {
        let mut p = points.lock().unwrap();
        for (a, r, left) in p.iter_mut() {
            if *a == at && r.as_slice() == rel && *left > 0 {
                *left -= 1;
                return true;
            }
        }
        false
    })
}

fn step_raw(f: &mut Fx) -> bool {
    f.now += 2_000;
    f.follow();
    f.pack.step(&f.db, &mut f.sink, f.now).is_ok()
}

fn recovered_last(f: &Fx) -> Option<i64> {
    f.loss_state().1
}

/// Creating the ending's savepoint fails once
/// while an unfinished re-read scan that covers an episode of lost events ends (it was aborted).
/// The scan stays present and marked, the episode open; the recovered counter and its
/// timestamps do not move; the next ending succeeds, records coverage not whole and moves the
/// back-off once, and the episode is closed as not recovered.
#[test]
fn a_failed_savepoint_keeps_the_scan_that_covers_an_episode() {
    let points = Arc::new(std::sync::Mutex::new(vec![(FaultAt::Observe, b"f11".to_vec(), usize::MAX)]));
    let mut f = episode_with_reread(faults(Arc::clone(&points)));
    f.db.execute_batch(
        "CREATE TEMP TRIGGER g3 BEFORE INSERT ON counters WHEN NEW.name='fim_scan_unread_reads'
            BEGIN SELECT RAISE(ABORT, 'test'); END;",
    )
    .unwrap();
    // Until the re-read reaches f11: its step fails and the scan is marked aborted.
    let mut k = 0;
    while step_raw(&mut f) {
        k += 1;
        assert!(k < 40, "the re-read reached f11");
    }
    assert!(f.loss_state().0.is_some(), "the episode is open");
    f.db.execute_batch("DROP TRIGGER g3").unwrap();
    *points.lock().unwrap() = vec![(FaultAt::EndSavepoint, Vec::new(), 1)];
    let recovered = (f.count("fim_loss_recovered"), recovered_last(&f));
    // The ending's savepoint fails.
    assert!(!step_raw(&mut f), "the ending failed");
    let st = f.pack.ending_state();
    assert_eq!(st.scan_root.as_deref(), Some("d"), "the scan stays present: {st:?}");
    assert!(st.scan_aborted && st.episode_open && st.handed_over_owed, "{st:?}");
    assert!(f.loss_state().0.is_some(), "the episode stays open in the database");
    assert_eq!((f.count("fim_loss_recovered"), recovered_last(&f)), recovered, "no recovery claimed");
    // The next ending succeeds.
    assert!(step_raw(&mut f));
    let st = f.pack.ending_state();
    assert_eq!(st.scan_root, None);
    assert!(!st.episode_open && f.loss_state().0.is_none(), "closed in both: {st:?}");
    assert_eq!((f.count("fim_loss_recovered"), recovered_last(&f)), recovered, "not recovered");
    assert!(f.count("fim_loss_unrecovered") >= 1);
    let (_, whole, causes) = scan_state(&f.db, "d");
    assert_eq!(whole, Some(false));
    assert!(causes.is_some_and(|c| c & spud_agent::fim_watch::COVERAGE_CUT_SHORT != 0), "{causes:?}");
    assert_eq!(f.count("fim_scan_retry_backoff"), 1, "the back-off moved once");
    assert_eq!(f.count("fim_scan_aborted"), 1);
}

/// A failure inside the episode's settlement,
/// one after it, and one at the release, each once, in the ending of a whole re-read scan.
/// After the failure memory agrees with the database: the episode open in both, the scan
/// present and marked, its handed-over paths among its obligations, the root's next scan time
/// as before. The scan then ends (not whole, as marked) and closes the episode in both; and a
/// later loss is recovered all the same.
#[test]
fn an_ending_that_fails_inside_or_after_settling_changes_nothing() {
    for at in [FaultAt::EndSettle, FaultAt::EndAfterSettle, FaultAt::EndRelease] {
        let points = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut f = episode_with_reread(faults(Arc::clone(&points)));
        // Armed only now: the fixture's own first scans end before the loss.
        *points.lock().unwrap() = vec![(at, Vec::new(), 1)];
        let mut before = f.pack.ending_state();
        let mut failed = false;
        for _ in 0..40 {
            before = f.pack.ending_state();
            if !step_raw(&mut f) {
                failed = true;
                break;
            }
        }
        assert!(failed, "{at:?}: the ending failed once");
        let st = f.pack.ending_state();
        assert_eq!(st.scan_root.as_deref(), Some("d"), "{at:?}: the scan stays present: {st:?}");
        assert!(st.scan_aborted && st.handed_over_owed, "{at:?}: {st:?}");
        assert_eq!(st.episode_open, f.loss_state().0.is_some(), "{at:?}: the episode in memory and in the database");
        assert!(st.episode_open, "{at:?}");
        assert_eq!(st.next_scan_ms, before.next_scan_ms, "{at:?}: the root's next scan as before");
        assert_eq!(f.count("fim_loss_recovered"), 0, "{at:?}");
        // The scan ends (not whole, as marked); the episode is closed in both.
        assert!(step_raw(&mut f), "{at:?}");
        let st = f.pack.ending_state();
        assert_eq!(st.scan_root, None, "{at:?}");
        assert_eq!(st.episode_open, f.loss_state().0.is_some(), "{at:?}");
        assert!(!st.episode_open, "{at:?}");
        assert_eq!(scan_state(&f.db, "d").1, Some(false), "{at:?}");
        // A later loss is recovered all the same.
        for i in 0..12 {
            write(&f.tree.path().join(format!("d/g{i:02}")), b"y");
        }
        // Its re-read walks about 26 entries, one a step.
        f.settle(30);
        assert_eq!(f.count("fim_loss_recovered"), 1, "{at:?}: recovery still comes");
        let st = f.pack.ending_state();
        assert_eq!(st.episode_open, f.loss_state().0.is_some(), "{at:?}");
    }
}

/// An episode of lost events whose re-read scan of `d` hashes `big` (256 KiB, 16 KiB a step) as
/// its own spread hash; `points` are armed once that hash is under way. Returns the fixture with
/// the episode open and the hash running.
fn reread_hashing_big(points: FaultPoints) -> Fx {
    let roots = |t: &Path| vec![dir_root("d", &t.join("d"), 1)];
    let tune = |c: &mut PackConfig| {
        c.max_dirty = 4;
        c.hash_bytes_per_step = 16 * 1024;
    };
    let mut f = Fx::build(
        |t| {
            std::fs::create_dir_all(t.join("d")).unwrap();
            write(&t.join("d/big"), &vec![b'a'; 256 * 1024]);
            write(&t.join("d/l0"), b"x");
            roots(t)
        },
        tune,
    );
    f.settle(30);
    let mut c = PackConfig::new(&"ab".repeat(32));
    tune(&mut c);
    f.pack = FimPack::new(c, roots(f.tree.path())).unwrap().with_read_fault(faults(points)).with_monotonic_clock(f.mono_clock());
    f.settle(30);
    for i in 0..12 {
        write(&f.tree.path().join(format!("d/f{i:02}")), b"x");
    }
    let mut k = 0;
    loop {
        k += 1;
        assert!(k < 20, "the re-read's hash of big started");
        f.now += 2_000;
        if f.step().hashing > 0 && f.loss_state().0.is_some() {
            return f;
        }
    }
}

/// The ending of an episode's re-read that was not whole: the episode not recovered (counter
/// and timestamp unmoved), coverage stored and exported with `hash_unfinished`, the root due by
/// the back-off (10 minutes, moved once); then, the fault gone, a later loss's re-read is whole
/// and recovers its episode.
fn assert_not_recovered_then_recovered(mut f: Fx, points: FaultPoints) {
    let end_of_episode = |f: &Fx| f.loss_state().0.is_none();
    let mut k = 0;
    while !end_of_episode(&f) {
        k += 1;
        assert!(k < 200, "the episode closed");
        f.now += 2_000;
        f.step();
    }
    let (ended, whole, causes) = scan_state(&f.db, "d");
    assert_eq!(whole, Some(false), "not whole");
    let hu = spud_agent::fim_watch::COVERAGE_HASH_UNFINISHED;
    assert!(causes.is_some_and(|c| c & hu != 0), "hash_unfinished stored: {causes:?}");
    assert!(coverage(&f.db, f.now).is_some_and(|c| c.contains(r#""hash_unfinished":1"#)), "{:?}", coverage(&f.db, f.now));
    assert_eq!(f.count("fim_loss_recovered"), 0, "not recovered");
    assert_eq!(f.loss_state().1, None, "no recovered timestamp");
    assert!(f.count("fim_loss_unrecovered") >= 1);
    assert_eq!(f.count("fim_scan_retry_backoff"), 1, "the back-off moved once");
    let next = f.pack.ending_state().next_scan_ms.into_iter().find(|(r, _)| r == "d").unwrap().1;
    assert_eq!(next - ended.unwrap(), spud_agent::fim_watch::SCAN_RETRY_MS, "due by the back-off");
    // The race gone: a later loss's re-read is whole and its episode recovered.
    points.lock().unwrap().clear();
    for i in 0..12 {
        write(&f.tree.path().join(format!("d/g{i:02}")), b"y");
    }
    let mut k = 0;
    while f.count("fim_loss_recovered") == 0 {
        k += 1;
        assert!(k < 400, "recovered by a later re-read");
        f.now += 2_000;
        f.step();
    }
    assert_eq!(scan_state(&f.db, "d").1, Some(true));
}

/// A scan-owned spread hash whose content read
/// fails and whose fallback look finds the entry replaced (`Unresolvable`), while the scan
/// covers an episode of lost events. The cause (`hash_unfinished`) is applied on that route
/// too; the episode is not recovered; the root is due by the back-off; and a later re-read,
/// the race gone, recovers.
#[test]
fn a_spread_hash_that_ends_unresolved_does_not_recover_its_episode() {
    let points: FaultPoints = Arc::new(std::sync::Mutex::new(Vec::new()));
    let f = reread_hashing_big(Arc::clone(&points));
    *points.lock().unwrap() = vec![(FaultAt::HashRead, b"big".to_vec(), usize::MAX), (FaultAt::Replaced, b"big".to_vec(), usize::MAX)];
    assert_eq!(f.count("fim_scan_content_unread"), 0);
    assert_not_recovered_then_recovered(f, Arc::clone(&points));
}

/// A scan made not whole with EVERY cause flag clear (a test-only route
/// that loses the cause, `FaultAt::CauseLost`, on the same unresolved spread hash). The ending
/// decides by the one fact: the episode it covers is not recovered, the back-off applies, and
/// the coverage says `hash_unfinished`.
#[test]
fn a_scan_not_whole_with_no_cause_flag_still_fails_its_episode_and_backs_off() {
    let points: FaultPoints = Arc::new(std::sync::Mutex::new(Vec::new()));
    let f = reread_hashing_big(Arc::clone(&points));
    *points.lock().unwrap() = vec![
        (FaultAt::HashRead, b"big".to_vec(), usize::MAX),
        (FaultAt::Replaced, b"big".to_vec(), usize::MAX),
        (FaultAt::CauseLost, b"big".to_vec(), usize::MAX),
    ];
    assert_not_recovered_then_recovered(f, Arc::clone(&points));
}

/// An ending fails and its rollback fails too. The file watch does not go on with
/// a connection whose state it does not know: this step and every later one fail with
/// `fim_db_state_uncertain` (which the supervisor answers by ending the service).
#[test]
fn a_failed_rollback_stops_the_file_watch_for_good() {
    let points: FaultPoints = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut f = episode_with_reread(faults(Arc::clone(&points)));
    *points.lock().unwrap() = vec![(FaultAt::EndAfterSettle, Vec::new(), 1), (FaultAt::EndRollback, Vec::new(), 1)];
    let mut code = None;
    for _ in 0..40 {
        f.now += 2_000;
        f.follow();
        if let Err(e) = f.pack.step(&f.db, &mut f.sink, f.now) {
            code = Some(e.code().to_owned());
            break;
        }
    }
    assert_eq!(code.as_deref(), Some(spud_agent::fim_watch::DB_STATE_UNCERTAIN));
    for _ in 0..3 {
        f.now += 2_000;
        let e = f.pack.step(&f.db, &mut f.sink, f.now).unwrap_err();
        assert_eq!(e.code(), spud_agent::fim_watch::DB_STATE_UNCERTAIN, "never on with that connection");
    }
}

/// The rich health record's `fim_device_renumbered` (absent when none since the start).
fn renumbered_in_health(db: &spud_store::Db, now: i64) -> Option<u64> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,next_ms INTEGER NOT NULL DEFAULT 0,
            backoff_ms INTEGER NOT NULL DEFAULT 1000,status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0)",
    )
    .unwrap();
    let mut sink = MemorySink::with_capacity(1 << 20);
    spud_agent::health::runtime_report(db, &mut sink, now, true, &"03".repeat(32)).unwrap();
    sink.documents().pop().unwrap().get("data").unwrap().get("fim_device_renumbered").and_then(Value::as_u64)
}

/// A device number from its major and minor, as glibc's `gnu_dev_makedev` makes it.
fn makedev(major: u64, minor: u64) -> u64 {
    ((major & 0xfff) << 8) | ((major & !0xfff) << 32) | (minor & 0xff) | ((minor & !0xff) << 12)
}
/// Device views ([`FimPack::with_device_view`]): a real block device (device-mapper's usual
/// major) and an anonymous one (major 0), whatever the test machine's own filesystem is.
fn block_view(_: u64) -> u64 {
    makedev(252, 17)
}
fn anonymous_view(_: u64) -> u64 {
    makedev(0, 41)
}
/// The pack over `d` (depth 2, scans every 60 s) seeing every file under `view`.
/// A test's device view ([`FimPack::with_device_view`]).
type DeviceView = fn(u64) -> u64;
fn viewed_pack(f: &Fx, view: DeviceView) -> FimPack {
    let mut c = PackConfig::new(&"ab".repeat(32));
    c.scan_interval_ms = 60_000;
    FimPack::new(c, vec![dir_root("d", &f.tree.path().join("d"), 2)])
        .unwrap()
        .with_monotonic_clock(f.mono_clock())
        .with_device_view(view)
}
fn renumber_tree(t: &Path) -> Vec<RootSpec> {
    std::fs::create_dir_all(t.join("d/sub")).unwrap();
    write(&t.join("d/one"), b"first");
    write(&t.join("d/two"), b"second");
    write(&t.join("d/sub/three"), b"third");
    vec![dir_root("d", &t.join("d"), 2)]
}

/// After a restart a filesystem can come back under another device number. A file
/// seen again with only its device number moved (the same inode number, both times and
/// everything else as stored) is no change: no record, the entry stored under the new number,
/// counted, and said in the health record. With its change time moved too it is one record,
/// named by what moved and not `inode`; a file truly replaced (another inode number, the same
/// device) is still `replaced` with `["inode"]`. Both device numbers are real block devices,
/// of two different majors (`an_anonymous_device_on_either_side_is_still_a_replacement`).
#[test]
fn a_file_seen_again_under_another_device_number_is_no_change() {
    let mut f = Fx::build(renumber_tree, |c| c.scan_interval_ms = 60_000);
    f.pack = viewed_pack(&f, block_view);
    f.settle(3);
    assert!(f.changes().iter().all(|(c, _)| c == "baseline"));
    let device: i64 = f.db.query_row("SELECT device FROM fim_baseline WHERE root_id='d' AND path=?1", [b"one".as_slice()], |r| r.get(0)).unwrap();
    let entries = f.entries("d");
    assert!(entries >= 5, "the root, a folder and three files: {entries}");
    let devices = |f: &Fx| -> Vec<i64> {
        let mut st = f.db.prepare("SELECT DISTINCT device FROM fim_baseline WHERE root_id='d'").unwrap();
        st.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    assert_eq!(devices(&f), [device]);
    assert_eq!(device as u64, makedev(252, 17));
    assert_eq!(renumbered_in_health(&f.db, f.now), None, "absent when none");

    // (a) Every entry stored under another device number: the same tree seen again.
    f.db.execute("UPDATE fim_baseline SET device=?1 WHERE root_id='d'", [makedev(253, 4) as i64]).unwrap();
    let n = f.docs().len();
    let before = f.count("fim_device_renumbered");
    let times = f.count("fim_time_only_changes");
    f.rescan();
    assert_eq!(f.docs().len(), n, "no record: {:?}", f.since(n));
    assert_eq!(f.count("fim_device_renumbered") - before, entries as u64, "every entry counted once");
    assert_eq!(f.count("fim_time_only_changes"), times, "not taken for a change of times");
    assert_eq!(devices(&f), [device], "stored under the device number seen now");
    assert_eq!(renumbered_in_health(&f.db, f.now), Some(entries as u64));
    let counted = f.count("fim_device_renumbered");
    f.rescan();
    assert_eq!(f.docs().len(), n, "a second scan is quiet");
    assert_eq!(f.count("fim_device_renumbered"), counted);

    // (b) The same, with one file's change time moved too: one record, for that file only,
    // named by what moved.
    f.db.execute("UPDATE fim_baseline SET device=?1 WHERE root_id='d'", [makedev(252, 9) as i64]).unwrap();
    f.db.execute("UPDATE fim_baseline SET ctime_ns=ctime_ns-1000 WHERE root_id='d' AND path=?1", [b"two".as_slice()]).unwrap();
    f.rescan();
    let recs = f.records_of(n, "d");
    assert_eq!(recs.len(), 1, "{:?}", f.since(n));
    let r = &recs[0];
    assert_eq!(r.get("path").unwrap().get("value").and_then(Value::as_str), Some("two"));
    assert_eq!(r.get("change").and_then(Value::as_str), Some("metadata"));
    assert_eq!(r.get("changed").unwrap(), &Value::Array(vec![Value::from("ctime")]));
    assert_eq!(f.count("fim_device_renumbered") - counted, entries as u64 - 1, "the others renumbered");
    assert_eq!(devices(&f), [device]);

    // (c) A new start: the health record counts from it.
    f.pack = viewed_pack(&f, block_view);
    f.settle(2);
    assert_eq!(renumbered_in_health(&f.db, f.now), None, "none since this start");

    // (d) A file truly replaced (a new inode number, the same device): still `replaced`, `["inode"]`.
    let n = f.docs().len();
    write(&f.tree.path().join("d/one.new"), b"first");
    std::fs::rename(f.tree.path().join("d/one.new"), f.tree.path().join("d/one")).unwrap();
    f.settle(2);
    let recs: Vec<Value> = f
        .records_of(n, "d")
        .into_iter()
        .filter(|d| d.get("path").unwrap().get("value").and_then(Value::as_str) == Some("one"))
        .collect();
    assert_eq!(recs.len(), 1, "{:?}", f.since(n));
    assert_eq!(recs[0].get("change").and_then(Value::as_str), Some("replaced"));
    assert_eq!(recs[0].get("changed").unwrap(), &Value::Array(vec![Value::from("inode")]));
}

/// The same, with an anonymous device (major 0: FUSE, a network filesystem, which chooses the
/// inode number and both times itself) on either side: every entry is `replaced` with
/// `["inode"]`, as before the renumbering rule, and nothing is counted as renumbered.
#[test]
fn an_anonymous_device_on_either_side_is_still_a_replacement() {
    let cases: [(&str, u64, DeviceView); 3] = [
        ("old real, new anonymous", makedev(252, 3), anonymous_view),
        ("old anonymous, new real", makedev(0, 42), block_view),
        ("both anonymous", makedev(0, 42), anonymous_view),
    ];
    for (case, stored, view) in cases {
        let mut f = Fx::build(renumber_tree, |c| c.scan_interval_ms = 60_000);
        f.pack = viewed_pack(&f, view);
        f.settle(3);
        let entries = f.entries("d");
        assert!(entries >= 5, "{case}: {entries}");
        f.db.execute("UPDATE fim_baseline SET device=?1 WHERE root_id='d'", [stored as i64]).unwrap();
        let n = f.docs().len();
        let before = f.count("fim_device_renumbered");
        f.rescan();
        let recs = f.records_of(n, "d");
        assert_eq!(recs.len(), entries as usize, "{case}: {:?}", f.since(n));
        for r in &recs {
            assert_eq!(r.get("change").and_then(Value::as_str), Some("replaced"), "{case}: {r:?}");
            assert_eq!(r.get("changed").unwrap(), &Value::Array(vec![Value::from("inode")]), "{case}: {r:?}");
        }
        assert_eq!(f.count("fim_device_renumbered"), before, "{case}: not counted as renumbered");
    }
}

/// The decoding of a device number's major, as glibc's `gnu_dev_major`: the live numbers of a
/// device-mapper volume (major 252), a major above 0xfff, and anonymous devices.
#[test]
fn a_real_block_device_is_a_major_other_than_zero() {
    use spud_agent::fim_watch::real_block_device;
    assert!(real_block_device(makedev(252, 16)) && real_block_device(makedev(252, 15)));
    assert!(real_block_device(makedev(253, 4)) && real_block_device(makedev(8, 1)));
    assert!(real_block_device(makedev(4096, 0)), "a major above 0xfff");
    assert!(!real_block_device(makedev(0, 41)) && !real_block_device(makedev(0, 4095)) && !real_block_device(0));
}
