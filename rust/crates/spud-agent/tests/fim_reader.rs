//! The sensor's file watch reading the root reader's state file: covered roots, the same
//! records and baseline as for its own reads (marked `observed_by: root_reader`), and the
//! hole / covered / stale / refused / missing transitions. The reader's own code writes
//! the state files here ([`spud_agent::rootwatch::run_with`]) from a temporary tree; the
//! test's account stands in for root as the trusted owner.
#![forbid(unsafe_code)]
use spud_agent::{
    event::{MemorySink, Route},
    fim_reader::ReaderConfig,
    fim_watch::{FimPack, PackConfig, RootKind, RootSpec},
    rootwatch::{self, Limits, Place, Rule, RunConfig, SystemOpener},
    rootwatch_format::{self as fmt, Accounts},
    state,
};
use spud_proto::Value;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn me() -> u32 {
    fs::metadata("/proc/self").unwrap().uid()
}
fn write(p: &Path, b: &[u8]) {
    if let Some(d) = p.parent() {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(p, b).unwrap();
}
const STALE: i64 = 15 * 60 * 1000;

struct Fx {
    _state: tempfile::TempDir,
    tree: tempfile::TempDir,
    db: spud_store::Db,
    sink: MemorySink,
    pack: FimPack,
    now: i64,
}

fn specs(t: &Path) -> Vec<RootSpec> {
    vec![
        RootSpec {
            id: "root-ssh".into(),
            group: "authorized_keys",
            path: t.join("root/.ssh"),
            kind: RootKind::Dir { max_depth: 1 },
            hash: true,
            account: false,
        },
        RootSpec {
            id: "cron-spool".into(),
            group: "cron",
            path: t.join("spool/cron"),
            kind: RootKind::Dir { max_depth: 2 },
            hash: true,
            account: false,
        },
        RootSpec { id: "sudoers".into(), group: "sudoers", path: t.join("etc/sudoers"), kind: RootKind::File, hash: true, account: false },
        // Not one of the reader's places, at a path its state also names: never taken from it.
        RootSpec { id: "pam-d".into(), group: "pam", path: t.join("etc/pam.d"), kind: RootKind::Dir { max_depth: 1 }, hash: true, account: false },
    ]
}
fn places(t: &Path) -> Vec<Place> {
    let d = |id: &str, p: PathBuf, depth: u8, rule: Rule| Place { id: id.into(), path: p, kind: fmt::RootKind::Dir, depth, rule };
    vec![
        d("root-ssh", t.join("root/.ssh"), 1, Rule::Ssh { follow_keys: true }),
        d("cron-spool", t.join("spool/cron"), 2, Rule::All),
        Place { id: "sudoers".into(), path: t.join("etc/sudoers"), kind: fmt::RootKind::File, depth: 0, rule: Rule::All },
        d("pam-d", t.join("etc/pam.d"), 1, Rule::All),
    ]
}

impl Fx {
    fn new() -> Fx {
        let state_dir = private();
        let tree = private();
        let t = tree.path();
        write(&t.join("root/.ssh/authorized_keys"), b"ssh-ed25519 AAAA one");
        write(&t.join("root/.ssh/id_ed25519"), b"PRIVATE");
        write(&t.join("spool/cron/crontabs/alice"), b"* * * * * true\n");
        write(&t.join("etc/sudoers"), b"root ALL=(ALL) ALL\n");
        write(&t.join("etc/pam.d/login"), b"auth required pam_unix.so\n");
        fs::create_dir(t.join("run")).unwrap();
        fs::set_permissions(t.join("run"), Permissions::from_mode(0o750)).unwrap();
        let db = state::open_state(state_dir.path(), 0).unwrap();
        let pack = Self::pack(t);
        Fx { _state: state_dir, tree, db, sink: MemorySink::with_capacity(100_000), pack, now: 10_000_000 }
    }
    fn pack(t: &Path) -> FimPack {
        let mut cfg = PackConfig::new(&"ab".repeat(32));
        cfg.reader = Some(ReaderConfig { dir: t.join("run"), owner: me(), stale_ms: STALE, grace_ms: STALE });
        FimPack::new(cfg, specs(t)).unwrap().with_detect(true)
    }
    fn t(&self) -> &Path {
        self.tree.path()
    }
    /// One run of the reader over the tree, stamped now.
    fn reader_run(&self) {
        let cfg = RunConfig {
            out_dir: self.t().join("run"),
            accounts_file: self.t().join("none"),
            passwd: self.t().join("none"),
            owner: me(),
            limits: Limits { owner: me(), ..Limits::default() },
        };
        rootwatch::run_with(&cfg, &places(self.t()), Accounts::None, &mut SystemOpener, self.now).unwrap();
    }
    fn settle(&mut self, rounds: usize) {
        for _ in 0..rounds {
            self.pack.step(&self.db, &mut self.sink, self.now).unwrap();
            self.now += 6_000;
        }
    }
    fn records(&self) -> Vec<(Value, Route)> {
        self.sink.events.iter().map(|e| (e.to_value().unwrap().get("data").unwrap().clone(), e.route())).collect()
    }
    fn holes(&self) -> Vec<(String, String)> {
        let mut st = self.db.prepare("SELECT root_id,reason FROM fim_watch_holes ORDER BY root_id,rel").unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
    }
    fn reader_row(&self) -> Option<(String, Option<String>, i64)> {
        use spud_store::rusqlite::OptionalExtension;
        self.db
            .query_row("SELECT status,code,roots FROM fim_reader_state", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()
            .unwrap()
    }
    fn count(&self, n: &str) -> u64 {
        state::counter(&self.db, n).unwrap()
    }
    fn gaps(&self, reason: &str) -> i64 {
        self.db.query_row("SELECT count(*) FROM gaps WHERE reason=?1", [reason], |r| r.get(0)).unwrap()
    }
    fn baseline(&self, root: &str, path: &str) -> Option<(String, Option<String>)> {
        use spud_store::rusqlite::OptionalExtension;
        self.db
            .query_row(
                "SELECT hash_status,sha256 FROM fim_baseline WHERE root_id=?1 AND path=?2",
                spud_store::rusqlite::params![root, path.as_bytes()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap()
    }
}
fn s(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(x)) => x.clone(),
        Some(o) => o.get("value").and_then(Value::as_str).unwrap_or_default().to_owned(),
        None => String::new(),
    }
}
fn find<'a>(recs: &'a [(Value, Route)], root: &str, path: &str) -> Vec<&'a (Value, Route)> {
    recs.iter().filter(|(d, _)| s(d, "root_id") == root && s(d, "path") == path).collect()
}
fn denied_to_me(p: &Path) -> bool {
    fs::read_dir(p).is_err()
}

#[test]
fn covered_roots_take_the_readers_view_through_the_same_path() {
    let mut f = Fx::new();
    f.reader_run();
    f.settle(4);
    let recs = f.records();
    // Covered roots: read through the reader, listed as such; the other root is the sensor's own.
    assert_eq!(
        f.holes(),
        vec![
            ("cron-spool".to_owned(), "covered_by_reader".to_owned()),
            ("root-ssh".to_owned(), "covered_by_reader".to_owned()),
            ("sudoers".to_owned(), "covered_by_reader".to_owned()),
        ]
    );
    let keys = find(&recs, "root-ssh", "authorized_keys");
    assert_eq!(keys.len(), 1, "{recs:?}");
    let (d, route) = keys[0];
    assert_eq!((s(d, "observed_by"), s(d, "change"), *route), ("root_reader".into(), "baseline".into(), Route::RetainOnly));
    assert_eq!(f.baseline("root-ssh", "authorized_keys").unwrap().1.as_deref(), Some(fmt::hex_digest(b"ssh-ed25519 AAAA one").as_str()));
    assert_eq!(f.baseline("root-ssh", "id_ed25519").unwrap(), ("metadata_only".into(), None), "a private key: metadata only");
    assert_eq!(f.baseline("sudoers", "sudoers").unwrap().0, "hashed");
    assert_eq!(f.baseline("cron-spool", "crontabs/alice").unwrap().0, "hashed");
    assert!(find(&recs, "pam-d", "login").iter().all(|(d, _)| s(d, "observed_by").is_empty()), "not a reader place");
    assert_eq!(f.reader_row(), Some(("ok".into(), None, 3)));
    assert!(state::latches(&f.db).unwrap().is_empty());

    // Changes reach the sensor through the next reader run: modified, created, deleted,
    // alert-eligible like the sensor's own records.
    let n = f.sink.events.len();
    write(&f.t().join("root/.ssh/authorized_keys"), b"ssh-ed25519 AAAA one\nssh-ed25519 CCCC two");
    write(&f.t().join("spool/cron/crontabs/user"), b"@reboot x\n");
    fs::remove_file(f.t().join("spool/cron/crontabs/alice")).unwrap();
    f.now += 1_000;
    f.reader_run();
    f.settle(4);
    let recs: Vec<(Value, Route)> = f.records().into_iter().skip(n).collect();
    let change = |root: &str, path: &str| find(&recs, root, path).iter().map(|(d, r)| (s(d, "change"), *r)).collect::<Vec<_>>();
    assert_eq!(change("root-ssh", "authorized_keys"), [("modified".into(), Route::Alert)]);
    assert_eq!(change("cron-spool", "crontabs/user"), [("created".into(), Route::Alert)]);
    assert_eq!(change("cron-spool", "crontabs/alice"), [("deleted".into(), Route::Alert)]);
    assert!(recs.iter().all(|(d, _)| s(d, "observed_by") == "root_reader" && s(d, "group") != "pam"));
    // Unchanged reader output: nothing new.
    let n = f.sink.events.len();
    f.settle(3);
    assert_eq!(f.sink.events.len(), n);
}

#[test]
fn a_followed_link_carries_its_target_text() {
    let mut f = Fx::new();
    let keys = f.t().join("root/.ssh/authorized_keys");
    fs::remove_file(&keys).unwrap();
    write(&f.t().join("cluster/priv/authorized_keys"), b"ssh-ed25519 DDDD cluster");
    std::os::unix::fs::symlink(f.t().join("cluster/priv/authorized_keys"), &keys).unwrap();
    fs::set_permissions(f.t().join("root/.ssh"), Permissions::from_mode(0o755)).unwrap();
    f.reader_run();
    f.settle(4);
    let recs = f.records();
    let (d, _) = find(&recs, "root-ssh", "authorized_keys")[0];
    assert_eq!(s(d, "link_target"), f.t().join("cluster/priv/authorized_keys").to_string_lossy());
    assert_eq!(d.get("new").unwrap().get("hash_status").and_then(Value::as_str), Some("target_hashed"));
    // The target's content changes: a modification of the link's root entry.
    let n = f.sink.events.len();
    write(&f.t().join("cluster/priv/authorized_keys"), b"ssh-ed25519 EEEE other");
    f.now += 1_000;
    f.reader_run();
    f.settle(3);
    let recs: Vec<(Value, Route)> = f.records().into_iter().skip(n).collect();
    let after = find(&recs, "root-ssh", "authorized_keys");
    assert_eq!(after.len(), 1);
    assert_eq!(s(&after[0].0, "change"), "modified");
}

#[test]
fn a_reader_that_goes_stale_or_missing_leaves_holes_again_with_its_own_reason() {
    let mut f = Fx::new();
    f.reader_run();
    f.settle(3);
    let n = f.sink.events.len();
    // The cron folder is denied to the sensor's account (as on a real machine).
    let crontabs = f.t().join("spool/cron/crontabs");
    fs::set_permissions(&crontabs, Permissions::from_mode(0o000)).unwrap();
    let denied = denied_to_me(&crontabs);
    // No new run for longer than the stale bound.
    f.now += STALE + 1;
    f.settle(3);
    assert_eq!(f.reader_row().unwrap().0, "stale");
    assert_eq!(f.gaps("fim_reader_stale"), 1);
    assert!(f.holes().iter().all(|(_, why)| why != "covered_by_reader"), "{:?}", f.holes());
    if denied {
        assert!(f.holes().contains(&("cron-spool".to_owned(), "reader_stale".to_owned())), "{:?}", f.holes());
    }
    // Back to the sensor's own reads: knowing less (no hash where the reader had one) is
    // not a change; nothing alert-eligible, nothing deleted.
    let recs: Vec<(Value, Route)> = f.records().into_iter().skip(n).collect();
    assert!(recs.iter().all(|(d, r)| *r == Route::RetainOnly || s(d, "change") == "metadata"), "{recs:?}");
    assert!(recs.iter().all(|(d, _)| s(d, "change") != "deleted"), "{recs:?}");
    assert_eq!(f.baseline("cron-spool", "crontabs/alice").unwrap().0, "hashed", "the reader's hash is kept");
    assert!(state::latches(&f.db).unwrap().is_empty(), "not before the grace");
    // Past the grace: latched once.
    f.now += STALE;
    f.settle(2);
    assert!(state::latches(&f.db).unwrap().iter().any(|l| l == "fim_reader"));
    assert_eq!(f.count("fim_reader_latched"), 1);
    // A fresh run: covered again, and nothing seen twice.
    fs::set_permissions(&crontabs, Permissions::from_mode(0o755)).unwrap();
    let n = f.sink.events.len();
    f.reader_run();
    f.settle(3);
    assert_eq!(f.reader_row().unwrap().0, "ok");
    assert!(f.holes().iter().all(|(_, why)| why == "covered_by_reader"), "{:?}", f.holes());
    // The one real change: the folder's mode this test set back.
    let recs: Vec<(Value, Route)> = f.records().into_iter().skip(n).collect();
    assert!(
        recs.iter().all(|(d, r)| *r == Route::RetainOnly || (s(d, "path") == "crontabs" && s(d, "change") == "metadata")),
        "{recs:?}"
    );
    // Its runtime folder gone after it was used here: missing, not "not installed".
    fs::remove_dir_all(f.t().join("run")).unwrap();
    f.settle(2);
    assert_eq!(f.reader_row().unwrap().0, "missing");
    assert_eq!(f.gaps("fim_reader_missing"), 1);
}

#[test]
fn a_state_file_that_fails_a_check_is_not_used() {
    let mut f = Fx::new();
    f.reader_run();
    let state_file = f.t().join("run").join(fmt::FILE_NAME);
    // Writable by others.
    fs::set_permissions(&state_file, Permissions::from_mode(0o666)).unwrap();
    f.settle(2);
    assert_eq!(f.reader_row(), Some(("refused".into(), Some("reader_file_unsafe".into()), 0)));
    assert!(f.holes().iter().all(|(_, why)| why != "covered_by_reader"));
    assert!(f.records().iter().all(|(d, _)| s(d, "observed_by").is_empty()));
    // Bad content, sealed or not.
    fs::set_permissions(&state_file, Permissions::from_mode(0o640)).unwrap();
    let good = fs::read(&state_file).unwrap();
    fs::write(&state_file, String::from_utf8(good.clone()).unwrap().replace("crontabs/alice", "../../etc/x")).unwrap();
    f.now += 6_000;
    f.settle(1);
    assert_eq!(f.reader_row().unwrap().1.as_deref(), Some("reader_state_digest_mismatch"));
    // A folder others may write; stamped far ahead; a link in the file's place.
    fs::write(&state_file, &good).unwrap();
    fs::set_permissions(f.t().join("run"), Permissions::from_mode(0o777)).unwrap();
    f.settle(1);
    assert_eq!(f.reader_row().unwrap().1.as_deref(), Some("reader_dir_unsafe"));
    fs::set_permissions(f.t().join("run"), Permissions::from_mode(0o750)).unwrap();
    let ahead = f.now + 3_600_000;
    let cfg = RunConfig {
        out_dir: f.t().join("run"),
        accounts_file: f.t().join("none"),
        passwd: f.t().join("none"),
        owner: me(),
        limits: Limits { owner: me(), ..Limits::default() },
    };
    rootwatch::run_with(&cfg, &places(f.t()), Accounts::None, &mut SystemOpener, ahead).unwrap();
    f.settle(1);
    assert_eq!(f.reader_row().unwrap().1.as_deref(), Some("reader_time_ahead"));
    fs::remove_file(&state_file).unwrap();
    std::os::unix::fs::symlink(f.t().join("etc/sudoers"), &state_file).unwrap();
    f.settle(1);
    assert_eq!(f.reader_row().unwrap().1.as_deref(), Some("reader_file_unsafe"));
    assert!(f.count("fim_reader_refused") >= 1);
    assert!(f.records().iter().all(|(d, _)| s(d, "observed_by").is_empty()));
    // Never used: no latch, however long.
    f.now += 3 * STALE;
    f.settle(1);
    assert!(!state::latches(&f.db).unwrap().iter().any(|l| l == "fim_reader"));
}

#[test]
fn without_a_reader_nothing_changes() {
    let mut f = Fx::new();
    fs::remove_dir(f.t().join("run")).unwrap();
    f.settle(4);
    assert!(f.reader_row().is_none());
    assert!(f.holes().iter().all(|(_, why)| !why.contains("reader")), "{:?}", f.holes());
    assert!(f.records().iter().all(|(d, _)| s(d, "observed_by").is_empty() && d.get("link_target").is_none()));
    assert!(!f.records().is_empty());
}

#[test]
fn the_first_read_through_the_reader_is_a_baseline_not_a_burst_of_creations() {
    let mut f = Fx::new();
    // The sensor alone first, with root's folder denied to it: a baseline without it.
    let ssh = f.t().join("root/.ssh");
    fs::set_permissions(&ssh, Permissions::from_mode(0o000)).unwrap();
    if !denied_to_me(&ssh) {
        fs::set_permissions(&ssh, Permissions::from_mode(0o700)).unwrap();
        return;
    }
    fs::remove_dir(f.t().join("run")).unwrap();
    f.settle(4);
    assert!(f.holes().contains(&("root-ssh".to_owned(), "fim_watch_failed".to_owned())), "{:?}", f.holes());
    assert!(state::latches(&f.db).unwrap().is_empty(), "a denied folder is not a loss");
    // The reader is installed (and reads as root).
    fs::create_dir(f.t().join("run")).unwrap();
    fs::set_permissions(f.t().join("run"), Permissions::from_mode(0o750)).unwrap();
    fs::set_permissions(&ssh, Permissions::from_mode(0o700)).unwrap();
    f.reader_run();
    fs::set_permissions(&ssh, Permissions::from_mode(0o000)).unwrap();
    let n = f.sink.events.len();
    f.settle(4);
    let recs: Vec<(Value, Route)> = f.records().into_iter().skip(n).collect();
    let keys = find(&recs, "root-ssh", "authorized_keys");
    assert_eq!(keys.len(), 1, "{recs:?}");
    assert_eq!((s(&keys[0].0, "change"), keys[0].1), ("baseline".into(), Route::RetainOnly));
    assert_eq!(keys[0].0.get("initial_baseline"), Some(&Value::Bool(true)));
    // After that first full read, a new file is a creation.
    fs::set_permissions(&ssh, Permissions::from_mode(0o700)).unwrap();
    write(&ssh.join("authorized_keys2"), b"ssh-ed25519 FFFF");
    f.now += 1_000;
    f.reader_run();
    fs::set_permissions(&ssh, Permissions::from_mode(0o000)).unwrap();
    let n = f.sink.events.len();
    f.settle(3);
    let recs: Vec<(Value, Route)> = f.records().into_iter().skip(n).collect();
    let k2 = find(&recs, "root-ssh", "authorized_keys2");
    assert_eq!(k2.len(), 1, "{recs:?}");
    assert_eq!((s(&k2[0].0, "change"), k2[0].1), ("created".into(), Route::Alert));
    // A restart keeps that: the mark is stored.
    f.pack = Fx::pack(f.t());
    let n = f.sink.events.len();
    f.settle(3);
    assert!(f.records().iter().skip(n).all(|(_, r)| *r == Route::RetainOnly));
    fs::set_permissions(&ssh, Permissions::from_mode(0o700)).unwrap();
}

/// The sensor watches the reader's folder with its own watch, so a
/// new state file is read at the next step, not at the next 5-second look.
#[test]
fn a_new_state_file_is_read_at_the_next_step_not_the_next_look() {
    let mut f = Fx::new();
    f.reader_run();
    f.settle(4);
    assert_eq!(f.reader_row(), Some(("ok".into(), None, 3)));
    // A step now: the next 5-second look is due 5 s from here.
    f.pack.step(&f.db, &mut f.sink, f.now).unwrap();
    let looked = f.now;
    let n = f.sink.events.len();
    write(&f.t().join("root/.ssh/authorized_keys"), b"ssh-ed25519 AAAA one\nssh-ed25519 DDDD three");
    f.reader_run();
    // Steps a quarter of a second apart, all well before the next look.
    for _ in 0..8 {
        f.now += 250;
        f.pack.step(&f.db, &mut f.sink, f.now).unwrap();
    }
    assert!(f.now - looked < fimlook(), "still before the 5-second look");
    let recs: Vec<(Value, Route)> = f.records().into_iter().skip(n).collect();
    let changes: Vec<String> = find(&recs, "root-ssh", "authorized_keys").iter().map(|(d, _)| s(d, "change")).collect();
    assert_eq!(changes, ["modified"], "{recs:?}");
    assert!(f.count("fim_reader_watch_wakes") >= 1);
    // The folder goes (a reboot empties /run) and comes back: watched again, and still read.
    fs::remove_dir_all(f.t().join("run")).unwrap();
    f.settle(2);
    fs::create_dir(f.t().join("run")).unwrap();
    fs::set_permissions(f.t().join("run"), Permissions::from_mode(0o750)).unwrap();
    f.settle(2);
    let n = f.sink.events.len();
    let wakes = f.count("fim_reader_watch_wakes");
    f.pack.step(&f.db, &mut f.sink, f.now).unwrap();
    write(&f.t().join("root/.ssh/authorized_keys"), b"ssh-ed25519 EEEE four");
    f.reader_run();
    for _ in 0..8 {
        f.now += 250;
        f.pack.step(&f.db, &mut f.sink, f.now).unwrap();
    }
    assert!(f.count("fim_reader_watch_wakes") > wakes);
    let recs: Vec<(Value, Route)> = f.records().into_iter().skip(n).collect();
    let changes: Vec<String> = find(&recs, "root-ssh", "authorized_keys").iter().map(|(d, _)| s(d, "change")).collect();
    assert_eq!(changes, ["modified"], "{recs:?}");
}
fn fimlook() -> i64 {
    spud_agent::fim_reader::CHECK_MS
}

// ------------------------------------------------- state files of another build (fixtures)

/// When the fixtures in `tests/fixtures/rootwatch/` were written (their `t` line).
const FIXTURE_MS: i64 = 1_800_000_000_000;
fn fixture(name: &str) -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rootwatch").join(name)).unwrap()
}
fn spec(id: &str, group: &'static str, path: PathBuf, kind: RootKind, hash: bool) -> RootSpec {
    RootSpec { id: id.into(), group, path, kind, hash, account: false }
}
/// The sensor's table for a fixture written under `base`, with the settings folder at
/// `settings` under the id `settings_id`.
fn fixture_specs(base: &Path, settings: PathBuf, settings_id: &str) -> Vec<RootSpec> {
    vec![
        spec("root-ssh", "authorized_keys", base.join("root/.ssh"), RootKind::Dir { max_depth: 1 }, true),
        spec("cron-spool", "cron", base.join("var/spool/cron"), RootKind::Dir { max_depth: 2 }, true),
        spec("sudoers", "sudoers", base.join("etc/sudoers"), RootKind::File, true),
        spec("sudoers-d", "sudoers", base.join("etc/sudoers.d"), RootKind::Dir { max_depth: 1 }, true),
        // As `fim_watch::standard_roots` has it: depth 2, metadata only.
        spec(settings_id, "defender", settings, RootKind::Dir { max_depth: 2 }, false),
    ]
}
/// A settings folder on disk shaped like host A's, its private registry folder denied to the
/// sensor's account (when this account can be denied anything). Returns whether it is.
fn settings_tree(s: &Path) -> bool {
    let _ = fs::set_permissions(s.join("gateway-registry/private"), Permissions::from_mode(0o700));
    let _ = fs::remove_dir_all(s);
    write(&s.join("agent.toml"), b"x = 1\n");
    write(&s.join("gateway-registry/index.json"), b"{}");
    write(&s.join("gateway-registry/private/enrolled-1.json"), b"{\"made\":\"up\"}");
    let private = s.join("gateway-registry/private");
    fs::set_permissions(&private, Permissions::from_mode(0o000)).unwrap();
    denied_to_me(&private)
}
/// A pack over `specs` whose reader folder holds `state` as its state file.
struct FxFile {
    _state: tempfile::TempDir,
    _run: tempfile::TempDir,
    db: spud_store::Db,
    sink: MemorySink,
    pack: FimPack,
    now: i64,
}
impl FxFile {
    fn new(specs: Vec<RootSpec>, state: &[u8]) -> FxFile {
        let state_dir = private();
        let run = private();
        fs::set_permissions(run.path(), Permissions::from_mode(0o750)).unwrap();
        let file = run.path().join(fmt::FILE_NAME);
        fs::write(&file, state).unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o640)).unwrap();
        let db = state::open_state(state_dir.path(), 0).unwrap();
        let mut cfg = PackConfig::new(&"ab".repeat(32));
        cfg.reader = Some(ReaderConfig { dir: run.path().into(), owner: me(), stale_ms: STALE, grace_ms: STALE });
        let pack = FimPack::new(cfg, specs).unwrap().with_detect(true);
        FxFile { _state: state_dir, _run: run, db, sink: MemorySink::with_capacity(100_000), pack, now: FIXTURE_MS + 1_000 }
    }
    fn settle(&mut self, rounds: usize) {
        for _ in 0..rounds {
            self.pack.step(&self.db, &mut self.sink, self.now).unwrap();
            self.now += 6_000;
        }
    }
    fn records(&self) -> Vec<(Value, Route)> {
        self.sink.events.iter().map(|e| (e.to_value().unwrap().get("data").unwrap().clone(), e.route())).collect()
    }
    fn holes(&self) -> Vec<(String, String, Vec<u8>)> {
        let mut st = self.db.prepare("SELECT root_id,reason,rel FROM fim_watch_holes ORDER BY root_id,rel").unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().map(Result::unwrap).collect()
    }
    fn holes_of(&self, root: &str) -> Vec<(String, Vec<u8>)> {
        self.holes().into_iter().filter(|(r, _, _)| r == root).map(|(_, why, rel)| (why, rel)).collect()
    }
    fn reader_row(&self) -> (String, i64) {
        self.db.query_row("SELECT status,roots FROM fim_reader_state", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
    }
}

/// Compatibility, a new reader before the sensor is upgraded: a state file written by this
/// build's reader (fixture `state-new.v1`, with the settings place) read by an older
/// sensor. It is used as far as it goes: the four places that sensor
/// knows are covered, and the settings folder, which it does not take from the reader, is
/// still a hole of its own. That sensor's code ran this test with the id `defender-config`;
/// here a sensor table where the settings folder is not a reader place stands in for it. The same file
/// read by this build's sensor covers all five.
#[test]
fn a_new_readers_state_is_used_as_far_as_it_goes() {
    let base = Path::new("/tmp/spud-fx-new");
    let settings = base.join("etc/spudguard");
    let denied = settings_tree(&settings);
    let mut f = FxFile::new(fixture_specs(base, settings.clone(), "settings-unknown"), &fixture("state-new.v1"));
    f.settle(4);
    assert_eq!(f.reader_row(), ("ok".to_owned(), 4), "the file is used, not refused");
    for root in ["root-ssh", "cron-spool", "sudoers", "sudoers-d"] {
        assert_eq!(f.holes_of(root), [("covered_by_reader".to_owned(), Vec::new())], "{root}");
    }
    assert!(f.holes_of("settings-unknown").iter().all(|(why, _)| why != "covered_by_reader"));
    if denied {
        assert!(f.holes_of("settings-unknown").contains(&("fim_watch_failed".to_owned(), b"gateway-registry/private".to_vec())), "{:?}", f.holes());
    }
    let recs = f.records();
    assert_eq!(find(&recs, "root-ssh", "authorized_keys").len(), 1);
    assert!(recs.iter().all(|(d, _)| s(d, "root_id") != "settings-unknown" || s(d, "observed_by").is_empty()));
    // This build's sensor: the settings folder stays its own; only what it could not enter
    // comes from the reader, listed without a hash.
    let mut f = FxFile::new(fixture_specs(base, settings.clone(), "defender-config"), &fixture("state-new.v1"));
    f.settle(10);
    assert_eq!(f.reader_row(), ("ok".to_owned(), 5));
    if denied {
        assert_eq!(f.holes_of("defender-config"), [("covered_by_reader".to_owned(), b"gateway-registry/private".to_vec())]);
        let recs = f.records();
        let (d, _) = find(&recs, "defender-config", "gateway-registry/private/enrolled-1.json")[0];
        assert_eq!(s(d, "observed_by"), "root_reader");
        assert_eq!(d.get("new").unwrap().get("hash_status").and_then(Value::as_str), Some("metadata_only"));
        let (own, _) = find(&recs, "defender-config", "agent.toml")[0];
        assert!(s(own, "observed_by").is_empty(), "what it lists itself stays its own");
        // What the fixture lists and this tree does not have is not taken: the sensor's own.
        assert!(find(&recs, "defender-config", "policy.json").is_empty());
    }
    let _ = fs::set_permissions(settings.join("gateway-registry/private"), Permissions::from_mode(0o700));
}

/// Compatibility, a new sensor before the reader is upgraded: a state file written by an
/// older reader (fixture `state-a07ebd2.v1`, written by the reader of that commit over a
/// made-up tree; it has no settings place) read by this build's sensor. Used as far as it
/// goes: its four places covered, the settings folder still the sensor's own, with its hole.
#[test]
fn todays_readers_state_is_used_as_far_as_it_goes_by_the_new_sensor() {
    let base = Path::new("/tmp/spud-fx-a07ebd2");
    let tree = private();
    let settings = tree.path().join("etc/spudguard");
    let denied = settings_tree(&settings);
    let mut f = FxFile::new(fixture_specs(base, settings.clone(), "defender-config"), &fixture("state-a07ebd2.v1"));
    f.settle(4);
    assert_eq!(f.reader_row(), ("ok".to_owned(), 4), "the file is used, not refused");
    for root in ["root-ssh", "cron-spool", "sudoers", "sudoers-d"] {
        assert_eq!(f.holes_of(root), [("covered_by_reader".to_owned(), Vec::new())], "{root}");
    }
    assert!(f.holes_of("defender-config").iter().all(|(why, _)| why != "covered_by_reader"));
    if denied {
        assert_eq!(f.holes_of("defender-config"), [("fim_watch_failed".to_owned(), b"gateway-registry/private".to_vec())]);
    }
    let recs = f.records();
    assert_eq!(find(&recs, "cron-spool", "crontabs/fixture-user").len(), 1);
    assert!(recs.iter().all(|(d, _)| s(d, "root_id") != "defender-config" || s(d, "observed_by").is_empty()));
    assert!(recs.iter().all(|(_, r)| *r == Route::RetainOnly), "a first baseline everywhere");
    let _ = fs::set_permissions(settings.join("gateway-registry/private"), Permissions::from_mode(0o700));
}

// ----------------------------------------------- the settings folder through the reader

/// Which machine a settings tree is shaped like.
#[derive(Clone, Copy, PartialEq)]
enum Host {
    /// Runs the sensor gateway: `gateway-registry/private`, the gateway's account only.
    A,
    /// Runs the action executor: a hidden `.enrollment`, root only.
    B,
    /// Neither: nothing in the settings folder is denied to the sensor.
    Plain,
}

/// The settings folder (as `defender-config` in `fim_watch::standard_roots`, under a test
/// tree) and the reader's settings place over it (as `rootwatch::fixed_places`).
struct Sx {
    _state: tempfile::TempDir,
    tree: tempfile::TempDir,
    db: spud_store::Db,
    sink: MemorySink,
    pack: FimPack,
    now: i64,
    host: Host,
    denied: bool,
}
impl Sx {
    /// The sensor alone first: its own baseline, its hole.
    fn new(host: Host) -> Sx {
        let state_dir = private();
        let tree = private();
        let s = tree.path().join("etc/spudguard");
        write(&s.join("policy.json"), b"{\"made_up\":1}");
        write(&s.join("protected.json"), b"[]");
        write(&s.join("totp.secret"), b"MADE-UP SECRET");
        write(&s.join("notify.hmac"), b"MADE-UP HMAC");
        write(&s.join("gateway-registry/index.json"), b"{}");
        match host {
            Host::A => write(&s.join("gateway-registry/private/enrolled-1.json"), b"{\"made_up\":\"host-a\"}"),
            Host::B => write(&s.join(".enrollment/totp.secret-pending"), b"MADE-UP PENDING"),
            Host::Plain => {}
        }
        let db = state::open_state(state_dir.path(), 0).unwrap();
        let pack = Self::pack(tree.path());
        let mut x =
            Sx { _state: state_dir, tree, db, sink: MemorySink::with_capacity(100_000), pack, now: 20_000_000, host, denied: false };
        if host != Host::Plain {
            x.deny(true);
            x.denied = denied_to_me(&x.private_dir());
        }
        x.settle(4);
        x
    }
    fn pack(t: &Path) -> FimPack {
        let mut cfg = PackConfig::new(&"ab".repeat(32));
        cfg.reader = Some(ReaderConfig { dir: t.join("run"), owner: me(), stale_ms: STALE, grace_ms: STALE });
        let settings = spud_agent::fim_watch::standard_roots(&[]).into_iter().find(|r| r.id == "defender-config").unwrap();
        let specs = vec![RootSpec { path: t.join("etc/spudguard"), ..settings }];
        FimPack::new(cfg, specs).unwrap().with_detect(true)
    }
    /// The folder the sensor may not enter, relative to the settings folder.
    fn private_rel(&self) -> &'static str {
        match self.host {
            Host::A => "gateway-registry/private",
            Host::B | Host::Plain => ".enrollment",
        }
    }
    fn private_dir(&self) -> PathBuf {
        self.tree.path().join("etc/spudguard").join(self.private_rel())
    }
    fn deny(&self, on: bool) {
        if self.host != Host::Plain {
            fs::set_permissions(self.private_dir(), Permissions::from_mode(if on { 0o000 } else { 0o700 })).unwrap();
        }
    }
    fn install_reader(&self) {
        let run = self.tree.path().join("run");
        if !run.exists() {
            fs::create_dir(&run).unwrap();
            fs::set_permissions(&run, Permissions::from_mode(0o750)).unwrap();
        }
    }
    /// One reader run (it reads as root: the denied folder is opened to it for the run).
    fn reader_run_with(&self, limits: Limits) {
        let place = rootwatch::fixed_places(&[]).into_iter().find(|p| p.id == "defender-config").unwrap();
        let place = Place { path: self.tree.path().join("etc/spudguard"), ..place };
        let cfg = RunConfig {
            out_dir: self.tree.path().join("run"),
            accounts_file: self.tree.path().join("none"),
            passwd: self.tree.path().join("none"),
            owner: me(),
            limits,
        };
        self.deny(false);
        rootwatch::run_with(&cfg, &[place], Accounts::None, &mut SystemOpener, self.now).unwrap();
        self.deny(true);
    }
    fn reader_run(&self) {
        self.reader_run_with(Limits { owner: me(), ..Limits::default() });
    }
    /// Write a file inside the denied folder (as its owner would).
    fn write_private(&self, name: &str, b: &[u8]) {
        self.deny(false);
        write(&self.private_dir().join(name), b);
        self.deny(true);
    }
    fn settle(&mut self, rounds: usize) {
        for _ in 0..rounds {
            self.pack.step(&self.db, &mut self.sink, self.now).unwrap();
            self.now += 6_000;
        }
    }
    fn records_since(&self, n: usize) -> Vec<(Value, Route)> {
        self.sink.events.iter().skip(n).map(|e| (e.to_value().unwrap().get("data").unwrap().clone(), e.route())).collect()
    }
    fn holes(&self) -> Vec<(String, Vec<u8>)> {
        let mut st = self.db.prepare("SELECT reason,rel FROM fim_watch_holes WHERE root_id='defender-config' ORDER BY rel").unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
    }
    fn hole(&self, why: &str) -> Vec<(String, Vec<u8>)> {
        vec![(why.to_owned(), self.private_rel().as_bytes().to_vec())]
    }
    fn inside(&self) -> String {
        match self.host {
            Host::A => "gateway-registry/private/enrolled-1.json".into(),
            Host::B | Host::Plain => ".enrollment/totp.secret-pending".into(),
        }
    }
    fn baseline(&self, path: &str) -> Option<(String, Option<String>)> {
        use spud_store::rusqlite::OptionalExtension;
        self.db
            .query_row(
                "SELECT hash_status,sha256 FROM fim_baseline WHERE root_id='defender-config' AND path=?1",
                [path.as_bytes()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap()
    }
    fn status(&self) -> String {
        self.db.query_row("SELECT status FROM fim_reader_state", [], |r| r.get(0)).unwrap()
    }
}
impl Drop for Sx {
    fn drop(&mut self) {
        if self.host != Host::Plain {
            let _ = fs::set_permissions(self.private_dir(), Permissions::from_mode(0o700));
        }
    }
}
/// A record of something this test does only to stand in for root: the denied folder's
/// own mode is opened and closed around each reader run (a real machine's is not).
fn standin(d: &Value) -> bool {
    matches!(s(d, "path").as_str(), "gateway-registry/private" | ".enrollment") && s(d, "change") == "metadata"
}
fn quiet(recs: &[(Value, Route)]) -> bool {
    recs.iter().all(|(d, r)| (*r == Route::RetainOnly || standin(d)) && s(d, "change") != "deleted")
}

/// With the reader's state in use and the settings place complete, the folder the sensor
/// could not enter is covered and nothing else changes: the rest stays the sensor's own
/// (watched in real time, metadata only), nothing in the folder is hashed, and taking the
/// reader's state is a quiet first baseline of what the sensor could not see.
#[test]
fn only_what_the_sensor_could_not_enter_comes_from_the_reader() {
    for host in [Host::A, Host::B] {
        let mut x = Sx::new(host);
        if !x.denied {
            return;
        }
        assert_eq!(x.holes(), x.hole("fim_watch_failed"), "the sensor alone");
        let n = x.sink.events.len();
        x.install_reader();
        x.reader_run();
        x.settle(4);
        assert_eq!(x.status(), "ok");
        assert_eq!(x.holes(), x.hole("covered_by_reader"));
        assert_eq!(x.baseline(&x.inside()).unwrap(), ("metadata_only".into(), None));
        for own in ["policy.json", "totp.secret", "notify.hmac"] {
            assert_eq!(x.baseline(own).unwrap(), ("metadata_only".into(), None), "{own}");
        }
        let recs = x.records_since(n);
        assert!(quiet(&recs), "{recs:?}");
        let by_reader: Vec<String> = recs.iter().filter(|(d, _)| s(d, "observed_by") == "root_reader").map(|(d, _)| s(d, "path")).collect();
        assert_eq!(by_reader, [x.inside()], "only the denied folder's entry: {recs:?}");
        assert_eq!(s(&find(&recs, "defender-config", &x.inside())[0].0, "change"), "baseline");
        // A setting the sensor lists itself changes: its own record, in real time, without
        // a reader run, with how it settled.
        let n = x.sink.events.len();
        write(&x.tree.path().join("etc/spudguard/policy.json"), b"{\"made_up\":2}");
        x.settle(2);
        let recs = x.records_since(n);
        let p = find(&recs, "defender-config", "policy.json");
        assert_eq!(p.len(), 1, "{recs:?}");
        assert_eq!((s(&p[0].0, "change"), p[0].1), ("modified".to_owned(), Route::Alert));
        assert!(s(&p[0].0, "observed_by").is_empty());
        assert_ne!(s(&p[0].0, "settled"), "scan");
        // A file is added to the denied folder: a creation at the reader's next run, once.
        let n = x.sink.events.len();
        x.write_private("added.json", b"{}");
        x.now += 1_000;
        x.reader_run();
        x.settle(3);
        let recs = x.records_since(n);
        let added = format!("{}/added.json", x.private_rel());
        let a = find(&recs, "defender-config", &added);
        assert_eq!(a.len(), 1, "{recs:?}");
        assert_eq!((s(&a[0].0, "change"), a[0].1, s(&a[0].0, "observed_by")), ("created".into(), Route::Alert, "root_reader".into()));
        assert_eq!(a[0].0.get("new").unwrap().get("sha256"), Some(&Value::Null));
        // Removed again: a deletion at the next run.
        let n = x.sink.events.len();
        x.deny(false);
        fs::remove_file(x.private_dir().join("added.json")).unwrap();
        x.deny(true);
        x.now += 1_000;
        x.reader_run();
        x.settle(3);
        let recs = x.records_since(n);
        let gone: Vec<String> = find(&recs, "defender-config", &added).iter().map(|(d, _)| s(d, "change")).collect();
        assert_eq!(gone, ["deleted"], "{recs:?}");
        // Unchanged reader output: nothing new.
        let n = x.sink.events.len();
        x.reader_run();
        x.settle(3);
        assert!(x.records_since(n).iter().all(|(d, _)| standin(d)), "{:?}", x.records_since(n));
    }
}

/// On a machine where the sensor can enter every folder of the settings place, nothing
/// changes, whether or not the reader lists the place.
#[test]
fn with_no_denied_folder_the_reader_changes_nothing() {
    let mut x = Sx::new(Host::Plain);
    assert!(x.holes().is_empty());
    let n = x.sink.events.len();
    x.install_reader();
    x.reader_run();
    x.settle(4);
    assert_eq!(x.status(), "ok");
    assert!(x.holes().is_empty(), "{:?}", x.holes());
    assert!(x.records_since(n).is_empty(), "{:?}", x.records_since(n));
    let n = x.sink.events.len();
    write(&x.tree.path().join("etc/spudguard/policy.json"), b"{\"made_up\":3}");
    x.settle(2);
    let recs = x.records_since(n);
    assert_eq!(recs.len(), 1);
    assert!(s(&recs[0].0, "observed_by").is_empty());
    let row: i64 = x.db.query_row("SELECT roots FROM fim_reader_state", [], |r| r.get(0)).unwrap();
    assert_eq!(row, 0, "nothing covered");
}

/// The hole goes away only when it is really covered: with the reader missing, stale or
/// refused, or the settings place partial, the folder the sensor may not enter is a hole
/// again; going there and back reports no change, deletes nothing, alerts on nothing.
#[test]
fn the_settings_hole_stays_unless_the_reader_really_covers_it() {
    let mut x = Sx::new(Host::A);
    if !x.denied {
        return;
    }
    x.install_reader();
    x.reader_run();
    x.settle(3);
    assert_eq!(x.holes(), x.hole("covered_by_reader"));
    let n = x.sink.events.len();
    // Missing: used, then its folder is gone.
    fs::remove_dir_all(x.tree.path().join("run")).unwrap();
    x.settle(3);
    assert_eq!(x.status(), "missing");
    assert_eq!(x.holes(), x.hole("reader_missing"));
    assert!(quiet(&x.records_since(n)), "{:?}", x.records_since(n));
    assert!(x.baseline(&x.inside()).is_some(), "kept, not deleted");
    // Back: covered again, nothing seen twice.
    x.install_reader();
    x.reader_run();
    x.settle(3);
    assert_eq!(x.holes(), x.hole("covered_by_reader"));
    // Stale.
    x.now += STALE + 1;
    x.settle(2);
    assert_eq!(x.status(), "stale");
    assert_eq!(x.holes(), x.hole("reader_stale"));
    // Refused (its state file writable by others).
    x.reader_run();
    let file = x.tree.path().join("run").join(fmt::FILE_NAME);
    fs::set_permissions(&file, Permissions::from_mode(0o666)).unwrap();
    x.settle(2);
    assert_eq!(x.status(), "refused");
    assert_eq!(x.holes(), x.hole("reader_refused"));
    fs::set_permissions(&file, Permissions::from_mode(0o640)).unwrap();
    x.reader_run();
    x.settle(2);
    assert_eq!(x.holes(), x.hole("covered_by_reader"));
    // Partial: the reader is fine, its listing of this place is not complete.
    x.reader_run_with(Limits { owner: me(), root_entries: 3, ..Limits::default() });
    x.settle(3);
    assert_eq!(x.status(), "ok");
    assert_eq!(x.holes(), x.hole("fim_watch_failed"));
    // Complete again.
    x.reader_run();
    x.settle(3);
    assert_eq!(x.holes(), x.hole("covered_by_reader"));
    let recs = x.records_since(n);
    assert!(quiet(&recs), "{recs:?}");
    assert!(recs.iter().all(|(d, _)| s(d, "path") != x.inside()), "the entry never reported again: {recs:?}");
    assert!(!state::latches(&x.db).unwrap().iter().any(|l| l == "fim_loss"));
}

/// A denied folder is covered only with a state file at least as new as the last event the
/// sensor saw on that folder: an older one waits for the next run.
#[test]
fn an_older_reader_view_waits_for_a_newer_run() {
    let mut x = Sx::new(Host::A);
    if !x.denied {
        return;
    }
    x.install_reader();
    let run = x.tree.path().join("run");
    x.reader_run();
    fs::rename(run.join(fmt::FILE_NAME), x.tree.path().join("held")).unwrap();
    x.settle(1);
    // The folder changes after that run (the sensor sees its change), and a file is added.
    x.now += 1_000;
    x.write_private("later.json", b"{}");
    x.settle(2);
    // The older state arrives: not taken.
    fs::rename(x.tree.path().join("held"), run.join(fmt::FILE_NAME)).unwrap();
    let n = x.sink.events.len();
    x.settle(2);
    assert_eq!(x.status(), "ok");
    assert_eq!(x.holes(), x.hole("fim_watch_failed"));
    assert!(state::counter(&x.db, "fim_reader_cover_waits").unwrap() >= 1);
    // A run after it: taken, with both entries, each once.
    x.reader_run();
    x.settle(3);
    assert_eq!(x.holes(), x.hole("covered_by_reader"));
    let recs = x.records_since(n);
    for p in [x.inside(), "gateway-registry/private/later.json".to_owned()] {
        assert_eq!(find(&recs, "defender-config", &p).len(), 1, "{p}: {recs:?}");
    }
}

/// An older reader's hash of a name the reader now never opens (a crontab named like a
/// token) is not used: the entry is metadata only, and no such hash leaves the machine.
#[test]
fn an_older_readers_hash_of_a_secrets_name_is_not_used() {
    let base = Path::new("/tmp/spud-fx-a07ebd2");
    let mut st = fmt::parse(&fixture("state-a07ebd2.v1")).unwrap();
    let cron = st.roots.iter_mut().find(|r| r.id == "cron-spool").unwrap();
    let mut e = cron.entries.get(&b"crontabs/fixture-user"[..]).unwrap().clone();
    e.ino += 100;
    cron.entries.insert(b"crontabs/job.token".to_vec(), e);
    st.totals.entries += 1;
    let tree = private();
    let mut f = FxFile::new(fixture_specs(base, tree.path().join("etc/spudguard"), "defender-config"), &fmt::encode(&st));
    f.settle(6);
    assert_eq!(f.reader_row().0, "ok");
    let recs = f.records();
    let tok = find(&recs, "cron-spool", "crontabs/job.token");
    assert_eq!(tok.len(), 1, "{recs:?}");
    let new = tok[0].0.get("new").unwrap();
    assert_eq!((new.get("sha256"), new.get("hash_status").and_then(Value::as_str)), (Some(&Value::Null), Some("metadata_only")));
    assert_eq!(find(&recs, "cron-spool", "crontabs/fixture-user")[0].0.get("new").unwrap().get("hash_status").and_then(Value::as_str), Some("hashed"));
}

/// One never-hash rule for the sensor and the reader: a file the sensor reads itself whose
/// name marks a secret is metadata only. A file an older build hashed under that name is
/// not a change when this build stops hashing it (no record, no alert); its next real
/// change is.
#[test]
fn the_sensors_own_reads_follow_the_readers_never_hash_rule_quietly() {
    let mut f = Fx::new();
    fs::remove_dir(f.t().join("run")).unwrap();
    write(&f.t().join("etc/pam.d/job.token"), b"MADE-UP TOKEN");
    f.settle(4);
    assert_eq!(f.baseline("pam-d", "job.token").unwrap(), ("metadata_only".into(), None));
    assert_eq!(f.baseline("pam-d", "login").unwrap().0, "hashed");
    // As an older build left it: hashed.
    f.db.execute(
        "UPDATE fim_baseline SET sha256=?1, hash_status='hashed' WHERE root_id='pam-d' AND path=?2",
        spud_store::rusqlite::params![fmt::hex_digest(b"MADE-UP TOKEN"), b"job.token".to_vec()],
    )
    .unwrap();
    f.pack = Fx::pack(f.t());
    let n = f.sink.events.len();
    f.settle(4);
    let recs: Vec<(Value, Route)> = f.records().into_iter().skip(n).collect();
    assert!(find(&recs, "pam-d", "job.token").is_empty(), "{recs:?}");
    assert!(f.count("fim_hash_kept_unread") >= 1);
    // A real change of it is still seen, without a hash.
    write(&f.t().join("etc/pam.d/job.token"), b"ANOTHER MADE-UP TOKEN");
    f.settle(2);
    let recs: Vec<(Value, Route)> = f.records().into_iter().skip(n).collect();
    let t = find(&recs, "pam-d", "job.token");
    assert_eq!(t.len(), 1, "{recs:?}");
    assert_eq!((s(&t[0].0, "change"), t[0].1), ("modified".to_owned(), Route::Alert));
    assert_eq!(t[0].0.get("new").unwrap().get("sha256"), Some(&Value::Null));
}

/// The settings folder's closed folder, covered by the reader, is removed: its hole ends
/// (it is not a place the sensor cannot see), what the reader had listed in it is reported
/// gone once, and nothing is latched. Made again and still closed: a hole of its own again
/// until the reader's next run covers it.
#[test]
fn a_covered_folder_that_is_removed_is_no_hole() {
    let mut x = Sx::new(Host::B);
    if !x.denied {
        return;
    }
    x.install_reader();
    x.reader_run();
    x.settle(3);
    assert_eq!(x.holes(), x.hole("covered_by_reader"));
    let n = x.sink.events.len();
    x.deny(false);
    fs::remove_dir_all(x.private_dir()).unwrap();
    x.settle(3);
    assert!(x.holes().is_empty(), "removed: {:?}", x.holes());
    // The reader's next run, with no closed folder to open for it.
    x.now += 1_000;
    let place = rootwatch::fixed_places(&[]).into_iter().find(|p| p.id == "defender-config").unwrap();
    let place = Place { path: x.tree.path().join("etc/spudguard"), ..place };
    let cfg = RunConfig {
        out_dir: x.tree.path().join("run"),
        accounts_file: x.tree.path().join("none"),
        passwd: x.tree.path().join("none"),
        owner: me(),
        limits: Limits { owner: me(), ..Limits::default() },
    };
    rootwatch::run_with(&cfg, &[place], Accounts::None, &mut SystemOpener, x.now).unwrap();
    x.settle(3);
    assert!(x.holes().is_empty(), "after the reader's next run: {:?}", x.holes());
    let recs = x.records_since(n);
    let gone: Vec<String> = find(&recs, "defender-config", &x.inside()).iter().map(|(d, _)| s(d, "change")).collect();
    assert_eq!(gone, ["deleted"], "{recs:?}");
    assert!(!state::latches(&x.db).unwrap().iter().any(|l| l == "fim_loss"), "{:?}", state::latches(&x.db).unwrap());
    // Made again, closed: a hole until the reader covers it again.
    write(&x.private_dir().join("totp.secret-pending"), b"MADE-UP PENDING");
    x.deny(true);
    x.settle(3);
    assert_eq!(x.holes(), x.hole("fim_watch_failed"));
    x.now += 1_000;
    x.reader_run();
    x.settle(3);
    assert_eq!(x.holes(), x.hole("covered_by_reader"));
    x.deny(false);
}

/// Inventory: an entry the reader listed but did not hash this run (its per-run
/// budget) is not read: the scan of that covered root is not whole, without a latch of its
/// own and without reporting anything deleted; a run within the budget makes it whole again.
#[test]
fn an_entry_the_reader_deferred_makes_its_scan_not_whole() {
    let mut f = Fx::new();
    let run = |f: &Fx, run_bytes: u64| {
        let cfg = RunConfig {
            out_dir: f.t().join("run"),
            accounts_file: f.t().join("none"),
            passwd: f.t().join("none"),
            owner: me(),
            limits: Limits { owner: me(), run_bytes, ..Limits::default() },
        };
        rootwatch::run_with(&cfg, &places(f.t()), Accounts::None, &mut SystemOpener, f.now).unwrap();
    };
    run(&f, 1 << 20);
    f.settle(4);
    let whole = |f: &Fx| -> Option<bool> {
        f.db.query_row("SELECT last_scan_whole FROM fim_roots WHERE root_id='root-ssh'", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(whole(&f), Some(true));
    let n = f.sink.events.len();
    f.now += 1_000;
    // Without its previous state file the reader cannot take the hashes from it: what it must
    // read is over the budget.
    fs::remove_file(f.t().join("run").join(fmt::FILE_NAME)).unwrap();
    run(&f, 1);
    f.settle(4);
    assert_eq!(whole(&f), Some(false), "a deferred hash: not read");
    assert!(f.count("fim_reader_unread_entries") >= 1);
    assert!(!state::latches(&f.db).unwrap().iter().any(|l| l == "fim_loss"), "no latch of its own");
    let recs: Vec<(Value, Route)> = f.records().into_iter().skip(n).collect();
    assert!(recs.iter().all(|(d, _)| s(d, "change") != "deleted"), "{recs:?}");
    f.now += 1_000;
    run(&f, 1 << 20);
    f.settle(4);
    assert_eq!(whole(&f), Some(true));
}

/// An entry whose hash the reader deferred keeps its metadata. A change
/// of its mode is reported once (`hash_status: "deferred"`, no content hash, the content said
/// to be unverified); unchanged, nothing more is sent. A reader place over its budget at every run keeps every scan of it not whole, so a
/// `fim_loss` latched for another reason says not recovered for as long as the budget is short.
#[test]
fn a_deferred_entry_keeps_its_metadata_and_an_over_budget_place_stays_not_whole() {
    let mut f = Fx::new();
    let run = |f: &Fx, run_bytes: u64| {
        let cfg = RunConfig {
            out_dir: f.t().join("run"),
            accounts_file: f.t().join("none"),
            passwd: f.t().join("none"),
            owner: me(),
            limits: Limits { owner: me(), run_bytes, ..Limits::default() },
        };
        rootwatch::run_with(&cfg, &places(f.t()), Accounts::None, &mut SystemOpener, f.now).unwrap();
    };
    run(&f, 1 << 20);
    f.settle(4);
    state::latch(&f.db, "fim_loss", f.now).unwrap();
    let answer = |f: &Fx| {
        let row = state::latch_rows(&f.db, 8).unwrap().into_iter().find(|l| l.name == "fim_loss").unwrap();
        spud_agent::recovery::recovered(&f.db, &row).unwrap()
    };
    assert_eq!(answer(&f), None);
    // Over budget at every run from now on.
    let n = f.sink.events.len();
    fs::set_permissions(f.t().join("root/.ssh/authorized_keys"), Permissions::from_mode(0o600)).unwrap();
    for _ in 0..3 {
        // The reader's next run (fresh), and the root's next scheduled scan through it.
        f.now += 13 * 3600 * 1000;
        run(&f, 1);
        f.settle(6);
        assert_eq!(answer(&f), Some(false), "not whole at every scan");
    }
    let recs: Vec<(Value, Route)> = f.records().into_iter().skip(n).collect();
    let keys = find(&recs, "root-ssh", "authorized_keys");
    assert_eq!(keys.len(), 1, "the mode change, once: {recs:?}");
    let new = keys[0].0.get("new").unwrap();
    assert_eq!(new.get("hash_status").and_then(Value::as_str), Some("deferred"));
    assert_eq!(new.get("sha256"), Some(&Value::Null));
    // The change time moved with the mode, and the content was not read: "modified", with
    // the content said to be unverified, never a claim about it.
    assert_eq!(s(&keys[0].0, "change"), "modified");
    let changed = keys[0].0.get("changed").and_then(Value::as_array).unwrap();
    assert!(changed.contains(&Value::from("mode")) && changed.contains(&Value::from("content_unverified")), "{changed:?}");
}

/// Entries the reader put off are told in the delivered rich record with
/// no latch (`fim_coverage`: `reader_deferred` and the file count), and the member is absent
/// again after the next whole scan once the reader is within its budget.
#[test]
fn entries_the_reader_put_off_are_told_in_the_rich_record() {
    let mut f = Fx::new();
    let run = |f: &Fx, run_bytes: u64| {
        let cfg = RunConfig {
            out_dir: f.t().join("run"),
            accounts_file: f.t().join("none"),
            passwd: f.t().join("none"),
            owner: me(),
            limits: Limits { owner: me(), run_bytes, ..Limits::default() },
        };
        rootwatch::run_with(&cfg, &places(f.t()), Accounts::None, &mut SystemOpener, f.now).unwrap();
    };
    let coverage = |f: &Fx| -> Option<Value> {
        f.db.execute_batch(
            "CREATE TABLE IF NOT EXISTS endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,next_ms INTEGER NOT NULL DEFAULT 0,
                backoff_ms INTEGER NOT NULL DEFAULT 1000,status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0)",
        )
        .unwrap();
        let mut sink = MemorySink::with_capacity(1 << 20);
        spud_agent::health::runtime_report(&f.db, &mut sink, f.now, true, &"03".repeat(32)).unwrap();
        sink.documents().pop().unwrap().get("data").unwrap().get("fim_coverage").cloned()
    };
    run(&f, 1 << 20);
    f.settle(4);
    assert_eq!(coverage(&f), None);
    for _ in 0..2 {
        f.now += 13 * 3600 * 1000;
        // Without its previous state file the reader must read everything: over the budget.
        fs::remove_file(f.t().join("run").join(fmt::FILE_NAME)).unwrap();
        run(&f, 1);
        f.settle(6);
        let c = coverage(&f).expect("told");
        assert_eq!(c.get("by_cause").and_then(|b| b.get("reader_deferred")).and_then(Value::as_u64), Some(c.get("roots_not_whole").and_then(Value::as_u64).unwrap()));
        assert!(c.get("reader_deferred_files").and_then(Value::as_u64).unwrap() >= 1, "{c:?}");
    }
    assert!(state::latches(&f.db).unwrap().is_empty(), "{:?}", state::latches(&f.db).unwrap());
    f.now += 13 * 3600 * 1000;
    run(&f, 1 << 20);
    f.settle(6);
    assert_eq!(coverage(&f), None, "within its budget again");
    assert!(f.count("fim_reader_unread_entries") >= 2, "the counter of what happened stays");
}

/// One first-scan rule for every root. A place the reader
/// covers is listed only in part at every run (its entry bound), so each scan of it ends not
/// whole. The first that ends is still its baseline: a key file made after it is `created` and
/// alerts, once; the third incomplete scan repeats nothing.
#[test]
fn a_reader_place_never_listed_whole_still_tells_a_creation() {
    let mut f = Fx::new();
    let ssh = f.t().join("root/.ssh");
    write(&ssh.join("zz1"), b"x");
    write(&ssh.join("zz2"), b"x");
    // Three entries a place: the sorted listing stops before the last name.
    let run = |f: &Fx| {
        let cfg = RunConfig {
            out_dir: f.t().join("run"),
            accounts_file: f.t().join("none"),
            passwd: f.t().join("none"),
            owner: me(),
            limits: Limits { owner: me(), root_entries: 3, ..Limits::default() },
        };
        rootwatch::run_with(&cfg, &places(f.t()), Accounts::None, &mut SystemOpener, f.now).unwrap();
    };
    let whole = |f: &Fx| -> Option<bool> {
        f.db.query_row("SELECT last_scan_whole FROM fim_roots WHERE root_id='root-ssh'", [], |r| r.get(0)).unwrap()
    };
    run(&f);
    f.settle(4);
    assert_eq!(whole(&f), Some(false), "scan 1 not whole");
    let first: Vec<(Value, Route)> = f.records();
    let keys = find(&first, "root-ssh", "authorized_keys");
    assert_eq!((s(&keys[0].0, "change"), keys[0].1), ("baseline".into(), Route::RetainOnly));
    // A real creation, then scan 2, still not whole.
    write(&ssh.join("authorized_keys2"), b"ssh-ed25519 FFFF");
    f.now += 1_000;
    run(&f);
    let n = f.sink.events.len();
    f.settle(4);
    assert_eq!(whole(&f), Some(false), "scan 2 not whole");
    let recs: Vec<(Value, Route)> = f.records().into_iter().skip(n).collect();
    let k2 = find(&recs, "root-ssh", "authorized_keys2");
    assert_eq!(k2.len(), 1, "{recs:?}");
    assert_eq!((s(&k2[0].0, "change"), k2[0].1), ("created".into(), Route::Alert));
    assert_eq!(k2[0].0.get("initial_baseline"), Some(&Value::Bool(false)));
    // Scan 3, not whole either: nothing about it again.
    f.now += 1_000;
    run(&f);
    let n = f.sink.events.len();
    f.settle(4);
    assert_eq!(whole(&f), Some(false), "scan 3 not whole");
    let recs: Vec<(Value, Route)> = f.records().into_iter().skip(n).collect();
    assert!(find(&recs, "root-ssh", "authorized_keys2").is_empty(), "{recs:?}");
}
