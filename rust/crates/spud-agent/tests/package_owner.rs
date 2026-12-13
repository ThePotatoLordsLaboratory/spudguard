//! Which package owns a watched file, and whether its content is what dpkg records
//! (`owner_package`, `matches_package`, `package_check` in the file watch's records), from
//! a made-up dpkg database in a temporary folder (made-up package names; the test's own
//! account stands in for root as the database's trusted owner).
#![forbid(unsafe_code)]
use spud_agent::{
    event::MemorySink,
    fim_watch::{FimPack, PackConfig, RootKind, RootSpec},
    md5sum::md5,
    package_owner::{self, IndexState, Lookup, OwnerConfig, PackageOwners, Place},
    state,
};
use spud_proto::Value;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn me() -> u32 {
    fs::metadata("/proc/self").unwrap().uid()
}
fn write(p: &Path, b: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, b).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
}
fn hex(d: [u8; 16]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}
fn s(p: &Path) -> String {
    p.to_str().unwrap().to_owned()
}

const LOGIN: &[u8] = b"auth required pam_example.so\n";
const JOB: &[u8] = b"0 * * * * root /usr/bin/true\n";

struct Fx {
    _state: tempfile::TempDir,
    tree: tempfile::TempDir,
    db: spud_store::Db,
    sink: MemorySink,
    pack: FimPack,
    now: i64,
}
impl Fx {
    fn t(&self) -> &Path {
        self.tree.path()
    }
    fn new() -> Fx {
        let state_dir = private();
        let tree = private();
        let t = tree.path();
        let etc = t.join("etc");
        write(&etc.join("pam.d/example-login"), LOGIN);
        write(&etc.join("pam.d/common-example"), b"made by a maintainer script\n");
        write(&etc.join("cron.d/example-job"), JOB);
        write(&etc.join("pam.d/old-thing"), b"left over\n");
        write(&etc.join("pam.d/example.key"), b"not a real key\n");
        fs::create_dir_all(t.join("dpkg/info")).unwrap();
        fs::create_dir_all(t.join("dpkg/updates")).unwrap();
        for d in ["dpkg", "dpkg/info", "dpkg/updates"] {
            fs::set_permissions(t.join(d), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let status = format!(
            "Package: example-pam-config\nStatus: install ok installed\nArchitecture: all\nConffiles:\n {login} {login_md5}\n {key} {key_md5}\n {old} 00000000000000000000000000000000 obsolete\nDescription: made up\n with a long description line\n\n\
             Package: example-gone\nStatus: deinstall ok not-installed\nConffiles:\n {common} {zero}\n\n\
             Package: ../evil\nStatus: install ok installed\nConffiles:\n {common} {zero}\n\n\
             Package: example-cron\nStatus: install ok installed\nDescription: {long}\n\n",
            login = s(&etc.join("pam.d/example-login")),
            login_md5 = hex(md5(LOGIN)),
            old = s(&etc.join("pam.d/old-thing")),
            key = s(&etc.join("pam.d/example.key")),
            key_md5 = hex(md5(b"not a real key\n")),
            common = s(&etc.join("pam.d/common-example")),
            zero = "11111111111111111111111111111111",
            long = "x".repeat(10_000),
        );
        write(&t.join("dpkg/status"), status.as_bytes());
        let job = s(&etc.join("cron.d/example-job"));
        write(
            &t.join("dpkg/info/example-cron:amd64.list"),
            format!("/.\n/usr\n/usr/share/doc/example-cron\n{}\n{job}\n{}\n", s(&etc.join("cron.d")), "/y".repeat(3000)).as_bytes(),
        );
        write(
            &t.join("dpkg/info/example-cron:amd64.md5sums"),
            format!("{}  {}\n{}  usr/share/doc/example-cron/copyright\n", hex(md5(JOB)), job.trim_start_matches('/'), "2".repeat(32))
                .as_bytes(),
        );
        write(&t.join("dpkg/info/example-cron.postinst"), b"#!/bin/sh\n");
        let db = state::open_state(state_dir.path(), 0).unwrap();
        let pack = Self::pack(t, Self::owners(t));
        Fx { _state: state_dir, tree, db, sink: MemorySink::with_capacity(100_000), pack, now: 10_000_000 }
    }
    fn owners(t: &Path) -> OwnerConfig {
        OwnerConfig { status: t.join("dpkg/status"), updates: t.join("dpkg/updates"), info: t.join("dpkg/info"), owner: me() }
    }
    fn pack(t: &Path, owners: OwnerConfig) -> FimPack {
        let mut cfg = PackConfig::new(&"ab".repeat(32));
        cfg.reader = None;
        cfg.packages = Some(owners);
        let roots = vec![
            RootSpec {
                id: "pam-d".into(),
                group: "pam",
                path: t.join("etc/pam.d"),
                kind: RootKind::Dir { max_depth: 1 },
                hash: true,
                account: false,
            },
            RootSpec {
                id: "cron-d".into(),
                group: "cron",
                path: t.join("etc/cron.d"),
                kind: RootKind::Dir { max_depth: 1 },
                hash: true,
                account: false,
            },
        ];
        FimPack::new(cfg, roots).unwrap()
    }
    fn settle(&mut self, rounds: usize) {
        for _ in 0..rounds {
            self.pack.step(&self.db, &mut self.sink, self.now).unwrap();
            self.now += 1100;
        }
    }
    /// The last record of `path` in `root`.
    fn last(&self, root: &str, path: &str) -> Value {
        self.sink
            .documents()
            .into_iter()
            .rev()
            .map(|d| d.get("data").unwrap().clone())
            .find(|d| {
                d.get("root_id").and_then(Value::as_str) == Some(root)
                    && d.get("path").and_then(|p| p.get("value")).and_then(Value::as_str) == Some(path)
            })
            .unwrap_or_else(|| panic!("no record of {root}/{path}"))
    }
}
fn fields(v: &Value) -> (Value, Value, Value) {
    let g = |k: &str| v.get(k).cloned().unwrap_or(Value::from("<absent>"));
    (g("owner_package"), g("matches_package"), g("package_check"))
}
fn t3(owner: Value, matches: Value, check: &str) -> (Value, Value, Value) {
    (owner, matches, Value::from(check))
}

#[test]
fn records_say_which_package_ships_a_file_and_whether_it_still_matches() {
    let mut f = Fx::new();
    f.settle(3);
    assert_eq!(
        fields(&f.last("pam-d", "example-login")),
        t3(Value::from("example-pam-config"), Value::Bool(true), "compared")
    );
    // Made by a maintainer script: no package lists it, nothing to compare with.
    assert_eq!(fields(&f.last("pam-d", "common-example")), t3(Value::Null, Value::from("unknown"), "not_listed"));
    assert_eq!(
        fields(&f.last("pam-d", "old-thing")),
        t3(Value::from("example-pam-config"), Value::from("unknown"), "obsolete_conffile")
    );
    // Owned through its package's list, checksum from its md5sums.
    assert_eq!(fields(&f.last("cron-d", "example-job")), t3(Value::from("example-cron"), Value::Bool(true), "compared"));
    // A file the sensor never hashes (named like a key) is never compared.
    assert_eq!(
        fields(&f.last("pam-d", "example.key")),
        t3(Value::from("example-pam-config"), Value::from("unknown"), "not_hashed")
    );
    // Folders get none of the fields.
    assert_eq!(f.last("pam-d", ".").get("owner_package"), None);
    // Changed: no longer what the package ships.
    write(&f.t().join("etc/pam.d/example-login"), b"auth sufficient pam_permit.so\n");
    f.settle(3);
    let rec = f.last("pam-d", "example-login");
    assert_eq!(rec.get("change").and_then(Value::as_str), Some("modified"));
    assert_eq!(fields(&rec), t3(Value::from("example-pam-config"), Value::Bool(false), "compared"));
    // Put back as shipped: matches again.
    write(&f.t().join("etc/pam.d/example-login"), LOGIN);
    f.settle(3);
    assert_eq!(fields(&f.last("pam-d", "example-login")).1, Value::Bool(true));
    // Removed: who owned it, nothing to compare.
    fs::remove_file(f.t().join("etc/cron.d/example-job")).unwrap();
    f.settle(3);
    let rec = f.last("cron-d", "example-job");
    assert_eq!(rec.get("change").and_then(Value::as_str), Some("deleted"));
    assert_eq!(fields(&rec), (Value::from("example-cron"), Value::from("<absent>"), Value::from("removed")));
    assert!(state::counter(&f.db, "fim_package_compare_bytes").unwrap() > 0);
    assert_eq!(state::counter(&f.db, "package_index_built").unwrap(), 1, "built once, the database did not change");
    let row: (String, i64, bool) = f
        .db
        .query_row("SELECT state,entries,fresh FROM package_index_state", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap();
    assert_eq!((row.0.as_str(), row.2), ("ready", true));
    assert!(row.1 >= 3, "{row:?}");
}

#[test]
fn a_database_that_changed_is_stale_until_rebuilt_and_never_says_false_meanwhile() {
    let mut f = Fx::new();
    f.settle(3);
    // dpkg runs: its status changes (a new version's checksum), and the file with it.
    let new_login = b"auth required pam_example.so new_option\n";
    let status = fs::read_to_string(f.t().join("dpkg/status")).unwrap().replace(&hex(md5(LOGIN)), &hex(md5(new_login)));
    write(&f.t().join("dpkg/status.new"), status.as_bytes());
    fs::rename(f.t().join("dpkg/status.new"), f.t().join("dpkg/status")).unwrap();
    write(&f.t().join("etc/pam.d/example-login"), new_login);
    // Inside the rebuild's rest after the first build: the old index answers, stale.
    f.now += 5_000;
    f.settle(2);
    let rec = f.last("pam-d", "example-login");
    assert_eq!(fields(&rec), t3(Value::from("example-pam-config"), Value::from("unknown"), "index_stale"));
    // Rebuilt: the new version matches.
    f.now += 20_000;
    f.settle(2);
    write(&f.t().join("etc/pam.d/example-login"), b"x");
    f.settle(3);
    assert_eq!(fields(&f.last("pam-d", "example-login")).1, Value::Bool(false), "fresh again: a difference is said");
    write(&f.t().join("etc/pam.d/example-login"), new_login);
    f.settle(3);
    assert_eq!(fields(&f.last("pam-d", "example-login")).1, Value::Bool(true));
    assert_eq!(state::counter(&f.db, "package_index_built").unwrap(), 2);
}

#[test]
fn without_dpkg_nothing_is_said_and_an_unsafe_database_is_refused() {
    // No status file: not a dpkg machine, no fields at all.
    let mut f = Fx::new();
    let mut none = Fx::owners(f.t());
    none.status = f.t().join("nowhere/status");
    f.pack = Fx::pack(f.t(), none);
    f.settle(3);
    let rec = f.last("pam-d", "example-login");
    assert_eq!(fields(&rec), (Value::from("<absent>"), Value::from("<absent>"), Value::from("<absent>")));
    // A status file anyone may write: refused, nothing about ownership.
    let mut f = Fx::new();
    fs::set_permissions(f.t().join("dpkg/status"), fs::Permissions::from_mode(0o666)).unwrap();
    f.settle(3);
    assert_eq!(fields(&f.last("pam-d", "example-login")), t3(Value::Null, Value::from("unknown"), "index_refused"));
    assert_eq!(state::counter(&f.db, "package_index_refused").unwrap(), 1);
    let st: (String, Option<String>) =
        f.db.query_row("SELECT state,code FROM package_index_state", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(st, ("refused".into(), Some("db_file_unsafe".into())));
}

/// The index keeps at most `MAX_ENTRIES` paths and `MAX_STORED_BYTES`; one that reaches a
/// bound is partial, and a path it does not hold is then unknown, never "not listed". A
/// list larger than a step's read budget is read over several steps.
#[test]
fn the_index_is_bounded_and_a_large_list_is_read_over_several_steps() {
    let t = private();
    let p = t.path();
    for d in ["info", "updates"] {
        fs::create_dir_all(p.join(d)).unwrap();
    }
    write(&p.join("status"), b"Package: example-big\nStatus: install ok installed\n\n");
    let watched = p.join("watched");
    // 6,000 watched paths in one list, after 3 MiB of others: over the entry bound and over
    // one step's read budget.
    let mut list = Vec::new();
    while list.len() < 3 * 1024 * 1024 {
        list.extend_from_slice(b"/usr/share/example-big/some/long/enough/path/name\n");
    }
    for i in 0..6000 {
        list.extend_from_slice(format!("{}/f{i:05}\n", s(&watched)).as_bytes());
    }
    write(&p.join("info/example-big.list"), &list);
    let cfg = OwnerConfig { status: p.join("status"), updates: p.join("updates"), info: p.join("info"), owner: me() };
    let mut idx = PackageOwners::new(cfg, vec![Place { path: watched.as_os_str().as_encoded_bytes().to_vec(), depth: Some(1) }]);
    let mut steps = 0;
    let mut now = 1_000_000;
    while idx.summary() == (0, 0, false, false) {
        let notes = idx.step(now);
        assert!(notes.bytes_read <= package_owner::STEP_READ_BYTES, "{notes:?}");
        steps += 1;
        now += 1000;
        assert!(steps < 50, "never finished");
    }
    assert!(steps >= 2, "read over several steps: {steps}");
    let (entries, bytes, complete, fresh) = idx.summary();
    assert_eq!(entries, package_owner::MAX_ENTRIES);
    assert!(bytes <= package_owner::MAX_STORED_BYTES);
    assert!(!complete && fresh);
    assert_eq!(idx.state(), IndexState::Ready);
    let held = format!("{}/f00000", s(&watched));
    assert!(matches!(idx.lookup(held.as_bytes()), Lookup::Found { ref owners, complete: false, .. } if owners == &["example-big".to_owned()]));
    let dropped = format!("{}/f05999", s(&watched));
    assert!(matches!(idx.lookup(dropped.as_bytes()), Lookup::Found { ref owners, complete: false, .. } if owners.is_empty()));
    // A path outside every watched place is never kept.
    assert!(matches!(idx.lookup(b"/usr/share/example-big/some/long/enough/path/name"), Lookup::Found { ref owners, .. } if owners.is_empty()));
    let _ = PathBuf::new();
    let _ = fs::metadata(p).unwrap().mode();
}
