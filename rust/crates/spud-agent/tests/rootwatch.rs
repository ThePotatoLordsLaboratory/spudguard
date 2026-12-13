//! The root reader (`spud-rootwatch`) against a temporary tree: what it lists, what it
//! opens (counted through its one opening function), links, bounds, the account list and
//! the atomic state file. The tree belongs to the test's own account, which stands in
//! for root (`Limits::owner`, `RunConfig::owner`).
#![forbid(unsafe_code)]
use spud_agent::rootwatch::{
    self, Account, Limits, Opener, Place, Rule, RunConfig, SystemOpener, fixed_places, load_accounts,
};
use spud_agent::rootwatch_format::{self as fmt, Accounts, RootKind, RootState, State, Status};
use std::ffi::OsStr;
use std::fs::{self, File, Permissions};
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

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
fn sha(b: &[u8]) -> String {
    fmt::hex_digest(b)
}

/// Every name the reader opened for its content.
#[derive(Default)]
struct Counting {
    opened: Vec<Vec<u8>>,
}
impl Opener for Counting {
    fn open(&mut self, dir: BorrowedFd<'_>, name: &OsStr) -> Result<File, nix::errno::Errno> {
        self.opened.push(name.as_bytes().to_vec());
        SystemOpener.open(dir, name)
    }
}

fn limits() -> Limits {
    Limits { owner: me(), ..Limits::default() }
}
fn dir_place(id: &str, path: &Path, depth: u8, rule: Rule) -> Place {
    Place { id: id.into(), path: path.into(), kind: RootKind::Dir, depth, rule }
}
fn read(places: &[Place], l: &Limits, o: &mut Counting) -> State {
    let s = rootwatch::read_places(places, l, o, Accounts::None, 1_000);
    // Whatever the reader writes, the sensor's parser takes back unchanged.
    assert_eq!(fmt::parse(&fmt::encode(&s)).unwrap(), s);
    s
}
/// One reader run kept from: its state and its side file (believed: the test hands it over).
type Kept = Option<(State, rootwatch::Ages)>;
fn kept_ref(k: &Kept) -> Option<(&State, &rootwatch::Ages)> {
    k.as_ref().map(|(s, a)| (s, a))
}
fn entry<'a>(s: &'a State, root: usize, rel: &str) -> &'a fmt::Entry {
    s.roots[root].entries.get(rel.as_bytes()).unwrap_or_else(|| panic!("{rel} missing"))
}

#[test]
fn every_kind_of_entry_and_private_keys_are_never_opened() {
    let t = private();
    let ssh = t.path().join("ssh");
    write(&ssh.join("authorized_keys"), b"ssh-ed25519 AAAA test");
    write(&ssh.join("known_hosts"), b"host-a ssh-ed25519 AAAA");
    write(&ssh.join("config"), b"Host host-a\n");
    write(&ssh.join("id_ed25519.pub"), b"ssh-ed25519 AAAA pub");
    write(&ssh.join("id_ed25519"), b"PRIVATE");
    write(&ssh.join("tls.pem"), b"PRIVATE");
    write(&ssh.join("backup.key"), b"PRIVATE");
    write(&ssh.join("notes.txt"), b"not on the hash list");
    // A private key the test's own account cannot read: opening it would fail.
    fs::set_permissions(ssh.join("id_ed25519"), Permissions::from_mode(0o000)).unwrap();
    symlink("/nonexistent/target", ssh.join("dangling")).unwrap();
    nix::unistd::mkfifo(&ssh.join("pipe"), nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    fs::create_dir(ssh.join("sub")).unwrap();
    write(&ssh.join("sub/deeper"), b"below the depth");
    // A second link to a file elsewhere: not hashed whatever its name.
    write(&t.path().join("elsewhere"), b"secret elsewhere");
    fs::hard_link(t.path().join("elsewhere"), ssh.join("authorized_keys2")).unwrap();

    let cron = t.path().join("cron");
    write(&cron.join("crontabs/alice"), b"* * * * * true\n");
    write(&cron.join("crontabs/deep/too"), b"x");
    let units = t.path().join("units");
    write(&units.join("default.target.wants/a.service"), b"[Service]\n");
    write(&units.join("a.service.d/override.conf"), b"[Service]\n");
    let sudoers = t.path().join("sudoers");
    write(&sudoers, b"root ALL=(ALL) ALL\n");

    let places = vec![
        dir_place("root-ssh", &ssh, 1, Rule::Ssh { follow_keys: true }),
        dir_place("cron-spool", &cron, 2, Rule::All),
        dir_place("user0-units", &units, 3, Rule::All),
        Place { id: "sudoers".into(), path: sudoers.clone(), kind: RootKind::File, depth: 0, rule: Rule::All },
        dir_place("absent", &t.path().join("nothing-here"), 1, Rule::All),
    ];
    let mut o = Counting::default();
    let s = read(&places, &limits(), &mut o);
    // Never opened: every private-key name, every name not on the `.ssh` list, the
    // second link, the FIFO, the link, the folders.
    let mut opened: Vec<String> = o.opened.iter().map(|n| String::from_utf8_lossy(n).into_owned()).collect();
    opened.sort();
    assert_eq!(opened, ["a.service", "alice", "authorized_keys", "config", "id_ed25519.pub", "known_hosts", "override.conf", "sudoers"]);
    for private in ["id_ed25519", "tls.pem", "backup.key"] {
        let e = entry(&s, 0, private);
        assert_eq!((e.status, e.sha256.as_deref()), (Status::MetadataOnly, None), "{private}");
    }
    assert_eq!(entry(&s, 0, "notes.txt").status, Status::MetadataOnly);
    assert_eq!(entry(&s, 0, "authorized_keys2").status, Status::MetadataOnly, "two links");
    assert_eq!(entry(&s, 0, "authorized_keys").sha256.as_deref(), Some(sha(b"ssh-ed25519 AAAA test").as_str()));
    assert_eq!(entry(&s, 0, "pipe").kind, fmt::Kind::Other);
    let link = entry(&s, 0, "dangling");
    assert_eq!((link.status, link.link_text.as_deref()), (Status::Link, Some(&b"/nonexistent/target"[..])));
    assert_eq!(link.link_sha256.as_deref(), Some(sha(b"/nonexistent/target").as_str()));
    assert_eq!(entry(&s, 0, "").status, Status::Dir);
    assert_eq!(entry(&s, 0, "sub").status, Status::Dir);
    assert!(!s.roots[0].entries.contains_key(&b"sub/deeper"[..]), "depth 1");
    assert_eq!(s.roots[0].state, RootState::Ok);
    // Depth 2 lists crontabs/deep but not below it; depth 3 lists nested unit files.
    assert!(s.roots[1].entries.contains_key(&b"crontabs/deep"[..]));
    assert!(!s.roots[1].entries.contains_key(&b"crontabs/deep/too"[..]));
    assert_eq!(entry(&s, 1, "crontabs/alice").sha256.as_deref(), Some(sha(b"* * * * * true\n").as_str()));
    assert_eq!(entry(&s, 2, "a.service.d/override.conf").status, Status::Hashed);
    // A file root holds its own name; a missing root is absent.
    assert_eq!(s.roots[3].entries.keys().collect::<Vec<_>>(), [&b"sudoers"[..]]);
    assert_eq!(entry(&s, 3, "sudoers").status, Status::Hashed);
    assert_eq!((s.roots[4].state, s.roots[4].entries.len()), (RootState::Absent, 0));
    // No content anywhere in the state file.
    let text = String::from_utf8(fmt::encode(&s)).unwrap();
    for content in ["AAAA", "PRIVATE", "true", "Service", "ALL", "secret"] {
        assert!(!text.contains(content), "{content} leaked");
    }
}

#[test]
fn only_root_owned_authorized_keys_links_are_followed_one_level() {
    let t = private();
    let ssh = t.path().join("ssh");
    let elsewhere = t.path().join("cluster/priv");
    write(&elsewhere.join("authorized_keys"), b"ssh-ed25519 BBBB cluster");
    write(&elsewhere.join("id_rsa"), b"PRIVATE");
    fs::create_dir_all(&ssh).unwrap();
    fs::set_permissions(&ssh, Permissions::from_mode(0o755)).unwrap();
    symlink(elsewhere.join("authorized_keys"), ssh.join("authorized_keys")).unwrap();
    // A link to a link, a link to a private key, a relative link climbing out, a link
    // of another name: none is followed.
    symlink(ssh.join("authorized_keys"), ssh.join("authorized_keys2")).unwrap();
    let other = t.path().join("other");
    fs::create_dir(&other).unwrap();
    symlink(elsewhere.join("id_rsa"), other.join("authorized_keys")).unwrap();
    symlink("../cluster/priv/authorized_keys", other.join("authorized_keys2")).unwrap();
    symlink(elsewhere.join("authorized_keys"), other.join("known_hosts")).unwrap();

    let account = t.path().join("account");
    fs::create_dir(&account).unwrap();
    fs::set_permissions(&account, Permissions::from_mode(0o755)).unwrap();
    symlink(elsewhere.join("authorized_keys"), account.join("authorized_keys")).unwrap();
    let mut o = Counting::default();
    let places = [
        dir_place("root-ssh", &ssh, 1, Rule::Ssh { follow_keys: true }),
        dir_place("other", &other, 1, Rule::Ssh { follow_keys: true }),
        dir_place("user0-ssh", &account, 1, Rule::Ssh { follow_keys: false }),
    ];
    let s = read(&places, &limits(), &mut o);
    let followed = entry(&s, 0, "authorized_keys");
    assert_eq!(followed.status, Status::TargetHashed);
    assert_eq!(followed.sha256.as_deref(), Some(sha(b"ssh-ed25519 BBBB cluster").as_str()));
    assert_eq!(followed.link_text.as_deref(), Some(elsewhere.join("authorized_keys").as_os_str().as_bytes()));
    assert_eq!(entry(&s, 0, "authorized_keys2").status, Status::Link, "a link to a link");
    for name in ["authorized_keys", "authorized_keys2", "known_hosts"] {
        assert_eq!(entry(&s, 1, name).status, Status::Link, "{name}");
    }
    assert_eq!(entry(&s, 2, "authorized_keys").status, Status::Link, "an account's folder: never followed");
    assert!(o.opened.iter().all(|n| n != b"id_rsa"));
    // Not followed either when the folder is writable by others than its owner.
    fs::set_permissions(&ssh, Permissions::from_mode(0o777)).unwrap();
    let s = read(&places[..1], &limits(), &mut Counting::default());
    assert_eq!(entry(&s, 0, "authorized_keys").status, Status::Link);
    // Nor when the link's owner is not the system's.
    let s = read(&places[..1], &Limits { owner: me().wrapping_add(1), ..limits() }, &mut Counting::default());
    assert_eq!(entry(&s, 0, "authorized_keys").status, Status::Link);
}

#[test]
fn bounds_are_counted_never_silent() {
    let t = private();
    let d = t.path().join("d");
    for i in 0..10 {
        write(&d.join(format!("f{i}")), &[b'x'; 100]);
    }
    write(&d.join("big"), &vec![b'y'; 5000]);
    let place = [dir_place("cron-spool", &d, 1, Rule::All)];
    // A folder listing over its bound: the rest is counted and the root is partial.
    let s = read(&place, &Limits { dir_entries: 4, ..limits() }, &mut Counting::default());
    assert_eq!((s.roots[0].state, s.roots[0].omitted, s.totals.omitted), (RootState::Partial, 7, 7));
    // Entries per root.
    let s = read(&place, &Limits { root_entries: 3, ..limits() }, &mut Counting::default());
    assert_eq!((s.roots[0].state, s.roots[0].entries.len(), s.roots[0].omitted), (RootState::Partial, 3, 9));
    // Bytes per file and per run.
    let s = read(&place, &Limits { file_bytes: 1000, run_bytes: 450, ..limits() }, &mut Counting::default());
    assert_eq!(entry(&s, 0, "big").status, Status::Oversize);
    let deferred = s.roots[0].entries.values().filter(|e| e.status == Status::Deferred).count();
    assert_eq!((deferred as u64, s.totals.deferred), (6, 6));
    assert!(s.totals.hashed_bytes <= 450);
    // The time limit: every root not finished is partial, and the run says so.
    let s = read(&place, &Limits { time: Duration::ZERO, ..limits() }, &mut Counting::default());
    assert!(s.totals.timed_out);
    assert_eq!(s.roots[0].state, RootState::Partial);
}

/// The entry count and the file size are the sensor's limits: a state over either is refused
/// whole, so what one account puts in its own folders must not push the state past them.
fn run_and_parse(t: &Path, places: &[Place]) -> State {
    let out = t.join("run");
    fs::create_dir(&out).unwrap();
    fs::set_permissions(&out, Permissions::from_mode(0o750)).unwrap();
    let cfg = RunConfig {
        out_dir: out.clone(),
        accounts_file: t.join("none"),
        passwd: t.join("passwd"),
        owner: me(),
        // The run's own time is not what is tested here.
        limits: Limits { time: Duration::from_secs(300), ..limits() },
    };
    let s = rootwatch::run_with(&cfg, places, Accounts::None, &mut SystemOpener, 5_000).unwrap();
    assert_eq!(fmt::parse(&fs::read(out.join(fmt::FILE_NAME)).unwrap()).unwrap(), s);
    s
}

#[test]
fn long_names_and_link_targets_never_make_the_state_too_large_to_write() {
    let t = private();
    let system = t.path().join("sudoers.d");
    write(&system.join("a"), b"x");
    let target = OsStr::from_bytes(&[0x01; 600]).to_owned();
    let mut places = vec![dir_place("sudoers-d", &system, 1, Rule::All)];
    for id in ["user0-ssh", "user0-units", "user1-ssh", "user1-units", "user2-ssh"] {
        let d = t.path().join(id);
        fs::create_dir(&d).unwrap();
        for i in 0..1000 {
            // Bytes written as three characters each in the state file.
            let mut name = vec![0x01; 240];
            name.extend_from_slice(format!("{i:04}").as_bytes());
            symlink(&target, d.join(OsStr::from_bytes(&name))).unwrap();
        }
        places.push(dir_place(id, &d, 1, Rule::All));
    }
    let last = t.path().join("user3-ssh");
    write(&last.join("authorized_keys"), b"ssh-ed25519 AAAA test");
    places.push(dir_place("user3-ssh", &last, 1, Rule::All));

    let s = run_and_parse(t.path(), &places);
    // The system's own place is whole; what did not fit is counted, never silent.
    assert_eq!((s.roots[0].state, entry(&s, 0, "a").status), (RootState::Ok, Status::Hashed));
    for r in &s.roots[1..=5] {
        assert_eq!((r.state, r.entries.len() as u64 + r.omitted), (RootState::Partial, 1001), "{}", r.id);
    }
    assert_eq!(s.totals.omitted, s.roots.iter().map(|r| r.omitted).sum::<u64>());
    // One account's two folders cannot take the room of the next account.
    let s = {
        let t2 = private();
        run_and_parse(t2.path(), &[places[0].clone(), places[1].clone(), places[2].clone(), places[6].clone()])
    };
    assert_eq!((s.roots[3].state, entry(&s, 3, "authorized_keys").status), (RootState::Ok, Status::Hashed));
}

#[test]
fn places_after_the_last_entry_there_is_room_for_never_make_the_state_refused() {
    let t = private();
    let mut places = Vec::new();
    for id in ["a", "b", "c", "d"] {
        let d = t.path().join(id);
        fs::create_dir(&d).unwrap();
        for i in 0..1023 {
            symlink("x", d.join(format!("f{i}"))).unwrap();
        }
        places.push(dir_place(id, &d, 1, Rule::All));
    }
    let after = t.path().join("after");
    write(&after.join("f"), b"x");
    places.push(dir_place("after", &after, 1, Rule::All));
    let file = after.join("f");
    places.push(Place { id: "file".into(), path: file, kind: RootKind::File, depth: 0, rule: Rule::All });
    let s = run_and_parse(t.path(), &places);
    assert_eq!(s.totals.entries, fmt::MAX_ENTRIES as u64);
    for r in &s.roots[4..] {
        assert_eq!((r.state, r.entries.len(), r.omitted), (RootState::Partial, 0, 1), "{}", r.id);
    }
}

#[test]
fn the_state_file_is_written_atomically_in_a_folder_only_its_owner_writes() {
    let t = private();
    let out = t.path().join("run");
    fs::create_dir(&out).unwrap();
    fs::set_permissions(&out, Permissions::from_mode(0o750)).unwrap();
    let tree = t.path().join("tree");
    write(&tree.join("sudoers.d/a"), b"x");
    let cfg = RunConfig {
        out_dir: out.clone(),
        accounts_file: t.path().join("none"),
        passwd: t.path().join("passwd"),
        owner: me(),
        limits: limits(),
    };
    // A temporary file left by a run that stopped is replaced, not followed.
    write(&out.join("state.v1.tmp"), b"left over");
    let places = [dir_place("sudoers-d", &tree.join("sudoers.d"), 1, Rule::All)];
    let s = rootwatch::run_with(&cfg, &places, Accounts::None, &mut SystemOpener, 5_000).unwrap();
    let bytes = fs::read(out.join(fmt::FILE_NAME)).unwrap();
    assert_eq!(fmt::parse(&bytes).unwrap(), s);
    let m = fs::metadata(out.join(fmt::FILE_NAME)).unwrap();
    assert_eq!(m.mode() & 0o027, 0, "0640 at most");
    assert!(!out.join("state.v1.tmp").exists());
    assert!(rootwatch::summary(&s).starts_with("spud-rootwatch: wrote roots=1 ok=1"));
    // A folder others may write is refused, and nothing is written there.
    fs::set_permissions(&out, Permissions::from_mode(0o777)).unwrap();
    assert_eq!(rootwatch::run_with(&cfg, &places, Accounts::None, &mut SystemOpener, 6_000), Err("out_dir_unsafe"));
    assert_eq!(fs::read(out.join(fmt::FILE_NAME)).unwrap(), bytes);
    // Runs are spaced: one just written makes the next wait, an old one does not.
    let now = std::time::SystemTime::now();
    assert!(rootwatch::spacing_wait(&out, now) > Duration::ZERO);
    assert_eq!(rootwatch::spacing_wait(&out, now + Duration::from_secs(60)), Duration::ZERO);
    assert_eq!(rootwatch::spacing_wait(&t.path().join("missing"), now), Duration::ZERO);
}

#[test]
fn accounts_come_only_from_a_trusted_file_and_resolve_all_or_nothing() {
    let t = private();
    let conf = t.path().join("etc/rootwatch.accounts");
    let passwd = t.path().join("etc/passwd");
    fs::create_dir(t.path().join("etc")).unwrap();
    fs::set_permissions(t.path().join("etc"), Permissions::from_mode(0o755)).unwrap();
    write(&passwd, b"root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\nuser:x:1001:1001::/home/user:/bin/sh\nbad:x:1002:1002::/home/../etc:/bin/sh\n");
    fs::set_permissions(&passwd, Permissions::from_mode(0o644)).unwrap();
    let owner = me();
    // No file: no accounts.
    assert_eq!(load_accounts(&conf, &passwd, owner), (Accounts::None, vec![]));
    write(&conf, b"# approved\nalice\n\nuser\n");
    fs::set_permissions(&conf, Permissions::from_mode(0o644)).unwrap();
    let (state, list) = load_accounts(&conf, &passwd, owner);
    assert_eq!(state, Accounts::Ok);
    assert_eq!(
        list,
        vec![
            Account { name: "alice".into(), uid: 1000, home: "/home/alice".into() },
            Account { name: "user".into(), uid: 1001, home: "/home/user".into() },
        ]
    );
    let places = fixed_places(&list);
    let paths: Vec<PathBuf> = places.iter().map(|p| p.path.clone()).collect();
    assert_eq!(
        paths,
        ["/root/.ssh", "/var/spool/cron", "/etc/sudoers", "/etc/sudoers.d", "/etc/spudguard", "/home/alice/.ssh", "/home/alice/.config/systemd/user", "/home/user/.ssh", "/home/user/.config/systemd/user"]
            .map(PathBuf::from)
    );
    // The sensor's own table names the same places with the same ids.
    let sensor = spud_agent::fim_watch::standard_roots(&[spud_agent::fim_watch::Identity {
        name: "alice".into(),
        home: "/home/alice".into(),
    }]);
    for p in places.iter().take(7) {
        let r = sensor.iter().find(|r| r.path == p.path).unwrap_or_else(|| panic!("{:?}", p.path));
        assert_eq!(r.id, p.id);
        // And the sensor takes each at the depth the reader lists it.
        assert_eq!(spud_agent::fim_watch::reader_depth(r), Some(p.depth), "{}", p.id);
    }
    // Refused: root, an unknown name, a home that climbs, a bad name, a file others may write.
    for bad in [&b"root\n"[..], b"nobody-here\n", b"bad\n", b"al ice\n"] {
        write(&conf, bad);
        assert_eq!(load_accounts(&conf, &passwd, owner).0, Accounts::Refused, "{}", String::from_utf8_lossy(bad));
    }
    write(&conf, b"alice\n");
    fs::set_permissions(&conf, Permissions::from_mode(0o666)).unwrap();
    assert_eq!(load_accounts(&conf, &passwd, owner), (Accounts::Refused, vec![]));
    fs::set_permissions(&conf, Permissions::from_mode(0o644)).unwrap();
    assert_eq!(load_accounts(&conf, &passwd, owner.wrapping_add(1)).0, Accounts::Refused, "not the owner's");
    // A symbolic link in its place is not followed.
    fs::remove_file(&conf).unwrap();
    symlink(&passwd, &conf).unwrap();
    assert_eq!(load_accounts(&conf, &passwd, owner).0, Accounts::Refused);
}

/// The settings place of a tree: `etc/spudguard` under `t`, read as the compiled table reads
/// `/etc/spudguard`.
fn settings_place(t: &Path) -> Place {
    let p = fixed_places(&[]).into_iter().find(|p| p.id == "defender-config").unwrap();
    assert_eq!((p.path.as_path(), p.kind, p.depth, p.rule), (Path::new("/etc/spudguard"), RootKind::Dir, 3, Rule::MetadataOnly));
    Place { path: t.join("etc/spudguard"), ..p }
}
fn opened_names(o: &Counting) -> Vec<String> {
    let mut v: Vec<String> = o.opened.iter().map(|n| String::from_utf8_lossy(n).into_owned()).collect();
    v.sort();
    v
}
/// Every entry of the settings place is listed with its metadata and none is hashed.
fn all_metadata_only(st: &State) {
    for (rel, e) in &st.roots[0].entries {
        let want = if e.kind == fmt::Kind::Dir { Status::Dir } else { Status::MetadataOnly };
        assert_eq!((e.status, e.sha256.as_deref()), (want, None), "{}", String::from_utf8_lossy(rel));
    }
}

/// The settings folder of a machine that also runs the action executor (host B): settings
/// files beside two secrets, and a hidden folder only root may enter. Everything is listed;
/// nothing below the place is opened.
#[test]
fn host_b_settings_folder_is_listed_and_nothing_in_it_opened() {
    let t = private();
    let s = t.path().join("etc/spudguard");
    let settings = ["policy.json", "protected.json", "qualification.json", "quarantine.json", "registry.json", "notify.json"];
    for n in settings {
        write(&s.join(n), format!("{{\"made_up\":\"{n}\"}}").as_bytes());
    }
    write(&s.join("totp.secret"), b"MADE-UP SECRET");
    write(&s.join("notify.hmac"), b"MADE-UP HMAC");
    write(&s.join(".enrollment/totp.secret-pending"), b"MADE-UP SECRET");
    fs::set_permissions(s.join(".enrollment"), Permissions::from_mode(0o700)).unwrap();
    let mut o = Counting::default();
    let st = read(&[settings_place(t.path())], &limits(), &mut o);
    assert_eq!(st.roots[0].state, RootState::Ok);
    assert!(o.opened.is_empty(), "opened {:?}", opened_names(&o));
    for n in settings.iter().copied().chain(["totp.secret", "notify.hmac", ".enrollment", ".enrollment/totp.secret-pending"]) {
        assert!(st.roots[0].entries.contains_key(n.as_bytes()), "{n} listed");
    }
    assert_eq!(entry(&st, 0, "policy.json").size, 25);
    all_metadata_only(&st);
}

/// The settings folder of a machine that also runs the sensor gateway (host A): a registry
/// with a `private` sub-folder only the gateway's account may enter. Its entries are listed,
/// down to the names inside it; nothing below the place is opened.
#[test]
fn host_a_settings_folder_is_listed_and_nothing_in_it_opened() {
    let t = private();
    let s = t.path().join("etc/spudguard");
    write(&s.join("gateway.toml"), b"listen = \"192.0.2.10:7443\"\n");
    write(&s.join("agent.toml"), b"manager = \"example.test\"\n");
    write(&s.join("gateway-registry/index.json"), b"{\"hosts\":[]}");
    write(&s.join("gateway-registry/private/enrolled-1.json"), b"{\"made_up\":\"host-a\"}");
    write(&s.join("gateway-registry/private/seal"), b"MADE-UP");
    write(&s.join("gateway-registry/private/deeper/below-the-depth"), b"x");
    symlink("/etc/example-target", s.join("gateway-registry/link")).unwrap();
    fs::set_permissions(s.join("gateway-registry/private"), Permissions::from_mode(0o700)).unwrap();
    let mut o = Counting::default();
    let st = read(&[settings_place(t.path())], &limits(), &mut o);
    assert_eq!(st.roots[0].state, RootState::Ok);
    assert!(o.opened.is_empty(), "opened {:?}", opened_names(&o));
    for n in ["gateway-registry/private/enrolled-1.json", "gateway-registry/private/seal", "gateway-registry/index.json"] {
        assert_eq!(entry(&st, 0, n).kind, fmt::Kind::File, "{n}");
    }
    let link = entry(&st, 0, "gateway-registry/link");
    assert_eq!((link.status, link.link_text.as_deref()), (Status::Link, Some(&b"/etc/example-target"[..])), "a link: not followed");
    // Listed as a folder at the place's depth (3), not descended.
    assert_eq!(entry(&st, 0, "gateway-registry/private/deeper").status, Status::Dir);
    assert!(!st.roots[0].entries.contains_key(&b"gateway-registry/private/deeper/below-the-depth"[..]));
    let link_free: Vec<_> = st.roots[0].entries.iter().filter(|(_, e)| e.kind != fmt::Kind::Symlink).collect();
    assert!(link_free.iter().all(|(_, e)| e.sha256.is_none()));
}

/// The wider never-opened rule in a place where files are hashed: secrets' names and
/// everything in a `private` or `secrets` folder are listed and never opened.
#[test]
fn secrets_names_and_folders_are_never_opened_in_other_places() {
    let t = private();
    let cron = t.path().join("cron");
    write(&cron.join("crontabs/alice"), b"* * * * * true\n");
    for n in ["crontabs/job.token", "crontabs/a.secret-pending", "crontabs/b.hmac.tmp", "private/x", "secrets/y", "crontabs/example-identity"] {
        write(&cron.join(n), b"MADE-UP");
    }
    let mut o = Counting::default();
    let st = read(&[dir_place("cron-spool", &cron, 2, Rule::All)], &limits(), &mut o);
    assert_eq!(opened_names(&o), ["alice"]);
    for n in ["crontabs/job.token", "crontabs/a.secret-pending", "crontabs/b.hmac.tmp", "private/x", "secrets/y", "crontabs/example-identity"] {
        assert_eq!(entry(&st, 0, n).status, Status::MetadataOnly, "{n}");
    }
}

/// The reader's own account list lies in the settings folder: it is read as before, by its
/// own checks and its own opening, not through the settings place, which opens nothing.
#[test]
fn the_account_list_in_the_settings_folder_works_as_before() {
    let t = private();
    let etc = t.path().join("etc");
    let s = etc.join("spudguard");
    write(&s.join("rootwatch.accounts"), b"# approved\nalice\n");
    write(&etc.join("passwd"), b"root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n");
    for d in [&etc, &s] {
        fs::set_permissions(d, Permissions::from_mode(0o755)).unwrap();
    }
    let (state, list) = load_accounts(&s.join("rootwatch.accounts"), &etc.join("passwd"), me());
    assert_eq!(state, Accounts::Ok);
    assert_eq!(list, vec![Account { name: "alice".into(), uid: 1000, home: "/home/alice".into() }]);
    let mut o = Counting::default();
    let st = read(&[settings_place(t.path())], &limits(), &mut o);
    assert!(o.opened.is_empty());
    assert_eq!(entry(&st, 0, "rootwatch.accounts").status, Status::MetadataOnly);
    // Others may write the folder: refused as before.
    fs::set_permissions(&s, Permissions::from_mode(0o777)).unwrap();
    assert_eq!(load_accounts(&s.join("rootwatch.accounts"), &etc.join("passwd"), me()).0, Accounts::Refused);
    fs::set_permissions(&s, Permissions::from_mode(0o755)).unwrap();
}

/// A file not written since the previous run keeps that run's hash without being
/// read again and spends none of the budget, so a place over its budget is hashed in full over
/// a bounded number of runs (here 10 files of 100 bytes, a budget of 450: 4 hashed, then 4,
/// then the last 2, three runs). A file written in between is read again. The state file's
/// shape is unchanged: the sensor's parser takes back every run.
#[test]
fn a_place_over_its_budget_is_hashed_in_full_over_a_bounded_number_of_runs() {
    let t = private();
    let d = t.path().join("d");
    for i in 0..10 {
        write(&d.join(format!("f{i}")), &[b'x'; 100]);
    }
    let place = [dir_place("cron-spool", &d, 1, Rule::All)];
    let l = Limits { file_bytes: 1000, run_bytes: 450, ..limits() };
    let deferred = |s: &State| s.roots[0].entries.values().filter(|e| e.status == Status::Deferred).count();
    let mut previous: Kept = None;
    let mut seen = Vec::new();
    for _ in 0..3 {
        let mut o = Counting::default();
        let run = rootwatch::read_places_with(&place, &l, &mut o, Accounts::None, 1_000, kept_ref(&previous));
        let (s, reused) = (run.state, run.reused);
        assert_eq!(fmt::parse(&fmt::encode(&s)).unwrap(), s, "the same shape");
        seen.push((deferred(&s), reused, o.opened.len()));
        previous = Some((s, run.ages));
    }
    // From the second run, a quarter of the budget (here 112 bytes: one file) verifies the
    // oldest kept hash by a full read, so 3 new files fit beside it; all in three runs.
    assert_eq!(seen, [(6, 0, 4), (3, 3, 4), (0, 6, 4)], "deferred, reused, read");
    // Written since: read again (its hash changes); the rest are used again.
    std::thread::sleep(Duration::from_millis(20));
    write(&d.join("f3"), &[b'z'; 100]);
    // Which kept hash is due for verification: ties of age go by key, a digest of the place's
    // (temporary, so random) path and the name. When that is f3 itself, its one read serves both.
    let f3_due = {
        let (state, ages) = previous.as_ref().unwrap();
        let (due, _) = rootwatch::select_verify(&rootwatch::previous_hashes(state), &ages.ages, l.run_bytes / 4);
        due.contains(&rootwatch::verify_key(d.as_os_str().as_bytes(), b"f3"))
    };
    let mut o = Counting::default();
    let run = rootwatch::read_places_with(&place, &l, &mut o, Accounts::None, 1_000, kept_ref(&previous));
    let (s, reused) = (run.state, run.reused);
    // f3 is read (written since), one kept hash is verified, the other eight are used again
    // (nine, when the one due was f3).
    assert_eq!((reused, o.opened.len()), if f3_due { (9, 1) } else { (8, 2) });
    assert_eq!(entry(&s, 0, "f3").sha256.as_deref(), Some(sha(&[b'z'; 100]).as_str()));
    // Through the real run and its state file: the second run reads only what changed.
    let out = t.path().join("run");
    fs::create_dir(&out).unwrap();
    fs::set_permissions(&out, Permissions::from_mode(0o750)).unwrap();
    let cfg = RunConfig { out_dir: out.clone(), accounts_file: t.path().join("none"), passwd: t.path().join("none"), owner: me(), limits: l };
    let s = rootwatch::run_with(&cfg, &place, Accounts::None, &mut Counting::default(), 1_000).unwrap();
    assert_eq!(deferred(&s), 6, "the first run: no previous state file");
    let s = rootwatch::run_with(&cfg, &place, Accounts::None, &mut Counting::default(), 2_000).unwrap();
    assert_eq!(deferred(&s), 3, "the second run took the first run's hashes from its state file");
}

/// Kept hashes are verified again by a full read, oldest verification first, out of
/// a quarter of each run's budget. Content changed with every compared field unchanged (stood in
/// for by a previous state whose hashes are wrong) is found within ceil(kept bytes / share
/// verified per run) runs: here 10 files of 100 bytes, a share of 112 bytes, one file a run, so
/// within 10 runs every hash is right again. Through the real run, the side file carries the ages.
#[test]
fn kept_hashes_are_verified_again_within_a_bounded_number_of_runs() {
    let t = private();
    let d = t.path().join("d");
    for i in 0..10 {
        write(&d.join(format!("f{i}")), &[b'x'; 100]);
    }
    let place = [dir_place("cron-spool", &d, 1, Rule::All)];
    let l = Limits { file_bytes: 1000, run_bytes: 450, ..limits() };
    // Everything hashed once (a large budget), then the "content changed, fields the same".
    let big = Limits { run_bytes: 1 << 20, ..l.clone() };
    let first = rootwatch::read_places_with(&place, &big, &mut Counting::default(), Accounts::None, 1_000, None);
    let mut state = first.state;
    let mut ages = first.ages;
    for e in state.roots[0].entries.values_mut() {
        if e.sha256.is_some() {
            e.sha256 = Some("0".repeat(64));
        }
    }
    let right = sha(&[b'x'; 100]);
    let wrong = |s: &State| s.roots[0].entries.values().filter(|e| e.sha256.as_deref().is_some_and(|h| h != right)).count();
    assert_eq!(wrong(&state), 10);
    let mut runs = 0;
    while wrong(&state) > 0 {
        runs += 1;
        assert!(runs <= 10, "within the bound");
        let run = rootwatch::read_places_with(&place, &l, &mut Counting::default(), Accounts::None, 1_000 + runs, Some((&state, &ages)));
        assert_eq!(wrong(&run.state), 10 - runs as usize, "one more found each run, oldest first");
        state = run.state;
        ages = run.ages;
    }
    assert_eq!(runs, 10);
    // Through the real run: the side file is written beside the state file, by the reader only.
    let out = t.path().join("run");
    fs::create_dir(&out).unwrap();
    fs::set_permissions(&out, Permissions::from_mode(0o750)).unwrap();
    let cfg = RunConfig { out_dir: out.clone(), accounts_file: t.path().join("none"), passwd: t.path().join("none"), owner: me(), limits: l };
    rootwatch::run_with(&cfg, &place, Accounts::None, &mut Counting::default(), 1_000).unwrap();
    rootwatch::run_with(&cfg, &place, Accounts::None, &mut Counting::default(), 2_000).unwrap();
    let side = fs::read(out.join(rootwatch::VERIFIED_FILE_NAME)).unwrap();
    let end = rootwatch::state_end(&fs::read(out.join(fmt::FILE_NAME)).unwrap()).unwrap();
    let ages = rootwatch::parse_ages(&side, &end).expect("the side file belongs to the state");
    assert_eq!((ages.run, ages.ages.len()), (2, 7), "run 2, every hash the state holds");
    assert!(ages.ages.values().filter(|n| **n == 2).count() >= 4, "the second run's own reads and verification");
}

fn reader_cfg(t: &Path, l: Limits) -> RunConfig {
    let out = t.join("run");
    if !out.exists() {
        fs::create_dir(&out).unwrap();
        fs::set_permissions(&out, Permissions::from_mode(0o750)).unwrap();
    }
    RunConfig { out_dir: out, accounts_file: t.join("none"), passwd: t.join("none"), owner: me(), limits: l }
}

/// Verification goes by run numbers, not by the clock. With more
/// than one share of kept hashes (10 files of 100 bytes, a share of 112 bytes: one a run), every
/// kept hash is read in full again within 10 runs + 1, whether the runs' wall times are equal
/// or go backwards.
#[test]
fn verification_order_does_not_depend_on_the_clock() {
    for times in [[5_000i64; 12], [12_000, 11_000, 10_000, 9_000, 8_000, 7_000, 6_000, 5_000, 4_000, 3_000, 2_000, 1_000]] {
        let t = private();
        let d = t.path().join("d");
        for i in 0..10 {
            write(&d.join(format!("f{i}")), &[b'x'; 100]);
        }
        let place = [dir_place("cron-spool", &d, 1, Rule::All)];
        // The first run with a budget for all, then the small one.
        rootwatch::run_with(&reader_cfg(t.path(), Limits { file_bytes: 1000, ..limits() }), &place, Accounts::None, &mut Counting::default(), times[0])
            .unwrap();
        let cfg = reader_cfg(t.path(), Limits { file_bytes: 1000, run_bytes: 450, ..limits() });
        let mut read: std::collections::BTreeSet<Vec<u8>> = Default::default();
        for at in &times[1..] {
            let mut o = Counting::default();
            let (_, report) = rootwatch::run_with_report(&cfg, &place, Accounts::None, &mut o, *at).unwrap();
            assert!(report.kept && report.side_saved);
            read.extend(o.opened);
        }
        assert_eq!(read.len(), 10, "every kept hash read again in 11 runs: {:?}", times);
    }
}

/// A side file is believed whole or not at all: a number above its
/// header, a bad line, or the digest of another state make it void, and then nothing is kept.
#[test]
fn a_side_file_is_believed_whole_or_not_at_all() {
    let end = "a".repeat(64);
    let key = "b".repeat(64);
    let good = format!("run 3 {end}\n{key} 2\n");
    assert!(rootwatch::parse_ages(good.as_bytes(), &end).is_some());
    for bad in [
        format!("run 3 {end}\n{key} 4\n"),
        format!("run 3 {end}\n{key} 2\nnot a line\n"),
        format!("run 3 {}\n{key} 2\n", "c".repeat(64)),
        format!("run 0 {end}\n"),
        format!("run 3 {end}\n{key} 2\n{key} 1\n"),
    ] {
        assert_eq!(rootwatch::parse_ages(bad.as_bytes(), &end), None, "{bad}");
    }
    // Through a run: a side file with a bad line makes the next run keep nothing.
    let t = private();
    let d = t.path().join("d");
    for i in 0..3 {
        write(&d.join(format!("f{i}")), &[b'x'; 100]);
    }
    let place = [dir_place("cron-spool", &d, 1, Rule::All)];
    let cfg = reader_cfg(t.path(), Limits { file_bytes: 1000, ..limits() });
    rootwatch::run_with(&cfg, &place, Accounts::None, &mut Counting::default(), 1_000).unwrap();
    let side = cfg.out_dir.join(rootwatch::VERIFIED_FILE_NAME);
    let mut text = fs::read_to_string(&side).unwrap();
    text.push_str("bad line\n");
    fs::write(&side, text).unwrap();
    let (_, report) = rootwatch::run_with_report(&cfg, &place, Accounts::None, &mut Counting::default(), 2_000).unwrap();
    assert_eq!((report.kept, report.reused), (false, 0));
}

/// Changes the named file after its first read chunk of the first attempt, and records every
/// attempt's bytes read (the last value seen per attempt).
struct Changing {
    name: Vec<u8>,
    opens: usize,
    changed: bool,
    attempts: Vec<u64>,
    path: PathBuf,
}
impl Opener for Changing {
    fn open(&mut self, dir: BorrowedFd<'_>, name: &OsStr) -> Result<File, nix::errno::Errno> {
        if name.as_bytes() == self.name.as_slice() {
            self.opens += 1;
            self.attempts.push(0);
        }
        SystemOpener.open(dir, name)
    }
    fn after_read(&mut self, name: &OsStr, read: u64) {
        if name.as_bytes() != self.name.as_slice() {
            return;
        }
        if let Some(last) = self.attempts.last_mut() {
            *last = read;
        }
        if !self.changed {
            self.changed = true;
            // Grows by one byte: the attempt's probe reads it, and the attempt is not whole.
            let mut f = fs::OpenOptions::new().append(true).open(&self.path).unwrap();
            std::io::Write::write_all(&mut f, b"!").unwrap();
        }
    }
}

/// Every byte read is charged, every attempt and every growth probe,
/// and no read goes past what is left: a file that changes between its attempts near the run's
/// budget and near the verification share stays inside both, by the bytes actually read.
#[test]
fn bytes_actually_read_stay_inside_the_share_and_the_run() {
    // Near the run's budget: 100 bytes, a budget of 150. The first attempt reads 101 (the file
    // grew by one byte under it), the second has 49 left: it stops there and the file waits.
    let t = private();
    let d = t.path().join("d");
    write(&d.join("f"), &[b'x'; 100]);
    let place = [dir_place("cron-spool", &d, 1, Rule::All)];
    let l = Limits { file_bytes: 1000, run_bytes: 150, ..limits() };
    let mut o = Changing { name: b"f".to_vec(), opens: 0, changed: false, attempts: vec![], path: d.join("f") };
    let run = rootwatch::read_places_with(&place, &l, &mut o, Accounts::None, 1_000, None);
    let read: u64 = o.attempts.iter().sum();
    assert_eq!(o.opens, 2, "two attempts");
    assert!(read <= 150, "read {read} of a budget of 150: {:?}", o.attempts);
    assert_eq!(run.state.totals.hashed_bytes, read, "charged exactly what was read");
    assert_eq!(entry(&run.state, 0, "f").status, Status::Deferred);
    // Near the verification share: kept (all hashed at once with a large budget), then a run
    // whose share (run_bytes / 4 = 130) verifies it while it changes under the read.
    let t = private();
    let d = t.path().join("d");
    write(&d.join("f"), &[b'x'; 100]);
    let place = [dir_place("cron-spool", &d, 1, Rule::All)];
    let first = rootwatch::read_places_with(&place, &Limits { file_bytes: 1000, ..limits() }, &mut Counting::default(), Accounts::None, 1_000, None);
    let l = Limits { file_bytes: 1000, run_bytes: 520, ..limits() };
    let mut o = Changing { name: b"f".to_vec(), opens: 0, changed: false, attempts: vec![], path: d.join("f") };
    let run = rootwatch::read_places_with(&place, &l, &mut o, Accounts::None, 2_000, Some((&first.state, &first.ages)));
    let read: u64 = o.attempts.iter().sum();
    assert!(o.opens >= 1);
    assert!(read <= 130, "read {read} of a share of 130: {:?}", o.attempts);
    assert!(run.state.totals.hashed_bytes <= 520);
}

/// The state is saved and the side file is not, several runs in a
/// row: the log line says so, no kept hash is used again, and what does not fit is deferred.
#[test]
fn a_side_file_that_cannot_be_saved_keeps_nothing_and_is_told() {
    let t = private();
    let d = t.path().join("d");
    for i in 0..10 {
        write(&d.join(format!("f{i}")), &[b'x'; 100]);
    }
    let place = [dir_place("cron-spool", &d, 1, Rule::All)];
    let cfg = reader_cfg(t.path(), Limits { file_bytes: 1000, run_bytes: 450, ..limits() });
    // The side file's temporary name is taken by a folder: every write of it fails.
    fs::create_dir(cfg.out_dir.join(format!("{}.tmp", rootwatch::VERIFIED_FILE_NAME))).unwrap();
    for at in 1..=3 {
        let (state, report) = rootwatch::run_with_report(&cfg, &place, Accounts::None, &mut Counting::default(), at * 1_000).unwrap();
        assert!(!report.side_saved, "run {at}");
        assert_eq!((report.kept, report.reused), (false, 0), "run {at}: nothing kept");
        assert_eq!(state.totals.deferred, 6, "run {at}: what does not fit is deferred and told");
        assert!(rootwatch::summary_with(&state, &report).contains("side=not_saved"));
        assert!(cfg.out_dir.join(fmt::FILE_NAME).exists(), "the state is still published");
    }
}

/// A kept file larger than the verification share is never used
/// again (it is read again every run) and does not stop the selection of the others behind it.
#[test]
fn a_kept_file_larger_than_the_share_is_read_again_and_stops_nothing() {
    let t = private();
    let d = t.path().join("d");
    write(&d.join("big"), &[b'x'; 300]);
    for i in 0..3 {
        write(&d.join(format!("f{i}")), &[b'y'; 50]);
    }
    let place = [dir_place("cron-spool", &d, 1, Rule::All)];
    let first = rootwatch::read_places_with(&place, &Limits { file_bytes: 1000, ..limits() }, &mut Counting::default(), Accounts::None, 1_000, None);
    // The big file read longest ago: it would come first.
    let mut ages = first.ages.clone();
    let big_key = rootwatch::verify_key(d.as_os_str().as_bytes(), b"big");
    ages.ages.insert(big_key, 0);
    // A share of 100 bytes: the big file (300) is over it.
    let l = Limits { file_bytes: 1000, run_bytes: 400, ..limits() };
    let mut o = Counting::default();
    let run = rootwatch::read_places_with(&place, &l, &mut o, Accounts::None, 2_000, Some((&first.state, &ages)));
    let opened: Vec<String> = o.opened.iter().map(|n| String::from_utf8_lossy(n).into_owned()).collect();
    assert!(opened.contains(&"big".to_owned()), "not used again: read {opened:?}");
    assert!(opened.iter().any(|n| n.starts_with('f')), "the others behind it still verified: {opened:?}");
    assert_eq!(entry(&run.state, 0, "big").status, Status::Hashed);
}

/// A run number that cannot be added to voids the side file. With more
/// than one share of kept hashes (10 files of 100 bytes, a share of 112 bytes), a side file that
/// names the right state but carries the maximum run number, every age at it, keeps nothing:
/// every file is read again within the budget, and the count starts again at 1. One just below
/// the maximum is believed once; the file it writes, at the maximum, is void at the next run.
#[test]
fn a_run_number_at_its_maximum_voids_the_side_file() {
    let max = rootwatch::MAX_RUN;
    let end = "a".repeat(64);
    let key = "b".repeat(64);
    assert!(rootwatch::parse_ages(format!("run {} {end}\n{key} 1\n", max - 1).as_bytes(), &end).is_some());
    assert_eq!(rootwatch::parse_ages(format!("run {max} {end}\n{key} {max}\n").as_bytes(), &end), None);
    assert_eq!(rootwatch::parse_ages(format!("run {} {end}\n", i64::MAX).as_bytes(), &end), None);
    let t = private();
    let d = t.path().join("d");
    for i in 0..10 {
        write(&d.join(format!("f{i}")), &[b'x'; 100]);
    }
    let place = [dir_place("cron-spool", &d, 1, Rule::All)];
    let cfg = reader_cfg(t.path(), Limits { file_bytes: 1000, ..limits() });
    rootwatch::run_with(&cfg, &place, Accounts::None, &mut Counting::default(), 1_000).unwrap();
    let side = cfg.out_dir.join(rootwatch::VERIFIED_FILE_NAME);
    let plant = |run: i64| {
        let end = rootwatch::state_end(&fs::read(cfg.out_dir.join(fmt::FILE_NAME)).unwrap()).unwrap();
        let text = fs::read_to_string(&side).unwrap();
        let mut out = format!("run {run} {end}\n");
        for line in text.lines().skip(1) {
            let k = line.split(' ').next().unwrap();
            out.push_str(&format!("{k} {run}\n"));
        }
        fs::write(&side, out).unwrap();
    };
    let header = || fs::read_to_string(&side).unwrap().lines().next().unwrap().split(' ').nth(1).unwrap().parse::<i64>().unwrap();
    let small = reader_cfg(t.path(), Limits { file_bytes: 1000, run_bytes: 450, ..limits() });
    // At the maximum: void. Nothing kept or reused; the next side file starts at 1.
    plant(max);
    let (_, report) = rootwatch::run_with_report(&small, &place, Accounts::None, &mut Counting::default(), 2_000).unwrap();
    assert_eq!((report.kept, report.reused), (false, 0));
    assert_eq!(header(), 1, "the count starts again");
    // Just below it: believed once (kept hashes used, the run writes the maximum) ...
    rootwatch::run_with(&cfg, &place, Accounts::None, &mut Counting::default(), 3_000).unwrap();
    plant(max - 1);
    let (_, report) = rootwatch::run_with_report(&small, &place, Accounts::None, &mut Counting::default(), 4_000).unwrap();
    assert!(report.kept && report.reused > 0);
    assert_eq!(header(), max);
    // ... and the next run finds that file void: nothing reused, the count back at 1.
    let (_, report) = rootwatch::run_with_report(&small, &place, Accounts::None, &mut Counting::default(), 5_000).unwrap();
    assert_eq!((report.kept, report.reused), (false, 0));
    assert_eq!(header(), 1);
}
