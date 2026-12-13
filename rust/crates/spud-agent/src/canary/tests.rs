use super::*;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

const NOW: i64 = 1_800_000_000_000;

fn folder() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}
fn file(path: &Path) {
    std::fs::write(path, b"nothing real\n").unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}
fn honeyfile(id: &str, path: &Path) -> HoneyfileConfig {
    HoneyfileConfig { id: id.into(), label: "old_notes".into(), path: path.into() }
}
fn with_file(path: &Path) -> CanaryConfig {
    CanaryConfig { enabled: true, honeyfiles: vec![honeyfile("hf-1", path)], ..Default::default() }
}
fn with_port(bind: SocketAddr) -> CanaryConfig {
    CanaryConfig {
        enabled: true,
        decoys: vec![DecoyConfig { id: "port-1".into(), label: "old_admin".into(), bind: bind.to_string() }],
        ..Default::default()
    }
}
fn exclusion(class: BenignClass, exe: &str) -> ExclusionConfig {
    ExclusionConfig { class, exe: Some(exe.into()), exe_prefix: None, comm: None, uid: None }
}
fn code(cfg: &CanaryConfig) -> &'static str {
    match cfg.validate(Path::new("/var/lib/spud-agent")) {
        Ok(()) => "ok",
        Err(e) => e.code(),
    }
}
fn actor(exe: &str, euid: u32, pid: u32) -> Actor {
    let comm = exe.rsplit('/').next().unwrap();
    Actor {
        exe: Some(exe.into()),
        comm: Some(comm.into()),
        ids: BTreeMap::from([("pid", pid), ("uid", euid), ("euid", euid), ("auid", u32::MAX)]),
    }
}
/// An audit group for `path`: an x86-64 call `nr` by `actor`.
fn group(path: &str, nr: u32, actor: Actor, serial: u32) -> AuditGroup {
    AuditGroup {
        occurrence: format!("boot0:1700000000.123:{serial}"),
        audit_ms: Some(NOW - 5),
        paths: vec![AuditPath { name: path.into(), ..Default::default() }],
        cwd: Some(b"/".to_vec()),
        actor,
        arch: Some("c000003e".into()),
        syscall: Some(nr),
        success: Some(true),
    }
}
const OPENAT: u32 = 257;
fn data(e: &AgentEvent) -> Value {
    e.to_value().unwrap().get("data").unwrap().clone()
}
fn str_of(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("-").to_owned()
}
/// Collect until `n` events are waiting (the decoy thread runs on its own).
fn wait(c: &mut Canary, n: usize) -> Vec<AgentEvent> {
    let end = Instant::now() + Duration::from_secs(10);
    while c.pending().len() < n && Instant::now() < end {
        c.collect(NOW);
        std::thread::sleep(Duration::from_millis(10));
    }
    let out = c.pending().to_vec();
    c.admitted();
    out
}
fn free_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}

// ---- default off -------------------------------------------------------------------------

#[test]
fn canary_default_is_off_and_makes_nothing() {
    let cfg: CanaryConfig = toml::from_str("").unwrap();
    assert_eq!(cfg, CanaryConfig::default());
    assert!(!cfg.enabled && !cfg.active());
    let d = folder();
    let path = d.path().join("a");
    file(&path);
    let mut off = with_file(&path);
    off.decoys = with_port(free_port()).decoys;
    off.enabled = false;
    assert_eq!(code(&off), "ok");
    let empty = CanaryConfig { enabled: true, ..Default::default() };
    for c in [None, Some(&cfg), Some(&off), Some(&empty)] {
        assert!(Canary::start(c, NOW).is_none());
        assert!(AuditCanary::new(c).is_none());
    }
    assert!(decoy::Decoys::start(&[]).is_none());
}

#[test]
fn canary_config_reads_as_documented_and_refuses_unknown_members() {
    let text = r#"
enabled = true
audit_key = "site_canary"
[[honeyfiles]]
id = "hf-1"
label = "old_notes"
path = "/srv/share/old-notes.txt"
[[exclusions]]
class = "backup"
exe = "/usr/bin/restic"
uid = 0
[[exclusions]]
class = "antivirus"
exe_prefix = "/opt/scanner/bin/"
comm = "scand"
[[decoys]]
id = "port-1"
label = "old_admin"
bind = "192.168.0.0:2222"
[[known_peers]]
class = "monitoring"
ip = "10.0.0.0"
"#;
    let c: CanaryConfig = toml::from_str(text).unwrap();
    assert_eq!(code(&c), "ok");
    assert_eq!(c.rule_lines(), ["-w /srv/share/old-notes.txt -p rwa -k site_canary"]);
    for bad in ["banner = \"SSH\"\n", "shell = true\n"] {
        assert!(toml::from_str::<CanaryConfig>(&format!("{bad}{text}")).is_err(), "{bad}");
        assert!(toml::from_str::<CanaryConfig>(&format!("{text}{bad}")).is_err(), "{bad}");
    }
}

// ---- honeyfile configuration ----------------------------------------------------------------

#[test]
fn canary_honeyfile_paths_are_explicit_and_bounded() {
    let ok = Path::new("/srv/share/a.txt");
    assert_eq!(code(&with_file(ok)), "ok");
    for bad in
        ["srv/a", "/srv/../etc/a", "/", "/srv/share/", "/proc/1/a", "/sys/a", "/dev/a", "/var/lib/spud-agent/state", "/srv/\0a"]
    {
        assert_eq!(code(&with_file(Path::new(bad))), "canary_path", "{bad}");
    }
    let many = |n: usize| CanaryConfig {
        enabled: true,
        honeyfiles: (0..n).map(|i| honeyfile(&format!("hf-{i}"), Path::new(&format!("/srv/{i}")))).collect(),
        ..Default::default()
    };
    assert_eq!(code(&many(MAX_HONEYFILES)), "ok");
    assert_eq!(code(&many(MAX_HONEYFILES + 1)), "canary_limit");
    let mut twice = many(2);
    twice.honeyfiles[1].path = twice.honeyfiles[0].path.clone();
    assert_eq!(code(&twice), "canary_path");
    let mut twice = many(2);
    twice.honeyfiles[1].id = twice.honeyfiles[0].id.clone();
    assert_eq!(code(&twice), "canary_id");
    let mut slash = with_file(ok);
    slash.honeyfiles[0].label = "/srv/share/a.txt".into();
    assert_eq!(code(&slash), "canary_id");
    // A disabled section is judged the same.
    let mut off = with_file(Path::new("/srv/../a"));
    off.enabled = false;
    assert_eq!(code(&off), "canary_path");
}

/// The system's own files, credentials and settings, and SpudGuard's, are no place for one.
#[test]
fn canary_honeyfile_is_never_in_a_protected_place() {
    for bad in [
        "/proc/1/a",
        "/sys/a",
        "/dev/a",
        "/usr/bin/foo",
        "/bin/a",
        "/sbin/a",
        "/lib/a",
        "/lib64/a",
        "/boot/a",
        "/run/systemd/x",
        "/var/run/systemd/x",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/passwd",
        "/etc/group",
        "/etc/sudoers",
        "/etc/sudoers.d/a",
        "/etc/ssh/sshd_config",
        "/etc/spudguard/agent.toml",
        "/etc/spud-agent/a",
        "/etc/spud",
        "/etc/systemd",
        "/etc/systemd/system/a.service",
        "/etc/anacrontab",
        "/etc/crontab",
        "/etc/cron.d/a",
        "/etc/cron.hourly/a",
        "/etc/cron.daily/a",
        "/etc/cron.weekly/a",
        "/etc/cron.monthly/a",
        "/var/spool/cron/crontabs/root",
        "/etc/pam.d/sshd",
        "/etc/pam.conf",
        "/etc/security/limits.conf",
        "/etc/ld.so.preload",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d/a.conf",
        "/etc/ld.so.cache",
        "/etc/audit/rules.d/a.rules",
        "/var/log/audit/audit.log",
        "/etc/shadow-",
        "/etc/gshadow-",
        "/etc/passwd-",
        "/etc/group-",
        "/root/.ssh",
        "/root/.ssh/authorized_keys",
        "/run/spudguard/x",
        "/var/run/spudguard/x",
        "/var/lib/spudguard/x",
        "/var/lib/spudguard-vault/x",
        "/home/user/.config/systemd/user/a.service",
        "/root/.config/systemd/user/a.service",
        "/home/user/.config/systemd",
        // The folder that holds an account's units: its audit rule would cover them.
        "/home/user/.config",
        "/root/.config",
        "/srv/.config",
        // Above one, or above the state directory.
        "/etc",
        "/run",
        "/var",
        "/var/lib",
        "/var/log",
        "/var/spool",
        "/root",
        "/var/lib/spud-agent",
        // Another spelling of one.
        "//etc//shadow",
        "/etc/./shadow",
        "/./usr/bin/foo",
    ] {
        let mut c = with_file(Path::new(bad));
        assert_eq!(code(&c), "canary_path", "{bad}");
        c.enabled = false;
        assert_eq!(code(&c), "canary_path", "{bad}, disabled");
    }
    // A name that only begins like one, or has part of one further down, is an ordinary place.
    for ok in [
        "/srv/share/a.txt",
        "/tmp/a/b",
        "/opt/usr/bin/a",
        "/usrlocal/a",
        "/etc/shadow.old-notes",
        "/etc/crontab.notes",
        "/var/lib/spudguard-notes/a",
        "/root/notes/a",
        "/etc/example/notes",
        "/run/example/a",
        "/var/lib/spud-agent-notes",
        "/var/lib/example/a",
        "/srv/etc/spudguard/a",
        "/home/user/.config/notes/a",
        "/home/user/.config.old",
        "/home/user/systemd/.config/a",
    ] {
        assert_eq!(code(&with_file(Path::new(ok))), "ok", "{ok}");
    }
    assert_eq!(with_file(Path::new("/srv/a/b")).validate(Path::new("/srv/a/b/state")).unwrap_err().code(), "canary_path");
    let d = folder();
    assert_eq!(code(&with_file(&d.path().join("a"))), "ok");
}

#[test]
fn canary_honeyfile_custody_is_checked_before_it_is_watched() {
    let d = folder();
    let at = |n: &str| d.path().join(n);
    file(&at("good"));
    assert!(check_honeyfile(&at("good")).is_ok());
    assert_eq!(check_honeyfile(&at("absent")), Err("canary_missing"));
    std::os::unix::fs::symlink(at("good"), at("link")).unwrap();
    assert_eq!(check_honeyfile(&at("link")), Err("canary_symlink"));
    std::fs::create_dir(at("real")).unwrap();
    file(&at("real").join("f"));
    std::os::unix::fs::symlink(at("real"), at("linked")).unwrap();
    assert_eq!(check_honeyfile(&at("linked").join("f")), Err("canary_symlink"));
    assert_eq!(check_honeyfile(&at("real")), Err("canary_not_regular"));
    let mode = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    mode(&at("real"), 0o777);
    assert_eq!(check_honeyfile(&at("real").join("f")), Err("canary_custody"));
    // The sticky bit does not save the parent itself.
    mode(&at("real"), 0o1777);
    assert_eq!(check_honeyfile(&at("real").join("f")), Err("canary_custody"));
    file(&at("open"));
    mode(&at("open"), 0o666);
    assert_eq!(check_honeyfile(&at("open")), Err("canary_custody"));
    file(&at("two"));
    std::fs::hard_link(at("two"), at("names")).unwrap();
    assert_eq!(check_honeyfile(&at("two")), Err("canary_links"));
    std::fs::write(at("big"), vec![0u8; MAX_HONEYFILE_BYTES as usize + 1]).unwrap();
    mode(&at("big"), 0o644);
    assert_eq!(check_honeyfile(&at("big")), Err("canary_size"));
    // What does not pass is a fault, and nothing is watched.
    let mut c = Canary::start(Some(&with_file(&at("link"))), NOW).unwrap();
    assert_eq!(c.faults(), [("hf-1".to_owned(), "canary_symlink")]);
    std::fs::write(at("good"), b"changed").unwrap();
    c.collect(NOW);
    assert!(c.pending().is_empty());
}

// ---- benign programs --------------------------------------------------------------------------

#[test]
fn canary_exclusions_need_a_program_no_one_else_can_place() {
    let with = |e: ExclusionConfig| CanaryConfig { exclusions: vec![e], ..Default::default() };
    let base = exclusion(BenignClass::Backup, "/usr/bin/restic");
    assert_eq!(code(&with(base.clone())), "ok");
    let none = ExclusionConfig { exe: None, ..base.clone() };
    let mut bad = vec![
        // A name or a uid alone is anyone's to claim.
        ExclusionConfig { comm: Some("restic".into()), ..none.clone() },
        ExclusionConfig { uid: Some(0), ..none.clone() },
        none.clone(),
        ExclusionConfig { exe_prefix: Some("/usr/lib/x/".into()), ..base.clone() },
        ExclusionConfig { comm: Some("a-name-too-long-for-a-comm".into()), ..base.clone() },
    ];
    for exe in ["restic", "/restic", "/usr/../tmp/restic", "/tmp/x/restic", "/home/user/restic", "/dev/shm/restic", "/run/x/restic"] {
        bad.push(exclusion(BenignClass::Backup, exe));
    }
    for p in ["/", "/usr/", "/usr/lib/x", "/tmp/x/", "/home/user/bin/", "usr/lib/x/"] {
        bad.push(ExclusionConfig { exe_prefix: Some(p.into()), ..none.clone() });
    }
    for e in bad {
        assert_eq!(code(&with(e.clone())), "canary_exclusion", "{e:?}");
    }
    let many = CanaryConfig { exclusions: vec![base; MAX_EXCLUSIONS + 1], ..Default::default() };
    assert_eq!(code(&many), "canary_limit");
}

/// The negative fixtures: a backup, an antivirus, an indexer, the sensor's own reconciliation
/// and the root reader open a honeyfile. None is an alert.
#[test]
fn canary_benign_readers_are_excluded_and_lookalikes_are_not() {
    let rules = [
        ExclusionConfig { uid: Some(0), ..exclusion(BenignClass::Backup, "/usr/bin/restic") },
        ExclusionConfig { comm: Some("updatedb".into()), ..exclusion(BenignClass::Indexer, "/usr/bin/updatedb") },
        ExclusionConfig {
            class: BenignClass::Antivirus,
            exe: None,
            exe_prefix: Some("/opt/scanner/bin/".into()),
            comm: None,
            uid: None,
        },
    ];
    let benign = Benign::with_own(&rules, Some(Path::new("/usr/lib/spudguard/spud-agent")), 700);
    let class = |touch, a: &Actor| benign.class(touch, a).map(BenignClass::as_str);
    let cases = [
        (actor("/usr/bin/restic", 0, 1), Some("backup")),
        (actor("/usr/bin/updatedb", 0, 2), Some("indexer")),
        (actor("/opt/scanner/bin/scand", 110, 3), Some("antivirus")),
        (actor("/usr/lib/spudguard/spud-agent", 990, 700), Some("spud_agent")),
        (actor("/usr/lib/spudguard/spud-rootwatch", 0, 4), Some("spud_rootwatch")),
        // Not these: another uid, another process of the sensor's program, a program elsewhere
        // under the same name, a sibling folder, a way out of the folder, a replaced program.
        (actor("/usr/bin/restic", 1000, 1), None),
        (actor("/usr/lib/spudguard/spud-agent", 990, 701), None),
        (actor("/usr/lib/spudguard/spud-rootwatch", 1000, 4), None),
        (actor("/home/user/restic", 0, 1), None),
        (actor("/opt/scanner/bin-x/scand", 110, 3), None),
        (actor("/opt/scanner/bin/../../../home/user/x", 110, 3), None),
        (actor("/usr/bin/restic (deleted)", 0, 1), None),
        (Actor::default(), None),
    ];
    for (a, want) in &cases {
        assert_eq!(class(Touch::Open, a), *want, "{a:?}");
        // Reading is all that is ever excused.
        for t in [Touch::Attrib, Touch::Other, Touch::Modify, Touch::Rename, Touch::Replaced, Touch::Unlink] {
            assert_eq!(class(t, a), None, "{t:?} {a:?}");
        }
    }
    // A process that only calls itself the indexer.
    let mut posing = actor("/usr/bin/python3", 0, 2);
    posing.comm = Some(b"updatedb".to_vec());
    assert_eq!(class(Touch::Open, &posing), None);
    let mut renamed = actor("/usr/bin/updatedb", 0, 2);
    renamed.comm = Some(b"other".to_vec());
    assert_eq!(class(Touch::Open, &renamed), None);
}

#[test]
fn canary_audit_reads_become_events_and_benign_ones_stay_quiet() {
    let path = "/srv/share/old-notes.txt";
    let mut cfg = with_file(Path::new(path));
    cfg.exclusions = vec![exclusion(BenignClass::Backup, "/usr/bin/restic"), exclusion(BenignClass::Antivirus, "/usr/bin/clamscan")];
    let mut w = AuditCanary::new(Some(&cfg)).unwrap();
    assert_eq!(w.key(), DEFAULT_AUDIT_KEY);
    let mut take = |g: &AuditGroup| w.handle(g, NOW).map(|r| r.unwrap());

    let e = take(&group(path, OPENAT, actor("/usr/bin/cat", 1000, 501), 1)).unwrap().unwrap();
    assert_eq!((e.source(), e.route(), e.observed_ms()), (Source::Canary, Route::Alert, NOW - 5));
    let d = data(&e);
    // Exactly these members: no path, no content.
    let keys: Vec<&str> = d.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "actor", "benign_excluded", "canary_id", "canary_kind", "exclusion", "label", "observer", "occurrence",
            "success", "suppressed_before", "touch"
        ]
    );
    for (k, v) in [("canary_kind", "honeyfile_touch"), ("canary_id", "hf-1"), ("label", "old_notes"), ("touch", "open"), ("observer", "audit")] {
        assert_eq!(str_of(&d, k), v);
    }
    let text = String::from_utf8(e.encoded().to_vec()).unwrap();
    assert!(!text.contains("/srv") && !text.contains("old-notes.txt"), "{text}");
    let a = d.get("actor").unwrap();
    assert_eq!((str_of(a, "exe").as_str(), str_of(a, "comm").as_str()), ("/usr/bin/cat", "cat"));
    assert_eq!(a.get("pid").and_then(Value::as_u64), Some(501));
    assert_eq!(d.get("benign_excluded"), Some(&Value::Bool(false)));
    assert_eq!(d.get("exclusion"), Some(&Value::Null));

    // Negative fixtures: retained as evidence, marked, never an alert.
    for (i, (exe, class)) in [("/usr/bin/restic", "backup"), ("/usr/bin/clamscan", "antivirus")].iter().enumerate() {
        let e = take(&group(path, OPENAT, actor(exe, 0, 9), 10 + i as u32)).unwrap().unwrap();
        assert_eq!(e.route(), Route::RetainOnly, "{exe}");
        assert_eq!(data(&e).get("benign_excluded"), Some(&Value::Bool(true)));
        assert_eq!(str_of(&data(&e), "exclusion"), *class);
        // A long scan says so once.
        for n in 0..50 {
            assert!(take(&group(path, OPENAT, actor(exe, 0, 9), 100 + n)).unwrap().is_none());
        }
    }
    // The same backup changing the file is an alert.
    for (nr, touch) in [(76, "modify"), (87, "unlink"), (82, "rename"), (90, "attrib"), (59, "other")] {
        let e = take(&group(path, nr, actor("/usr/bin/restic", 0, 9), nr)).unwrap().unwrap();
        assert_eq!((e.route(), str_of(&data(&e), "touch").as_str()), (Route::Alert, touch));
    }
    // A keyed group naming no honeyfile is none of ours.
    assert!(take(&group("/srv/share/other", OPENAT, actor("/usr/bin/cat", 0, 1), 2)).is_none());
    // Relative to the working folder; by a name that climbs.
    let mut g = group("share/../share/old-notes.txt", OPENAT, actor("/usr/bin/less", 0, 1), 3);
    g.cwd = Some(b"/srv".to_vec());
    assert!(take(&g).unwrap().is_some());
}

#[test]
fn canary_audit_places_by_inode_and_names_the_sensor_itself() {
    use std::os::unix::fs::MetadataExt;
    let d = folder();
    let path = d.path().join("f");
    file(&path);
    let m = std::fs::metadata(&path).unwrap();
    let mut w = AuditCanary::new(Some(&with_file(&path))).unwrap();
    w.refresh(NOW);
    let mut g = group("unplaced", OPENAT, actor("/usr/bin/cat", 0, 1), 1);
    g.cwd = None;
    assert!(w.handle(&g, NOW).is_none());
    g.paths[0].dev = Some(crate::secret_watch::dev_text(m.dev()));
    g.paths[0].inode = Some(m.ino());
    assert!(w.handle(&g, NOW).unwrap().unwrap().is_some());
    // This very process (its program and pid): the sensor's own reconciliation.
    let own = std::env::current_exe().unwrap();
    g.actor = actor(own.to_str().unwrap(), 0, std::process::id());
    let e = w.handle(&g, NOW).unwrap().unwrap().unwrap();
    assert_eq!((e.route(), str_of(&data(&e), "exclusion").as_str()), (Route::RetainOnly, "spud_agent"));
}

#[test]
fn canary_actor_text_cannot_break_the_event() {
    let path = "/srv/a";
    let mut w = AuditCanary::new(Some(&with_file(Path::new(path)))).unwrap();
    let mut a = actor("/x", 0, 1);
    a.exe = Some([b"/tmp/\x1b[2J\"\n\xff\xe2\x80\xae".as_slice(), &[b'A'; 4000]].concat());
    a.comm = Some(Vec::new());
    let e = w.handle(&group(path, OPENAT, a, 1), NOW).unwrap().unwrap().unwrap();
    let d = data(&e);
    let exe = str_of(d.get("actor").unwrap(), "exe");
    assert!(exe.starts_with("/tmp/?[2J\"??") && exe.len() == 256, "{exe}");
    assert!(exe.bytes().all(|b| (0x20..0x7f).contains(&b)));
    assert_eq!(d.get("actor").unwrap().get("comm"), Some(&Value::Null));
}

#[test]
fn canary_audit_calls_are_named_and_an_unknown_one_is_never_a_read() {
    for nr in [2, 257, 437, 191, 89] {
        assert_eq!(audit_touch(Some("c000003e"), Some(nr), false), Touch::Open);
    }
    assert_eq!(audit_touch(Some("c00000b7"), Some(56), false), Touch::Open);
    assert_eq!(audit_touch(Some("c00000b7"), Some(35), false), Touch::Unlink);
    // A 32-bit or other call number is not guessed at.
    for (arch, nr) in [(Some("40000003"), Some(5)), (Some("c000003e"), Some(9999)), (Some("c000003e"), None), (None, Some(2))] {
        assert_eq!(audit_touch(arch, nr, false), Touch::Other);
    }
    assert_eq!(audit_touch(None, None, true), Touch::Unlink);
    assert_eq!(audit_touch(Some("c000003e"), Some(82), true), Touch::Rename);
}

// ---- honeyfile changes (inotify) -----------------------------------------------------------------

fn touches(c: &mut Canary, now: i64) -> Vec<(String, Route)> {
    c.collect(now);
    let out = c.pending().iter().map(|e| (str_of(&data(e), "touch"), e.route())).collect();
    c.admitted();
    out
}
fn one(touch: &str, route: Route) -> Vec<(String, Route)> {
    vec![(touch.to_owned(), route)]
}

#[test]
fn canary_honeyfile_changes_are_events_and_reads_are_left_to_audit() {
    let d = folder();
    let path = d.path().join("f");
    file(&path);
    let mut c = Canary::start(Some(&with_file(&path)), NOW).unwrap();
    assert!(c.faults().is_empty());
    assert!(touches(&mut c, NOW).is_empty());
    // A read (a backup, an indexer, a scan) is seen by inotify without a name: never reported.
    for _ in 0..20 {
        std::fs::read(&path).unwrap();
    }
    assert!(touches(&mut c, NOW).is_empty());
    // A metadata change nobody is named for is retained, not alerted.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(touches(&mut c, NOW), one("attrib", Route::RetainOnly));
    std::fs::write(&path, b"written").unwrap();
    c.collect(NOW);
    let e = c.pending().first().unwrap().clone();
    let d2 = data(&e);
    assert_eq!((e.route(), str_of(&d2, "touch").as_str(), str_of(&d2, "observer").as_str()), (Route::Alert, "modify", "inotify"));
    assert_eq!(d2.get("actor"), Some(&Value::Null));
    c.admitted();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(touches(&mut c, NOW), one("unlink", Route::Alert));
    assert_eq!(c.faults(), [("hf-1".to_owned(), "canary_missing")]);
    assert!(touches(&mut c, NOW).is_empty(), "said once");
    // Put back: watched again at the next check.
    file(&path);
    assert!(touches(&mut c, NOW + RECHECK_MS).is_empty());
    assert!(c.faults().is_empty());
    std::fs::write(&path, b"again").unwrap();
    assert_eq!(touches(&mut c, NOW + RECHECK_MS), one("modify", Route::Alert));
}

#[test]
fn canary_honeyfile_moved_replaced_or_loosened_is_noticed() {
    let d = folder();
    let path = d.path().join("f");
    file(&path);
    let mut c = Canary::start(Some(&with_file(&path)), NOW).unwrap();
    std::fs::rename(&path, d.path().join("g")).unwrap();
    assert_eq!(touches(&mut c, NOW), one("rename", Route::Alert));
    assert_eq!(c.faults(), [("hf-1".to_owned(), "canary_missing")]);
    file(&path);
    assert!(touches(&mut c, NOW + RECHECK_MS).is_empty());
    // Another file moved over it: the new one is watched at once.
    file(&d.path().join("h"));
    std::fs::rename(d.path().join("h"), &path).unwrap();
    assert_eq!(touches(&mut c, NOW + RECHECK_MS), one("unlink", Route::Alert));
    assert!(c.faults().is_empty());
    // Opened to anyone: no longer a canary worth trusting.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(touches(&mut c, NOW + RECHECK_MS), one("attrib", Route::RetainOnly));
    assert_eq!(c.faults(), [("hf-1".to_owned(), "canary_custody")]);
}

#[test]
fn canary_honeyfile_flood_is_bounded() {
    let d = folder();
    let path = d.path().join("f");
    file(&path);
    let mut c = Canary::start(Some(&with_file(&path)), NOW).unwrap();
    let mut sent = 0;
    for _ in 0..200 {
        std::fs::write(&path, b"x").unwrap();
        c.collect(NOW);
        sent += c.pending().len();
        c.admitted();
    }
    assert_eq!(sent, HONEYFILE_LIMITS.per_key as usize);
    assert_eq!(c.counts.suppressed, 200 - sent as u64);
    // The next window says how much was held back.
    std::fs::write(&path, b"x").unwrap();
    c.collect(NOW + HONEYFILE_LIMITS.window_ms);
    let d = data(c.pending().first().unwrap());
    assert_eq!(d.get("suppressed_before").and_then(Value::as_u64), Some(200 - sent as u64));
    // A spool that takes nothing: what waits is bounded too, the rest counted.
    for i in 0..1000 {
        let e = AgentEvent::build(Source::Canary, Route::Alert, i, Map::new());
        c.push(e);
    }
    assert_eq!(c.pending().len(), MAX_PENDING);
    assert_eq!(c.counts.dropped, 1001 - MAX_PENDING as u64);
}

#[test]
fn canary_limiter_holds_its_bounds() {
    let limits = Limits { window_ms: 1000, per_key: 2, total: 4, keys: 8 };
    let mut l = Limiter::new(limits);
    assert_eq!([(); 4].map(|()| l.admit(0, false, 1, 0)), [Some(0), Some(0), None, None]);
    assert_eq!([(); 4].map(|()| l.admit(1, false, 1, 0)), [Some(0), Some(0), None, None]);
    // The window's total is spent: no identity gets more, and benign ones have their own.
    assert_eq!(l.admit(2, false, 1, 0), None);
    assert_eq!([(); 2].map(|()| l.admit(3, true, 1, 0)), [Some(0), None]);
    assert_eq!(l.admit(0, false, 1, 1000), Some(2));
    // Keys beyond the cap push the oldest out; its count is told with a later event.
    for k in 100..1100 {
        l.admit(k, false, 1, 1000);
        assert!(l.len() <= limits.keys);
    }
    let held = l.admit(5000, false, 1, 2000).unwrap();
    assert!(held > 0);
    // A clock stepped back starts a window instead of holding for ever.
    assert!(l.admit(6000, false, 1, 10).is_some());
}

// ---- decoy ports ------------------------------------------------------------------------------------

#[test]
fn canary_decoy_binds_only_explicit_internal_addresses() {
    // The last hosts of the RFC 1918 blocks; `no_lab_data_in_public_tree` lets only the block
    // addresses themselves be written out. Likewise the ends of the shared address space (RFC 6598)
    // and the unique local addresses (RFC 4193): the public export's scan allows neither.
    let last = [[10, 255, 255, 254], [172, 31, 255, 254], [192, 168, 255, 254]]
        .map(|ip: [u8; 4]| SocketAddr::from((ip, 8080)).to_string());
    let shared = [[100, 64, 0, 1], [100, 127, 255, 254]].map(|ip: [u8; 4]| SocketAddr::from((ip, 2323)).to_string());
    let local = [[0xfd12, 0x3456, 0, 0, 0, 0, 0, 1], [0xfc00, 0, 0, 0, 0, 0, 0, 1]]
        .map(|ip: [u16; 8]| SocketAddr::from((ip, 2222)).to_string());
    for ok in last.iter().chain(&shared).chain(&local).map(String::as_str).chain([
        "127.0.0.1:2222", "127.9.9.9:1024", "10.0.0.0:2222", "172.16.0.0:8080", "192.168.0.0:4450", "[::1]:2222",
    ]) {
        assert!(decoy::bind_address(ok).is_ok(), "{ok}");
        assert_eq!(code(&with_port(ok.parse().unwrap())), "ok", "{ok}");
    }
    for no in [
        "0.0.0.0:2222", "[::]:2222", "8.8.8.8:2222", "172.15.0.1:2222", "172.32.0.1:2222", "192.169.0.1:2222", "100.63.0.1:2222",
        "100.128.0.1:2222", "169.254.1.1:2222", "224.0.0.1:2222", "255.255.255.255:2222", "192.0.2.1:2222", "[2001:db8::1]:2222",
        "[2606:4700::1]:2222", "[fe80::1]:2222", "[fe80::1%2]:2222", "[ff02::1]:2222", "[::ffff:10.0.0.0]:2222",
        "[::ffff:0.0.0.0]:2222", "[::ffff:8.8.8.8]:2222", "127.0.0.1:0", "10.0.0.0", ":2222", "*:2222", "localhost:2222", "",
        "10.0.0.0:65536",
    ] {
        assert!(decoy::bind_address(no).is_err(), "{no}");
        let mut c = with_port("127.0.0.1:2222".parse().unwrap());
        c.decoys[0].bind = no.into();
        assert_eq!(code(&c), "canary_decoy_bind", "{no}");
        c.enabled = false;
        assert_eq!(code(&c), "canary_decoy_bind", "{no}, disabled");
    }
    let many = |binds: &[&str]| CanaryConfig {
        decoys: binds
            .iter()
            .enumerate()
            .map(|(i, b)| DecoyConfig { id: format!("p-{i}"), label: "x".into(), bind: (*b).into() })
            .collect(),
        ..Default::default()
    };
    assert_eq!(code(&many(&["10.0.0.0:2222", "10.0.0.0:2323", "127.0.0.1:2222"])), "ok");
    assert_eq!(code(&many(&["10.0.0.0:2222", "10.0.0.0:2222"])), "canary_decoy_bind");
    // Never in two networks at once.
    assert_eq!(code(&many(&["10.0.0.0:2222", "192.168.0.0:2222"])), "canary_decoy_multihomed");
    let shared = SocketAddr::from(([100, 64, 0, 5], 2222)).to_string();
    assert_eq!(code(&many(&["10.0.0.0:2222", &shared])), "canary_decoy_multihomed");
    let nine: Vec<String> = (0..=MAX_DECOYS).map(|i| format!("127.0.0.1:{}", 2000 + i)).collect();
    let nine: Vec<&str> = nine.iter().map(String::as_str).collect();
    assert_eq!(code(&many(&nine[..MAX_DECOYS])), "ok");
    assert_eq!(code(&many(&nine)), "canary_limit");
    for (ip, want) in [("10.0.0.0", "ok"), ("8.8.8.8", "canary_known_peer"), ("0.0.0.0", "canary_known_peer")] {
        let c = CanaryConfig {
            known_peers: vec![KnownPeerConfig { class: BenignClass::Monitoring, ip: ip.parse().unwrap() }],
            ..Default::default()
        };
        assert_eq!(code(&c), want, "{ip}");
    }
}

/// A port under 1024 is refused wherever it is: the sensor could not bind it.
#[test]
fn canary_decoy_ports_are_unprivileged() {
    let local = format!("[{}]", std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
    for ip in ["127.0.0.1", "10.0.0.0", "[::1]", &local] {
        for (port, want) in [
            (0, "canary_decoy_bind"),
            (1, "canary_decoy_bind"),
            (22, "canary_decoy_bind"),
            (80, "canary_decoy_bind"),
            (443, "canary_decoy_bind"),
            (1023, "canary_decoy_bind"),
            (1024, "ok"),
            (8022, "ok"),
            (65535, "ok"),
        ] {
            let mut c = with_port(format!("{ip}:{port}").parse().unwrap());
            assert_eq!(code(&c), want, "{ip}:{port}");
            assert_eq!(decoy::bind_address(&c.decoys[0].bind).is_ok(), want == "ok", "{ip}:{port}");
            c.enabled = false;
            assert_eq!(code(&c), want, "{ip}:{port}, disabled");
        }
    }
}

#[test]
fn canary_decoy_notes_a_connection_and_closes_it_at_once() {
    use std::io::{Read, Write};
    let bind = free_port();
    let mut c = Canary::start(Some(&with_port(bind)), NOW).unwrap();
    assert_eq!(c.listening(), [bind]);
    let mut s = TcpStream::connect(bind).unwrap();
    let from = s.local_addr().unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // Nothing is ever sent, and the end comes at once: no banner, no prompt, no tarpit.
    let began = Instant::now();
    let mut got = Vec::new();
    let end = s.read_to_end(&mut got);
    assert!(end.is_ok_and(|n| n == 0) && got.is_empty());
    assert!(began.elapsed() < Duration::from_secs(2));
    // What the client says goes nowhere.
    let _ = s.write_all(b"root\nhunter2\n");
    let events = wait(&mut c, 1);
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!((e.source(), e.route()), (Source::Canary, Route::Alert));
    let d = data(e);
    let keys: Vec<&str> = d.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "benign_excluded", "canary_id", "canary_kind", "connections", "dstip", "dstport", "exclusion", "label",
            "occurrence", "srcip", "srcport", "suppressed_before"
        ]
    );
    for (k, v) in [("canary_kind", "decoy_port_connect"), ("canary_id", "port-1"), ("label", "old_admin"), ("srcip", "127.0.0.1"), ("dstip", "127.0.0.1")] {
        assert_eq!(str_of(&d, k), v);
    }
    assert_eq!(d.get("srcport").and_then(Value::as_u64), Some(u64::from(from.port())));
    assert_eq!(d.get("dstport").and_then(Value::as_u64), Some(u64::from(bind.port())));
    assert!(!String::from_utf8_lossy(e.encoded()).contains("hunter2"));
    // Stopped with the supervisor: the port is closed.
    drop(c);
    assert!(TcpStream::connect(bind).is_err());
}

#[test]
fn canary_decoy_known_peer_is_benign() {
    let bind = free_port();
    let mut cfg = with_port(bind);
    cfg.known_peers = vec![KnownPeerConfig { class: BenignClass::Monitoring, ip: "127.0.0.1".parse().unwrap() }];
    let mut c = Canary::start(Some(&cfg), NOW).unwrap();
    drop(TcpStream::connect(bind).unwrap());
    let events = wait(&mut c, 1);
    assert_eq!(events[0].route(), Route::RetainOnly);
    let d = data(&events[0]);
    assert_eq!((d.get("benign_excluded"), str_of(&d, "exclusion").as_str()), (Some(&Value::Bool(true)), "monitoring"));
}

#[test]
fn canary_decoy_port_in_use_is_a_fault_not_a_crash() {
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = Canary::start(Some(&with_port(taken.local_addr().unwrap())), NOW).unwrap();
    assert_eq!(c.faults(), [("port-1".to_owned(), "canary_decoy_unbound")]);
    assert!(c.listening().is_empty());
}

#[test]
fn canary_decoy_flood_is_bounded() {
    let bind = free_port();
    let mut c = Canary::start(Some(&with_port(bind)), NOW).unwrap();
    // Past the burst, accepts are limited and the kernel's queue fills: later attempts fail.
    let began = Instant::now();
    let made = (0..400).filter(|_| TcpStream::connect_timeout(&bind, Duration::from_millis(10)).is_ok()).count();
    assert!(made >= decoy::ACCEPTS_PER_SECOND as usize, "{made}");
    let mut events = wait(&mut c, 1);
    let end = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < end {
        c.collect(NOW);
        std::thread::sleep(Duration::from_millis(20));
    }
    events.extend(c.pending().iter().cloned());
    // One event for this peer in the window, whatever it does.
    assert_eq!(events.len(), 1);
    let seen = data(&events[0]).get("connections").and_then(Value::as_u64).unwrap() + c.counts.suppressed + c.counts.dropped;
    let allowed = u64::from(decoy::ACCEPTS_PER_SECOND) * (began.elapsed().as_secs() + 2);
    assert!(seen <= allowed, "{seen} > {allowed}");
    assert!(c.decoy_limiter.len() <= DECOY_LIMITS.keys);
}

#[test]
fn canary_decoy_events_over_many_peers_are_bounded() {
    let mut l = Limiter::new(DECOY_LIMITS);
    let mut sent = 0;
    for i in 0..100_000u32 {
        let ip = std::net::IpAddr::from((0x0a00_0000 + i).to_be_bytes());
        sent += u32::from(l.admit((0usize, ip), false, 1, NOW).is_some());
        assert!(l.len() <= DECOY_LIMITS.keys);
    }
    assert_eq!(sent, DECOY_LIMITS.total);
}
