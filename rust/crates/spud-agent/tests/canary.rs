//! Internal canaries through the configuration file and the supervisor. Every fixture is
//! synthetic: a made-up audit log, a honeyfile and a loopback port of the test's own.
#![forbid(unsafe_code)]
use spud_agent::{
    canary::LATCH,
    state,
    supervisor::{Cancellation, Config, ConfigFile, Supervisor},
};
use spud_proto::Value;
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

struct Fixture {
    dir: tempfile::TempDir,
}
impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let f = Self { dir };
        f.mode(f.dir.path(), 0o700);
        std::fs::create_dir(f.at("state")).unwrap();
        f.mode(&f.at("state"), 0o700);
        f.write("bait", "nothing real\n");
        f.write("audit.log", "");
        f
    }
    fn at(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    fn mode(&self, p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.at(name), text).unwrap();
        self.mode(&self.at(name), 0o600);
    }
    /// The configuration: one `audit_exec` source and `canary`.
    fn config(&self, canary: &str) -> PathBuf {
        let text = format!(
            "state_dir = \"{}\"\ndevice = \"{}\"\nepoch = 1\npolicy_digest = \"{}\"\n[[sources]]\nid = \"x\"\nkind = \"audit_exec\"\npath = \"{}\"\nexpected_uid = {}\nboot_id = \"boot0\"\n{canary}",
            self.at("state").display(),
            "01".repeat(32),
            "02".repeat(32),
            self.at("audit.log").display(),
            spud_store::fs::current_uid()
        );
        self.write("agent.toml", &text);
        self.at("agent.toml")
    }
    fn honeyfile(&self) -> String {
        format!(
            "[canary]\nenabled = true\n[[canary.honeyfiles]]\nid = \"hf-1\"\nlabel = \"old_notes\"\npath = \"{}\"\n[[canary.exclusions]]\nclass = \"backup\"\nexe = \"/usr/bin/restic\"\n",
            self.at("bait").display()
        )
    }
    fn open(&self, canary: &str) -> Supervisor {
        let file = ConfigFile::parse(&self.config(canary)).unwrap();
        Supervisor::open(file.config, 0, Default::default()).unwrap().with_canary(file.canary, 0).unwrap()
    }
    fn refused(&self, canary: &str) -> &'static str {
        ConfigFile::parse(&self.config(canary)).unwrap_err().code()
    }
}

/// One `openat` group as the audit daemon writes it.
fn open_group(serial: u32, exe: &str, path: &Path, key: &str) -> String {
    let at = format!("msg=audit(1700000000.123:{serial}):");
    format!(
        "type=SYSCALL {at} arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=55d a2=0 a3=0 items=1 ppid=500 pid=501 auid=1000 uid=1000 gid=0 euid=1000 suid=1000 fsuid=1000 egid=0 sgid=0 fsgid=0 tty=pts0 ses=3 comm=\"x\" exe=\"{exe}\" key=\"{key}\"\n\
         type=CWD {at} cwd=\"/\"\n\
         type=PATH {at} item=0 name=\"{}\" inode=77 dev=fd:01 mode=0100600 ouid=1000 ogid=1000 rdev=00:00 nametype=NORMAL\n\
         type=PROCTITLE {at} proctitle=78\n",
        path.display()
    )
}
/// `(route, data)` of the spooled events of `source`.
fn events(s: &Supervisor, source: &str) -> Vec<(String, Value)> {
    let mut st = s.db().prepare("SELECT body FROM spool WHERE source=?1 ORDER BY seq").unwrap();
    st.query_map([source], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|r| {
            let v = spud_proto::strict::parse(&r.unwrap(), &spud_proto::strict::Limits::EVENT).unwrap();
            let body = v.get("body").unwrap();
            (body.get("route").and_then(Value::as_str).unwrap().to_owned(), body.get("data").unwrap().clone())
        })
        .collect()
}
fn text(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("-").to_owned()
}
fn tick(s: &mut Supervisor, now: i64) {
    s.tick(now, &Cancellation::default()).unwrap();
}

#[test]
fn canary_configuration_is_optional_checked_and_fails_closed() {
    let f = Fixture::new();
    // As before: no section.
    assert!(ConfigFile::parse(&f.config("")).unwrap().canary.is_none());
    Config::load(&f.config("")).unwrap();
    let file = ConfigFile::parse(&f.config(&f.honeyfile())).unwrap();
    assert!(file.canary.unwrap().enabled);
    // A caller that wants only the agent's own settings still reads the file.
    Config::load(&f.config(&f.honeyfile())).unwrap();
    assert!(!ConfigFile::parse(&f.config("[canary]\n")).unwrap().canary.unwrap().enabled);
    let decoy = |bind: &str| format!("[canary]\n[[canary.decoys]]\nid = \"p\"\nlabel = \"p\"\nbind = \"{bind}\"\n");
    for bind in ["0.0.0.0:2222", "[::]:2222", "8.8.8.8:2222", "[2001:db8::1]:2222", "127.0.0.1:22"] {
        assert_eq!(f.refused(&decoy(bind)), "canary_decoy_bind", "{bind}");
        assert_eq!(Config::parse(&f.config(&decoy(bind))).unwrap_err().code(), "canary_decoy_bind", "{bind}");
    }
    assert_eq!(f.refused("[canary]\nshell = true\n"), "canary_config");
    assert_eq!(f.refused("[canary]\nenabled = \"yes\"\n"), "canary_config");
    assert_eq!(f.refused("canary = 3\n"), "supervisor_config");
    assert_eq!(f.refused(&f.honeyfile().replace("/bait", "/../bait")), "canary_path");
    // One key cannot mean both a secret watch and a canary.
    let watch = "[sources.secret_watch]\nkey = \"spud_canary\"\n[[sources.secret_watch.paths]]\nlabel = \"a\"\npath = \"/srv/a\"\n";
    assert_eq!(f.refused(&format!("{watch}{}", f.honeyfile())), "canary_audit_key");
}

#[test]
fn canary_audit_reads_reach_the_spool_once_and_a_backup_is_no_alert() {
    let f = Fixture::new();
    let bait = f.at("bait");
    let log = [
        open_group(10, "/usr/bin/cat", &bait, "spud_canary"),
        // Negative fixture: the declared backup.
        open_group(11, "/usr/bin/restic", &bait, "spud_canary"),
        // The key on another file, and the file under another key: ordinary audit groups.
        open_group(12, "/usr/bin/cat", &f.at("other"), "spud_canary"),
        open_group(13, "/usr/bin/cat", &bait, "other"),
    ]
    .concat();
    f.write("audit.log", &log);
    let mut s = f.open(&f.honeyfile());
    tick(&mut s, 10_000);
    tick(&mut s, 20_000);
    let seen = events(&s, "canary");
    let short: Vec<(&str, String, String)> =
        seen.iter().map(|(r, d)| (r.as_str(), text(d, "touch"), text(d, "exclusion"))).collect();
    assert_eq!(short, [("alert", "open".into(), "-".into()), ("retain_only", "open".into(), "backup".into())]);
    assert_eq!(text(seen[0].1.get("actor").unwrap(), "exe"), "/usr/bin/cat");
    assert_eq!(events(&s, "audit").len(), 2);
    assert_eq!(state::counter(s.db(), "canary_alerts").unwrap(), 1);
    assert_eq!(state::counter(s.db(), "canary_benign_excluded").unwrap(), 1);
    assert!(!state::latches(s.db()).unwrap().contains(&LATCH.to_owned()));
    // A restart that reads the same window again sends nothing twice.
    drop(s);
    let mut s = f.open(&f.honeyfile());
    s.db().execute("UPDATE tail_cursors SET offset=0 WHERE collector_id='x'", []).unwrap();
    s.db().execute("DELETE FROM tail_anchors WHERE collector_id='x'", []).unwrap();
    tick(&mut s, 30_000);
    tick(&mut s, 40_000);
    assert_eq!(events(&s, "canary").len(), 2);
}

#[test]
fn canary_off_leaves_audit_as_it_was() {
    let f = Fixture::new();
    f.write("audit.log", &open_group(10, "/usr/bin/cat", &f.at("bait"), "spud_canary"));
    let mut s = f.open(&f.honeyfile().replace("enabled = true", "enabled = false"));
    assert!(s.canary().is_none());
    std::fs::write(f.at("bait"), b"changed").unwrap();
    tick(&mut s, 10_000);
    tick(&mut s, 20_000);
    assert!(events(&s, "canary").is_empty());
    assert_eq!(events(&s, "audit").len(), 1);
}

#[test]
fn canary_changed_honeyfile_is_sent_and_a_missing_one_latched() {
    let f = Fixture::new();
    let mut s = f.open(&f.honeyfile());
    tick(&mut s, 10_000);
    assert!(events(&s, "canary").is_empty());
    std::fs::write(f.at("bait"), b"changed").unwrap();
    tick(&mut s, 20_000);
    std::fs::remove_file(f.at("bait")).unwrap();
    tick(&mut s, 30_000);
    let seen: Vec<(String, String)> = events(&s, "canary").iter().map(|(r, d)| (r.clone(), text(d, "touch"))).collect();
    assert_eq!(seen, [("alert".to_owned(), "modify".to_owned()), ("alert".to_owned(), "unlink".to_owned())]);
    // Not armed is said, and the agent goes on.
    assert!(state::latches(s.db()).unwrap().contains(&LATCH.to_owned()));
    tick(&mut s, 40_000);
}

#[test]
fn canary_decoy_connection_reaches_the_spool() {
    let f = Fixture::new();
    let bind = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let mut s = f.open(&format!(
        "[canary]\nenabled = true\n[[canary.decoys]]\nid = \"port-1\"\nlabel = \"old_admin\"\nbind = \"{bind}\"\n"
    ));
    drop(std::net::TcpStream::connect(bind).unwrap());
    let end = Instant::now() + Duration::from_secs(10);
    let mut now = 10_000;
    while events(&s, "canary").is_empty() && Instant::now() < end {
        tick(&mut s, now);
        now += 1_000;
        std::thread::sleep(Duration::from_millis(10));
    }
    let seen = events(&s, "canary");
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "alert");
    assert_eq!((text(&seen[0].1, "canary_kind").as_str(), text(&seen[0].1, "srcip").as_str()), ("decoy_port_connect", "127.0.0.1"));
}
