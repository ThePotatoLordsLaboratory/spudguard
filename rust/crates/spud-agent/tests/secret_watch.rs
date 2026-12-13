//! Secret-path read watches through the supervisor: settings as written in the
//! configuration file, the audit log as the audit daemon writes it (no `EOE`,
//! `PROCTITLE` last), a restart that reads the same window again. Every fixture is
//! synthetic; nothing reads a host audit log and no audit rule is installed.
#![forbid(unsafe_code)]
use spud_agent::{
    state,
    supervisor::{Cancellation, Config, SourceConfig, Supervisor},
};
use spud_proto::Value;
use std::{os::unix::fs::PermissionsExt, path::Path};

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02X}")).collect()
}
fn private() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

/// One `openat` group: `SYSCALL` (with `key`), `CWD`, `PATH`, `PROCTITLE`.
fn open_group(serial: u32, exe: &str, ids: (u32, u32, u32), name: &str, key: &str) -> String {
    let (uid, euid, auid) = ids;
    [
        format!(
            "type=SYSCALL msg=audit(1700000000.123:{serial}): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=55d a2=0 a3=0 items=1 ppid=500 pid=501 auid={auid} uid={uid} gid=0 euid={euid} suid={euid} fsuid={euid} egid=0 sgid=0 fsgid=0 tty=pts0 ses=3 comm=\"x\" exe=\"{exe}\" key=\"{key}\""
        ),
        format!("type=CWD msg=audit(1700000000.123:{serial}): cwd=\"/home/example\""),
        format!(
            "type=PATH msg=audit(1700000000.123:{serial}): item=0 name=\"{name}\" inode=77 dev=fd:01 mode=0100600 ouid=1000 ogid=1000 rdev=00:00 nametype=NORMAL"
        ),
        format!("type=PROCTITLE msg=audit(1700000000.123:{serial}): proctitle={}", hex("x")),
    ]
    .iter()
    .map(|l| format!("{l}\n"))
    .collect()
}

fn source(log: &Path) -> SourceConfig {
    let text = format!(
        r#"
id = "x"
kind = "audit_exec"
path = "{}"
expected_uid = {}
boot_id = "boot0"
detect = true

[secret_watch]
summary_seconds = 60

[[secret_watch.paths]]
label = "admin_key"
path = "/home/example/.ssh/id_ed25519"
readers = [{{ exe = "/usr/bin/ssh", uid = 1000 }}]

[[secret_watch.paths]]
label = "decoy_key"
path = "/home/example/.ssh/id_rsa_old"
decoy = true
"#,
        log.display(),
        spud_store::fs::current_uid()
    );
    toml::from_str(&text).unwrap()
}

fn config(state: &Path, log: &Path) -> Config {
    Config {
        state_dir: state.into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources: vec![source(log)],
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

fn audit_events(s: &Supervisor) -> Vec<(String, Value)> {
    let mut st = s.db().prepare("SELECT body FROM spool WHERE source='audit' ORDER BY seq").unwrap();
    st.query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|r| {
            let v = spud_proto::strict::parse(&r.unwrap(), &spud_proto::strict::Limits::EVENT).unwrap();
            let body = v.get("body").unwrap();
            (body.get("route").and_then(Value::as_str).unwrap().to_owned(), body.get("data").unwrap().clone())
        })
        .collect()
}

fn kinds(events: &[(String, Value)]) -> Vec<String> {
    events
        .iter()
        .map(|(_, d)| {
            let k = d.get("kind").and_then(Value::as_str).unwrap_or("command");
            let r = d.get("reason").and_then(Value::as_str).unwrap_or("");
            format!("{k}:{r}")
        })
        .collect()
}

#[test]
fn keyed_reads_are_counted_or_sent_and_a_restart_sends_nothing_twice() {
    let inputs = private();
    let dir = private();
    let log = inputs.path().join("audit.log");
    let body = [
        // A declared reader: counted.
        open_group(10, "/usr/bin/ssh", (1000, 1000, 1000), ".ssh/id_ed25519", "spud_secret"),
        // The same program again: counted.
        open_group(11, "/usr/bin/ssh", (1000, 1000, 1000), "/home/example/.ssh/id_ed25519", "spud_secret"),
        // Another program: sent.
        open_group(12, "/usr/bin/cat", (1000, 1000, 1000), "/home/example/.ssh/id_ed25519", "spud_secret"),
        // The decoy, by the declared program of the other path: sent.
        open_group(13, "/usr/bin/ssh", (1000, 1000, 1000), "/home/example/.ssh/id_rsa_old", "spud_secret"),
        // The declared program, switched to root by a login of 1000: a uid change.
        open_group(14, "/usr/bin/ssh", (0, 1000, 1000), "/home/example/.ssh/id_ed25519", "spud_secret"),
        // Another rule's key: an ordinary assembled group, as before.
        open_group(15, "/usr/bin/cat", (1000, 1000, 1000), "/home/example/.ssh/id_ed25519", "other"),
    ]
    .concat();
    std::fs::write(&log, body.as_bytes()).unwrap();
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut s = Supervisor::open(config(dir.path(), &log), 0, Default::default()).unwrap();
    s.tick(10_000, &Cancellation::default()).unwrap();
    s.tick(20_000, &Cancellation::default()).unwrap();
    let events = audit_events(&s);
    let k = kinds(&events);
    assert_eq!(
        k,
        [
            "secret_path_touch:undeclared_reader",
            "secret_path_touch:decoy",
            "uid_change:declared_reader",
            "command:",
            "secret_path_reads:",
        ],
        "{k:?}"
    );
    assert!(events.iter().take(3).all(|(route, _)| route == "alert"));
    let summary = &events.last().unwrap().1;
    let first = summary.get("watches").and_then(Value::as_array).and_then(|w| w.first()).unwrap();
    assert_eq!(first.get("declared_reads").and_then(Value::as_u64), Some(2));
    assert_eq!(state::counter(s.db(), "audit_secret_declared").unwrap(), 2);
    assert_eq!(state::counter(s.db(), "audit_secret_reported").unwrap(), 2);
    assert_eq!(state::counter(s.db(), "audit_secret_uid_change").unwrap(), 1);
    // Restart and read the whole file again: nothing is sent or counted twice.
    drop(s);
    let mut s = Supervisor::open(config(dir.path(), &log), 30_000, Default::default()).unwrap();
    s.db().execute("UPDATE tail_cursors SET offset=0 WHERE collector_id='x'", []).unwrap();
    s.db().execute("DELETE FROM tail_anchors WHERE collector_id='x'", []).unwrap();
    s.tick(30_000, &Cancellation::default()).unwrap();
    s.tick(40_000, &Cancellation::default()).unwrap();
    assert_eq!(audit_events(&s).len(), events.len());
    assert_eq!(state::counter(s.db(), "audit_secret_declared").unwrap(), 2);
}

#[test]
fn a_declared_reader_of_any_uid_switching_identity_is_a_uid_change() {
    let inputs = private();
    let dir = private();
    let log = inputs.path().join("audit.log");
    // The reader is declared without a uid here, so the switch is the only finding.
    let mut cfg = config(dir.path(), &log);
    if let Some(w) = cfg.sources.first_mut().and_then(|s| s.secret_watch.as_mut()) {
        w.paths.first_mut().unwrap().readers.first_mut().unwrap().uid = None;
    }
    let body = open_group(20, "/usr/bin/ssh", (0, 0, 1000), "/home/example/.ssh/id_ed25519", "spud_secret");
    std::fs::write(&log, body.as_bytes()).unwrap();
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut s = Supervisor::open(cfg, 0, Default::default()).unwrap();
    s.tick(10_000, &Cancellation::default()).unwrap();
    let events = audit_events(&s);
    assert_eq!(kinds(&events), ["uid_change:declared_reader"]);
    let d = &events.first().unwrap().1;
    assert_eq!(d.get("uid_change"), Some(&Value::Bool(true)));
    assert_eq!(d.get("process").and_then(|p| p.get("auid")).and_then(Value::as_u64), Some(1000));
    assert_eq!(d.get("watch").and_then(|w| w.get("label")).and_then(Value::as_str), Some("admin_key"));
}
