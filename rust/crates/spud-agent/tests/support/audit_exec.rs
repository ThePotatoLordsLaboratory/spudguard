use super::agent::supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor};
use spud_proto::Value;
use std::{os::unix::fs::PermissionsExt, path::Path};

pub(super) fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02X}")).collect()
}

pub(super) fn execve(serial: u32, body: &str) -> String {
    format!("type=EXECVE msg=audit(1700000000.123:{serial}): {body}")
}

pub(super) fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
pub(super) fn file(p: &Path, b: &[u8]) {
    std::fs::write(p, b).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}
pub(super) fn append(p: &Path, b: &str) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().append(true).open(p).unwrap();
    f.write_all(b.as_bytes()).unwrap();
}
pub(super) fn config(state: &Path, log: &Path) -> Config {
    Config {
        state_dir: state.into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources: vec![SourceConfig {
            argv_mode: Default::default(),
            id: "x".into(),
            kind: Kind::AuditExec,
            path: Some(log.into()),
            expected_uid: spud_store::fs::current_uid(),
            boot_id: "boot0".into(),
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
pub(super) fn audit_events(s: &Supervisor) -> Vec<Value> {
    let mut st = s.db().prepare("SELECT body FROM spool WHERE source='audit' ORDER BY seq").unwrap();
    st.query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|r| {
            let v = spud_proto::strict::parse(&r.unwrap(), &spud_proto::strict::Limits::EVENT).unwrap();
            v.get("body").unwrap().get("data").unwrap().clone()
        })
        .collect()
}
pub(super) fn tick(s: &mut Supervisor, now: i64) {
    s.tick(now, &Cancellation::default()).unwrap();
}
pub(super) fn lines(v: &[String]) -> String {
    v.iter().map(|l| format!("{l}\n")).collect()
}

/// One record at audit time `ms` (milliseconds), in the daemon's enriched format:
/// after a group-separator byte, the names it resolved (never read by the agent).
pub(super) fn rec(kind: &str, ms: u64, serial: u32, body: &str) -> String {
    format!("type={kind} msg=audit({}.{:03}:{serial}): {body}\u{1d}UID=\"root\" AUID=\"unset\"", ms / 1000, ms % 1000)
}
pub(super) const T: u64 = 1_700_000_000_000;
pub(super) fn call(ms: u64, serial: u32, nr: u32, items: u32) -> String {
    rec("SYSCALL", ms, serial, &format!("arch=c000003e syscall={nr} success=yes exit=0 a0=1 a1=2 a2=3 a3=0 items={items} ppid=1 pid=900 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=7 comm=\"tool\" exe=\"/usr/bin/tool\" subj=unconfined key=\"exec\""))
}
pub(super) fn title(ms: u64, serial: u32) -> String {
    rec("PROCTITLE", ms, serial, &format!("proctitle={}", hex("tool\u{0}-q")))
}
/// `SYSCALL, EXECVE, CWD, PATH, PATH, PROCTITLE` (with `fcaps`: `BPRM_FCAPS` after the `SYSCALL`).
pub(super) fn command_group(ms: u64, serial: u32, fcaps: Option<&str>) -> Vec<String> {
    let mut v = vec![call(ms, serial, 59, 2)];
    if let Some(fp) = fcaps {
        v.push(rec("BPRM_FCAPS", ms, serial, &format!("fver=2 fp={fp} fi=0 fe=1 old_pp=0 old_pi=0 old_pe=0 old_pa=0 pp={fp} pi=0 pe={fp} pa=0")));
    }
    v.push(rec("EXECVE", ms, serial, "argc=2 a0=\"tool\" a1=\"-q\""));
    v.push(rec("CWD", ms, serial, "cwd=\"/\""));
    v.push(rec("PATH", ms, serial, "item=0 name=\"/usr/bin/tool\" inode=10 dev=08:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL"));
    v.push(rec("PATH", ms, serial, "item=1 name=\"/lib64/ld-linux-x86-64.so.2\" inode=11 dev=08:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL"));
    v.push(title(ms, serial));
    v
}
/// `SYSCALL, CWD, PATH, PROCTITLE` (a watched file opened).
pub(super) fn file_group(ms: u64, serial: u32) -> Vec<String> {
    vec![
        rec("SYSCALL", ms, serial, "arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=1 a2=0 a3=0 items=1 ppid=1 pid=901 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm=\"reader\" exe=\"/usr/bin/reader\" key=\"watch\""),
        rec("CWD", ms, serial, "cwd=\"/\""),
        rec("PATH", ms, serial, "item=0 name=\"/etc/example.conf\" inode=12 dev=08:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL"),
        rec("PROCTITLE", ms, serial, "proctitle=726561646572"),
    ]
}
