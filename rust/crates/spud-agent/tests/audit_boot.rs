//! An audit source learns its boot from the kernel (`boot_id = "auto"`, the default):
//! the label of its records is the kernel's boot id, read when the source starts, and
//! after a restart of the host the records of the boot before keep the old label up to
//! the first record of the new boot. The kernel files are stand-ins in a temporary
//! directory; every log is synthetic.
#![forbid(unsafe_code)]
use spud_agent::{
    state,
    supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor},
};
use spud_proto::Value;
use std::{
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const BOOT_A: &str = "0f3c8d1e-6b2a-4c55-9e7d-1a2b3c4d5e6f";
const BOOT_B: &str = "7a9b0c1d-2e3f-4a5b-8c6d-7e8f9a0b1c2d";
/// Audit time stamps (seconds) in the first boot, and after the second started.
const OLD: u64 = 1_700_000_000;
const NEW: u64 = 1_700_000_200;
/// When the second boot started (`btime`).
const SECOND_BOOT: u64 = 1_700_000_100;

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn write(p: &Path, b: &str) {
    std::fs::write(p, b).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}
fn append(p: &Path, b: &str) {
    std::fs::OpenOptions::new().append(true).open(p).unwrap().write_all(b.as_bytes()).unwrap();
}
/// The kernel's two files, as a host in boot `id` started at `btime` would show them.
struct Kernel {
    dir: tempfile::TempDir,
}
impl Kernel {
    fn new() -> Kernel {
        Kernel { dir: private() }
    }
    fn boot(&self, id: &str, btime: u64) {
        write(&self.boot_id(), &format!("{id}\n"));
        write(&self.stat(), &format!("cpu  1 2 3 4\nintr 5\nctxt 6\nbtime {btime}\nprocesses 7\n"));
    }
    fn boot_id(&self) -> PathBuf {
        self.dir.path().join("boot_id")
    }
    fn stat(&self) -> PathBuf {
        self.dir.path().join("stat")
    }
}
fn source(log: &Path, kind: Kind, boot_id: &str) -> SourceConfig {
    SourceConfig {
        argv_mode: Default::default(),
        id: "x".into(),
        kind,
        path: Some(log.into()),
        expected_uid: spud_store::fs::current_uid(),
        boot_id: boot_id.into(),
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
fn config(state: &Path, s: SourceConfig) -> Config {
    Config {
        state_dir: state.into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources: vec![s],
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
fn open(state: &Path, s: SourceConfig, kernel: &Kernel, now: i64) -> Supervisor {
    let mut sup = Supervisor::open(config(state, s), now, Default::default()).unwrap();
    sup.set_boot_files(kernel.boot_id(), kernel.stat());
    sup
}
fn tick(s: &mut Supervisor, now: i64) {
    s.tick(now, &Cancellation::default()).unwrap();
}
/// `(serial, completion, boot_id, complete)` of every audit event, in admission order.
fn events(s: &Supervisor) -> Vec<(String, String, String, bool)> {
    let mut st = s.db().prepare("SELECT body FROM spool WHERE source='audit' ORDER BY seq").unwrap();
    st.query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|b| {
            let v = spud_proto::strict::parse(&b.unwrap(), &spud_proto::strict::Limits::EVENT).unwrap();
            let d = v.get("body").unwrap().get("data").unwrap().clone();
            let text = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
            (text("serial"), text("completion"), text("boot_id"), d.get("assembly_complete") == Some(&Value::Bool(true)))
        })
        .collect()
}
fn status(s: &Supervisor) -> String {
    s.db().query_row("SELECT status FROM endpoint_sources WHERE id='x'", [], |r| r.get(0)).unwrap()
}
fn saved_boot(s: &Supervisor) -> Option<String> {
    s.db().query_row("SELECT boot FROM endpoint_audit_exec_boot WHERE source='x'", [], |r| r.get(0)).ok()
}
fn rec(kind: &str, secs: u64, ms: u64, serial: u32, body: &str) -> String {
    format!("type={kind} msg=audit({secs}.{ms:03}:{serial}): {body}\n")
}
fn call(secs: u64, ms: u64, serial: u32) -> String {
    rec("SYSCALL", secs, ms, serial, "arch=c000003e syscall=2 success=yes exit=3 a0=1 a1=0 a2=0 a3=0 items=0 ppid=1 pid=900 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=7 comm=\"tool\" exe=\"/usr/bin/tool\" key=\"watch\"")
}
fn title(secs: u64, ms: u64, serial: u32) -> String {
    rec("PROCTITLE", secs, ms, serial, "proctitle=746F6F6C")
}
fn group(secs: u64, ms: u64, serial: u32) -> String {
    call(secs, ms, serial) + &title(secs, ms, serial)
}
fn daemon_start(secs: u64, serial: u32) -> String {
    rec("DAEMON_START", secs, 0, serial, "op=start ver=3.1 format=enriched kernel=6.1.0 auid=4294967295 pid=500 uid=0 ses=4294967295 res=success")
}
fn e(serial: &str, completion: &str, boot: &str, complete: bool) -> (String, String, String, bool) {
    (serial.into(), completion.into(), boot.into(), complete)
}

/// No `boot_id` (or "auto"): the kernel's boot id, saved with the state.
#[test]
fn the_label_is_the_kernels_boot_id() {
    for configured in ["", "auto"] {
        let (state, input, kernel) = (private(), private(), Kernel::new());
        kernel.boot(BOOT_A, OLD - 100);
        let log = input.path().join("audit.log");
        write(&log, &group(OLD, 0, 1));
        let mut s = open(state.path(), source(&log, Kind::AuditExec, configured), &kernel, 1000);
        tick(&mut s, 1000);
        assert_eq!(events(&s), [e("1", "proctitle", BOOT_A, true)]);
        assert_eq!(saved_boot(&s).as_deref(), Some(BOOT_A));
        // A restart in the same boot changes nothing.
        drop(s);
        append(&log, &group(OLD, 5, 2));
        let mut s = open(state.path(), source(&log, Kind::AuditExec, configured), &kernel, 5000);
        tick(&mut s, 5000);
        assert_eq!(events(&s)[1], e("2", "proctitle", BOOT_A, true));
        assert_eq!(state::counter(s.db(), "audit_exec_boot_changes").unwrap(), 0);
    }
}

/// After a restart of the host: the old boot's last records (read after the agent
/// stopped) keep the old label, a group left open by the old boot closes as
/// `boot_ended` under it and takes nothing of the new boot (whose serials start again),
/// and the new boot's records have the new label, from the first of them on: the
/// audit daemon's start record, or else the first record stamped after the boot.
#[test]
fn a_reboot_changes_the_label_at_the_first_record_of_the_new_boot() {
    for with_daemon_start in [false, true] {
        let (state, input, kernel) = (private(), private(), Kernel::new());
        kernel.boot(BOOT_A, OLD - 100);
        let log = input.path().join("audit.log");
        // Group 100 is still open when the agent stops.
        write(&log, &(group(OLD, 0, 1) + &call(OLD, 1, 100)));
        let mut s = open(state.path(), source(&log, Kind::AuditExec, ""), &kernel, 1000);
        tick(&mut s, 1000);
        assert_eq!(events(&s), [e("1", "proctitle", BOOT_A, true)]);
        drop(s);
        // The old boot writes one more group, then the host restarts. The new boot's
        // clock may start behind (a host with no clock of its own): with the daemon's
        // start record, its first records are stamped before the boot time.
        append(&log, &group(OLD, 2, 101));
        kernel.boot(BOOT_B, SECOND_BOOT);
        let first = if with_daemon_start {
            append(&log, &daemon_start(OLD + 50, 5000));
            OLD + 60
        } else {
            NEW
        };
        append(&log, &group(first, 0, 100));
        let mut s = open(state.path(), source(&log, Kind::AuditExec, ""), &kernel, 100_000);
        tick(&mut s, 100_000);
        let mut want = vec![
            e("1", "proctitle", BOOT_A, true),
            e("101", "proctitle", BOOT_A, true),
            e("100", "boot_ended", BOOT_A, false),
        ];
        if with_daemon_start {
            want.push(e("5000", "single", BOOT_B, true));
        }
        want.push(e("100", "proctitle", BOOT_B, true));
        assert_eq!(events(&s), want, "daemon start: {with_daemon_start}");
        assert_eq!(saved_boot(&s).as_deref(), Some(BOOT_B));
        assert_eq!(state::counter(s.db(), "audit_exec_boot_changes").unwrap(), 1);
        assert_eq!(state::counter(s.db(), "audit_exec_closed_boot_ended").unwrap(), 1);
        // Nothing is read again or lost after a further restart in the new boot.
        drop(s);
        append(&log, &group(NEW, 10, 102));
        let mut s = open(state.path(), source(&log, Kind::AuditExec, ""), &kernel, 110_000);
        tick(&mut s, 110_000);
        let all = events(&s);
        assert_eq!(all.len(), want.len() + 1);
        assert_eq!(all.last(), Some(&e("102", "proctitle", BOOT_B, true)));
    }
}

/// A fixed label is used as it is, whatever the kernel says, exactly as before.
#[test]
fn a_fixed_label_stays_across_a_reboot() {
    let (state, input, kernel) = (private(), private(), Kernel::new());
    kernel.boot(BOOT_A, OLD - 100);
    let log = input.path().join("audit.log");
    write(&log, &group(OLD, 0, 1));
    let mut s = open(state.path(), source(&log, Kind::AuditExec, "boot0"), &kernel, 1000);
    tick(&mut s, 1000);
    drop(s);
    kernel.boot(BOOT_B, SECOND_BOOT);
    append(&log, &group(NEW, 0, 1));
    let mut s = open(state.path(), source(&log, Kind::AuditExec, "boot0"), &kernel, 100_000);
    tick(&mut s, 100_000);
    assert_eq!(events(&s), [e("1", "proctitle", "boot0", true), e("1", "proctitle", "boot0", true)]);
    assert_eq!(saved_boot(&s), None, "a fixed label saves no boot");
}

/// A source that cannot read the kernel's boot id or boot time fails as that one
/// source, with a code saying which, and starts once it can.
#[test]
fn an_unreadable_boot_fails_the_source_with_its_own_code() {
    let (state, input, kernel) = (private(), private(), Kernel::new());
    let log = input.path().join("audit.log");
    write(&log, &group(OLD, 0, 1));
    let mut s = open(state.path(), source(&log, Kind::AuditExec, ""), &kernel, 1000);
    tick(&mut s, 1000);
    assert_eq!(status(&s), "source_boot_id_unreadable");
    write(&kernel.boot_id(), "not a boot id\n");
    tick(&mut s, 5000);
    assert_eq!(status(&s), "source_boot_id_unreadable");
    write(&kernel.boot_id(), &format!("{BOOT_A}\n"));
    tick(&mut s, 20_000);
    assert_eq!(status(&s), "source_boot_time_unreadable");
    kernel.boot(BOOT_A, OLD - 100);
    tick(&mut s, 100_000);
    assert_eq!(status(&s), "ok");
    assert_eq!(events(&s), [e("1", "proctitle", BOOT_A, true)]);
}

/// The grouped `audit` kind takes the kernel's boot id too; after a reboot its serial
/// mark starts again, so the new boot's low serials are groups, not late components.
#[test]
fn the_grouped_audit_kind_follows_the_boot_too() {
    let (state, input, kernel) = (private(), private(), Kernel::new());
    kernel.boot(BOOT_A, OLD - 100);
    let log = input.path().join("audit.log");
    let eoe = |secs, serial| rec("EOE", secs, 0, serial, "");
    write(&log, &(call(OLD, 0, 7) + &eoe(OLD, 7)));
    let mut s = open(state.path(), source(&log, Kind::Audit, ""), &kernel, 1000);
    tick(&mut s, 1000);
    drop(s);
    kernel.boot(BOOT_B, SECOND_BOOT);
    append(&log, &(call(NEW, 0, 3) + &eoe(NEW, 3)));
    let mut s = open(state.path(), source(&log, Kind::Audit, ""), &kernel, 100_000);
    tick(&mut s, 100_000);
    assert_eq!(events(&s), [e("7", "eoe", BOOT_A, true), e("3", "eoe", BOOT_B, true)]);
    assert_eq!(state::counter(s.db(), "audit_boot_changes").unwrap(), 1);
}
