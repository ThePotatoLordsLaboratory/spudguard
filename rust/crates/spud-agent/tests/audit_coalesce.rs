//! `coalesce_seconds` on an `audit_exec` source: the first record group of each
//! identity in a window is sent in full (byte for byte the record sent without
//! the option), repeats of the countable sets are counted, one summary per
//! identity with repeats is sent when the window ends or at a clean stop, and
//! after a stop between any two steps every group read is still accounted for.
//! Failures, account changes and unknown record types are never counted.
//! Synthetic logs only (documentation addresses, made-up accounts), written the
//! way the audit daemon writes them: no `EOE`, `PROCTITLE` last (one test keeps
//! a feed with `EOE`).
#![forbid(unsafe_code)]
use spud_agent::{
    audit_coalesce,
    audit_exec::AuditExecConsumer,
    event::{AgentEvent, MemorySink, SinkError},
    state,
    supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor},
    tail::{self, TailSource},
    Admission, EventSink,
};
use spud_proto::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
};

const BOOT: &str = "boot1";
const T0: i64 = 1_800_000_000_000;

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn log_file(dir: &Path) -> std::path::PathBuf {
    let p = dir.join("audit.log");
    std::fs::write(&p, b"").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p
}
fn append(p: &Path, s: &str) {
    std::fs::OpenOptions::new().append(true).open(p).unwrap().write_all(s.as_bytes()).unwrap();
}

/// What may differ between two commands.
#[derive(Clone)]
struct Cmd {
    exe: String,
    uid: u32,
    auid: u32,
    ses: u32,
    tty: &'static str,
    key: &'static str,
    success: bool,
    exit: i32,
    cwd: &'static str,
    arg: &'static str,
    pid: u32,
}
fn cmd(exe: &str) -> Cmd {
    Cmd {
        exe: exe.into(),
        uid: 0,
        auid: 4294967295,
        ses: 4294967295,
        tty: "(none)",
        key: "exec",
        success: true,
        exit: 0,
        cwd: "/",
        arg: "-q",
        pid: 4000,
    }
}
/// The records of one complete exec group (serial `n`, audit time `secs`), as
/// the audit daemon writes them: `PROCTITLE` last, no `EOE`.
fn exec_lines(n: u64, secs: u64, c: &Cmd) -> String {
    let t = format!("{secs}.{:03}:{n}", n % 1000);
    let comm = c.exe.rsplit('/').next().unwrap();
    let ok = if c.success { "yes" } else { "no" };
    format!(
        "type=SYSCALL msg=audit({t}): arch=c000003e syscall=59 success={ok} exit={} a0=1 a1=2 a2=3 a3=0 items=1 ppid=1 pid={} auid={} uid={} gid=0 euid={} suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty={} ses={} comm=\"{comm}\" exe=\"{}\" key=\"{}\"\n\
         type=EXECVE msg=audit({t}): argc=2 a0=\"{comm}\" a1=\"{}\"\n\
         type=CWD msg=audit({t}): cwd=\"{}\"\n\
         type=PATH msg=audit({t}): item=0 name=\"{}\" inode=1001 dev=08:01 mode=0100755 ouid=0 ogid=0 nametype=NORMAL\n\
         type=PROCTITLE msg=audit({t}): proctitle=7800\n",
        c.exit, c.pid, c.auid, c.uid, c.uid, c.tty, c.ses, c.exe, c.key, c.arg, c.cwd, c.exe
    )
}
/// The same group as the kernel's own stream carries it: with an `EOE` after `PROCTITLE`.
fn exec_lines_eoe(n: u64, secs: u64, c: &Cmd) -> String {
    let t = format!("{secs}.{:03}:{n}", n % 1000);
    format!("{}type=EOE msg=audit({t}): \n", exec_lines(n, secs, c))
}

/// What may differ between two failed execs.
#[derive(Clone)]
struct Miss {
    caller: &'static str,
    tried: String,
    uid: u32,
    auid: u32,
    ses: u32,
    exit: i32,
    pid: u32,
}
fn miss(tried: &str) -> Miss {
    Miss { caller: "/usr/bin/env", tried: tried.into(), uid: 0, auid: 4294967295, ses: 4294967295, exit: -2, pid: 5000 }
}
/// A failed exec (serial `n`): no EXECVE record, as the kernel writes it.
fn miss_lines(n: u64, m: &Miss) -> String {
    let t = format!("1800000000.{:03}:{n}", n % 1000);
    let comm = m.caller.rsplit('/').next().unwrap();
    format!(
        "type=SYSCALL msg=audit({t}): arch=c000003e syscall=59 success=no exit={} a0=1 a1=2 a2=3 a3=0 items=1 ppid=1 pid={} auid={} uid={} gid=0 euid={} suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses={} comm=\"{comm}\" exe=\"{}\" key=\"exec\"\n\
         type=CWD msg=audit({t}): cwd=\"/\"\n\
         type=PATH msg=audit({t}): item=0 name=\"{}\" nametype=UNKNOWN cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0\n\
         type=PROCTITLE msg=audit({t}): proctitle=656E76006A6F62\n",
        m.exit, m.pid + n as u32, m.auid, m.uid, m.uid, m.ses, m.caller, m.tried
    )
}
/// One sudo command record (serial `n`), written alone; `tail` ends its message.
fn sudo(n: u64, command: &str, tail: &str) -> String {
    let cmd: String = command.bytes().map(|b| format!("{b:02X}")).collect();
    format!("type=USER_CMD msg=audit(1800000000.{:03}:{n}): pid={} uid=0 auid=4294967295 ses=4294967295 msg='cwd=\"/\" cmd={cmd} exe=\"/usr/bin/sudo\" terminal=? {tail}'\n", n % 1000, 6000 + n)
}

/// One session accounting record (serial `n`) from sshd.
fn login(n: u64, kind: &str, acct: &str, addr: &str, res: &str, ses: u32) -> String {
    login_on(n, kind, acct, addr, res, ses, "ssh")
}
fn login_on(n: u64, kind: &str, acct: &str, addr: &str, res: &str, ses: u32, terminal: &str) -> String {
    let auid = if ses == 4294967295 { 4294967295u32 } else { 1001 };
    format!("type={kind} msg=audit(1800000000.{:03}:{n}): pid={} uid=0 auid={auid} ses={ses} msg='op=PAM:session acct=\"{acct}\" exe=\"/usr/sbin/sshd\" hostname={addr} addr={addr} terminal={terminal} res={res}'\n", n % 1000, 3000 + n)
}

/// One collection through the real tail machinery; repeated while the source has more.
fn collect(db: &mut spud_store::Db, p: &Path, sink: &mut dyn EventSink, seconds: u32, now: i64) -> String {
    let src = TailSource::new("exec", p, spud_store::fs::current_uid()).unwrap();
    for _ in 0..64 {
        let mut c = AuditExecConsumer::load(db, "exec", BOOT).unwrap().with_coalesce(db, seconds, now).unwrap();
        let r = tail::poll_bounded(db, &src, &mut c, sink, now, 128, 1 << 20).unwrap();
        if r.status != "ok" || !r.more {
            return r.status;
        }
    }
    "ok".into()
}

fn data(e: &AgentEvent) -> Value {
    e.to_value().unwrap().get("data").unwrap().clone()
}
fn is_summary(e: &AgentEvent) -> bool {
    data(e).get("record").and_then(Value::as_str) == Some("coalesced_summary")
}
fn exe_of(e: &AgentEvent) -> String {
    let d = data(e);
    let d = if is_summary(e) { d.get("identity").unwrap().clone() } else { d };
    d.get("executable").and_then(|x| x.get("path")).and_then(Value::as_str).unwrap_or("?").to_owned()
}
/// Commands represented per program: full events plus summary counts.
fn accounted(events: &[AgentEvent]) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for e in events {
        let n = if is_summary(e) { data(e).get("repeat_count").and_then(Value::as_u64).unwrap() } else { 1 };
        *out.entry(exe_of(e)).or_default() += n;
    }
    out
}

#[test]
fn off_by_default_every_command_is_sent_and_nothing_new_is_stored() {
    let dir = private();
    let p = log_file(dir.path());
    let mut db = state::open_state(dir.path(), 1).unwrap();
    let mut sink = MemorySink::with_capacity(1000);
    for n in 0..10 {
        append(&p, &exec_lines(100 + n, 1_800_000_000, &cmd("/usr/bin/true")));
    }
    assert_eq!(collect(&mut db, &p, &mut sink, 0, T0), "ok");
    assert_eq!(sink.events.len(), 10);
    assert!(!audit_coalesce::present(&db).unwrap(), "no table when the option is off");
    let parsed: SourceConfig = toml::from_str("id='a'\nkind='audit_exec'\npath='/var/log/audit/audit.log'\nboot_id='b'\n").unwrap();
    assert_eq!(parsed.coalesce_seconds, 0);
}

#[test]
fn the_first_is_sent_in_full_unchanged_repeats_are_counted_and_summarized_at_window_end() {
    let (off_dir, on_dir) = (private(), private());
    let mut runs = Vec::new();
    for (dir, seconds) in [(&off_dir, 0), (&on_dir, 60)] {
        let p = log_file(dir.path());
        let mut db = state::open_state(dir.path(), 1).unwrap();
        let mut sink = MemorySink::with_capacity(1000);
        for n in 0..10 {
            let c = Cmd { pid: 4000 + n as u32, ..cmd("/usr/bin/true") };
            append(&p, &exec_lines(100 + n, 1_800_000_000 + n, &c));
        }
        collect(&mut db, &p, &mut sink, seconds, T0);
        runs.push((p, db, sink));
    }
    let off = runs[0].2.events.clone();
    let (p, db, sink) = &mut runs[1];
    assert_eq!(sink.events.len(), 1, "one full event, nine counted");
    assert_eq!(sink.events[0].encoded(), off[0].encoded(), "the full event is exactly the record sent without the option");
    // Still inside the window: nothing more.
    collect(db, p, sink, 60, T0 + 59_000);
    assert_eq!(sink.events.len(), 1);
    collect(db, p, sink, 60, T0 + 60_000);
    assert_eq!(sink.events.len(), 2);
    let s = &sink.events[1];
    assert!(is_summary(s));
    assert_eq!(s.route(), spud_agent::Route::RetainOnly);
    let d = data(s);
    assert_eq!(d.get("repeat_count").and_then(Value::as_u64), Some(9));
    assert_eq!(d.get("repeats_event_id").and_then(Value::as_str), Some(off[0].id().as_str()));
    assert_eq!(d.get("first_ms").and_then(Value::as_i64), Some(1_800_000_001_101));
    assert_eq!(d.get("last_ms").and_then(Value::as_i64), Some(1_800_000_009_109));
    assert_eq!((d.get("window_start_ms").and_then(Value::as_i64), d.get("window_end_ms").and_then(Value::as_i64)), (Some(T0), Some(T0 + 60_000)));
    assert_eq!(d.get("closed_by").and_then(Value::as_str), Some("window_end"));
    assert_eq!(d.get("identity_truncated"), Some(&Value::Bool(false)));
    let ident = d.get("identity").unwrap();
    assert!(ident.get("serial").is_none() && ident.get("process").unwrap().get("pid").is_none());
    assert_eq!(ident.get("process").unwrap().get("uid").and_then(Value::as_u64), Some(0));
    assert_eq!(accounted(&sink.events).get("/usr/bin/true"), Some(&10));
    // A new window: the next command is sent in full again.
    append(p, &exec_lines(200, 1_800_000_100, &cmd("/usr/bin/true")));
    collect(db, p, sink, 60, T0 + 61_000);
    assert_eq!(sink.events.len(), 3);
    assert!(!is_summary(&sink.events[2]));
}

#[test]
fn anything_a_rule_could_tell_apart_is_a_new_identity() {
    let dir = private();
    let p = log_file(dir.path());
    let mut db = state::open_state(dir.path(), 1).unwrap();
    let mut sink = MemorySink::with_capacity(1000);
    let base = cmd("/usr/bin/id");
    let variants = vec![
        base.clone(),
        Cmd { exe: "/usr/local/bin/id".into(), ..base.clone() },
        Cmd { uid: 1000, ..base.clone() },
        Cmd { auid: 1000, ..base.clone() },
        Cmd { ses: 7, ..base.clone() },
        Cmd { tty: "pts0", ..base.clone() },
        Cmd { key: "other", ..base.clone() },
        Cmd { success: false, exit: -13, ..base.clone() },
        Cmd { cwd: "/tmp", ..base.clone() },
        Cmd { arg: "-u", ..base.clone() },
    ];
    let mut n = 100;
    for v in &variants {
        append(&p, &exec_lines(n, 1_800_000_000, v));
        n += 1;
    }
    // Process ids and serial numbers alone do not make a new identity.
    for pid in [5000, 5001, 5002] {
        append(&p, &exec_lines(n, 1_800_000_000, &Cmd { pid, ..base.clone() }));
        n += 1;
    }
    collect(&mut db, &p, &mut sink, 300, T0);
    assert_eq!(sink.events.len(), variants.len(), "each variant in full; the pid-only repeats counted");
}

#[test]
fn what_is_never_counted_is_sent_exactly_as_without_the_option() {
    let twice = |n: u64, f: &dyn Fn(u64) -> String| format!("{}{}", f(n), f(n + 1));
    let t = |n: u64| format!("1800000000.{:03}:{n}", n % 1000);
    let mut log = String::new();
    // Account changes and logins.
    log += &twice(100, &|n| format!("type=USER_LOGIN msg=audit({}): pid=1 uid=0 auid=0 ses=1 msg='op=login acct=\"root\" exe=\"/usr/sbin/sshd\" hostname=? addr=192.0.2.1 terminal=ssh res=success'\n", t(n)));
    log += &twice(110, &|n| format!("type=ADD_USER msg=audit({}): pid=1 uid=0 auid=0 ses=1 msg='op=adding user acct=\"user1\" exe=\"/usr/sbin/useradd\" res=success'\n", t(n)));
    // The kernel's login record with the call that set the login id, failed: by the
    // LOGIN record (res=0), and by the call.
    log += &twice(112, &|n| format!("type=LOGIN msg=audit({0}): pid=9 uid=0 old-auid=4294967295 auid=1001 tty=(none) old-ses=4294967295 ses=5 res=0\ntype=SYSCALL msg=audit({0}): arch=c000003e syscall=1 success=yes exit=4 items=0 pid=9 auid=1001 uid=0 comm=\"sshd\" exe=\"/usr/sbin/sshd\" key=(null)\ntype=PROCTITLE msg=audit({0}): proctitle=73736864\n", t(n)));
    log += &twice(116, &|n| format!("type=LOGIN msg=audit({0}): pid=9 uid=0 old-auid=4294967295 auid=1001 tty=(none) old-ses=4294967295 ses=5 res=1\ntype=SYSCALL msg=audit({0}): arch=c000003e syscall=1 success=no exit=-1 items=0 pid=9 auid=1001 uid=0 comm=\"sshd\" exe=\"/usr/sbin/sshd\" key=(null)\ntype=PROCTITLE msg=audit({0}): proctitle=73736864\n", t(n)));
    // A program that could not be run: permission denied, operation not permitted.
    for (i, exit) in [-13, -1].into_iter().enumerate() {
        log += &twice(260 + 2 * i as u64, &|n| miss_lines(n, &Miss { exit, ..miss("/usr/local/bin/job") }));
    }
    // A sudo command that failed, and one whose record has a member the parser does not read.
    log += &twice(270, &|n| sudo(n, "/usr/bin/job --run", "res=failed"));
    log += &twice(272, &|n| sudo(n, "/usr/bin/job --run", "runas=\"user2\" res=success"));
    // An interface entering capture-all mode.
    log += &twice(120, &|n| format!("type=ANOM_PROMISCUOUS msg=audit({0}): dev=eth0 prom=256 old_prom=0 auid=0 uid=0 gid=0 ses=1\ntype=SYSCALL msg=audit({0}): arch=c000003e syscall=54 success=yes exit=0 items=0 pid=9 auid=0 uid=0 comm=\"tcpdump\" exe=\"/usr/bin/tcpdump\" key=(null)\ntype=PROCTITLE msg=audit({0}): proctitle=74637064756D70\n", t(n)));
    // A system call that failed.
    log += &twice(140, &|n| format!("type=SYSCALL msg=audit({0}): arch=c000003e syscall=257 success=no exit=-13 items=1 pid=9 auid=0 uid=0 comm=\"cat\" exe=\"/usr/bin/cat\" key=\"watch\"\ntype=PATH msg=audit({0}): item=0 name=\"/etc/shadow\" nametype=NORMAL\ntype=PROCTITLE msg=audit({0}): proctitle=636174\n", t(n)));
    // A command that failed.
    log += &twice(170, &|n| exec_lines(n, 1_800_000_000, &Cmd { success: false, exit: -13, ..cmd("/usr/bin/su") }));
    // A command whose PATH record is missing (items=1, none written).
    log += &twice(174, &|n| exec_lines(n, 1_800_000_000, &cmd("/usr/bin/df")).lines().filter(|l| !l.starts_with("type=PATH")).map(|l| format!("{l}\n")).collect());
    // Failed session accounting, and session accounting with no result.
    log += &twice(180, &|n| login(n, "USER_ACCT", "user1", "192.0.2.1", "failed", 4294967295));
    log += &twice(182, &|n| login(n, "CRED_ACQ", "user1", "192.0.2.1", "failed", 4294967295));
    log += &twice(184, &|n| login(n, "USER_START", "user1", "192.0.2.1", "success", 5).replace(" res=success", ""));
    // Account and group changes, and a unit that failed.
    for (i, kind) in ["USER_MGMT", "USER_CHAUTHTOK", "ADD_GROUP", "DEL_USER", "GRP_MGMT", "CHUSER_ID"].iter().enumerate() {
        log += &twice(190 + 2 * i as u64, &|n| format!("type={kind} msg=audit({}): pid=1 uid=0 auid=0 ses=1 msg='op=changing acct=\"user1\" exe=\"/usr/sbin/usermod\" res=success'\n", t(n)));
    }
    log += &twice(210, &|n| format!("type=SERVICE_START msg=audit({}): pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit=example comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" hostname=? addr=? terminal=? res=failed'\n", t(n)));
    // A record type the code does not know, inside a system call group.
    log += &twice(220, &|n| format!("type=SPUD_UNHEARD_OF msg=audit({0}): x=1\ntype=SYSCALL msg=audit({0}): arch=c000003e syscall=1 success=yes exit=0 pid=9 auid=0 uid=0 comm=\"w\" exe=\"/usr/bin/w\" key=(null)\ntype=PROCTITLE msg=audit({0}): proctitle=77\n", t(n)));
    // A group with a record type no set lists (a socket address).
    log += &twice(230, &|n| format!("type=SYSCALL msg=audit({0}): arch=c000003e syscall=42 success=yes exit=0 pid=9 auid=0 uid=0 comm=\"nc\" exe=\"/usr/bin/nc\" key=\"net\"\ntype=SOCKADDR msg=audit({0}): saddr=02000050C0000201\ntype=PROCTITLE msg=audit({0}): proctitle=6E63\n", t(n)));
    // A file that begins in the middle of a group: an orphan PROCTITLE.
    log += &twice(240, &|n| format!("type=CWD msg=audit({0}): cwd=\"/\"\ntype=PROCTITLE msg=audit({0}): proctitle=6E63\n", t(n)));
    // An exec without its argument record (never a complete chain).
    log += &twice(150, &|n| exec_lines(n, 1_800_000_000, &cmd("/usr/bin/env")).lines().filter(|l| !l.starts_with("type=EXECVE")).map(|l| format!("{l}\n")).collect());
    // Two incomplete groups, closed by their timeout.
    let open = |n: u64| exec_lines(n, 1_800_000_000, &cmd("/usr/bin/sleep")).lines().take(2).map(|l| format!("{l}\n")).collect::<String>();
    let mut runs = Vec::new();
    for seconds in [0, 300] {
        let dir = private();
        let p = log_file(dir.path());
        let mut db = state::open_state(dir.path(), 1).unwrap();
        let mut sink = MemorySink::with_capacity(1000);
        append(&p, &log);
        collect(&mut db, &p, &mut sink, seconds, T0);
        append(&p, &format!("{}{}", open(160), open(161)));
        collect(&mut db, &p, &mut sink, seconds, T0 + 1000);
        collect(&mut db, &p, &mut sink, seconds, T0 + 5000);
        collect(&mut db, &p, &mut sink, seconds, T0 + 400_000);
        runs.push(sink.events.iter().map(|e| e.encoded().to_vec()).collect::<Vec<_>>());
    }
    assert!(runs[0].len() >= 40, "{}", runs[0].len());
    assert_eq!(runs[0], runs[1], "with the option on, every one of these is sent exactly as without it");
}

#[test]
fn the_table_is_bounded_and_overflow_is_sent_in_full_and_counted() {
    let dir = private();
    let p = log_file(dir.path());
    let mut db = state::open_state(dir.path(), 1).unwrap();
    let mut sink = MemorySink::with_capacity(10_000);
    let mut log = String::new();
    let max = audit_coalesce::MAX_IDENTITIES as u64;
    let n = max + 88;
    for i in 0..n {
        log += &exec_lines(10_000 + i, 1_800_000_000, &cmd(&format!("/opt/example/bin/tool{i}")));
    }
    // A repeat of a tracked identity and of an untracked one.
    log += &exec_lines(50_000, 1_800_000_000, &cmd("/opt/example/bin/tool0"));
    log += &exec_lines(50_001, 1_800_000_000, &cmd(&format!("/opt/example/bin/tool{}", n - 1)));
    append(&p, &log);
    for k in 0..200 {
        collect(&mut db, &p, &mut sink, 300, T0 + k * 10);
    }
    assert_eq!(sink.events.len() as u64, n + 1, "every identity in full, the untracked repeat in full, the tracked one counted");
    let tracked: i64 = db.query_row("SELECT count(*) FROM endpoint_audit_coalesce", [], |r| r.get(0)).unwrap();
    assert_eq!(tracked, max as i64);
    let rows = audit_coalesce::health_rows(&db).unwrap();
    assert_eq!(rows, vec![("exec".to_owned(), max as i64, 89, 0, 1)]);
}

#[test]
fn detect_marks_full_events_eligible_but_never_a_summary() {
    let state_dir = private();
    let input = private();
    let p = log_file(input.path());
    let source = SourceConfig {
        argv_mode: Default::default(),
        id: "exec".into(),
        kind: Kind::AuditExec,
        path: Some(p.clone()),
        expected_uid: spud_store::fs::current_uid(),
        boot_id: BOOT.into(),
        root: None,
        root_id: String::new(),
        interval_ms: 1000,
        message_text: Vec::new(),
        line_text: false,
        detect: true,
        extra_roots: Vec::new(),
        from_start: false,
        coalesce_seconds: 60,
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
    };
    let config = Config {
        state_dir: state_dir.path().into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources: vec![source],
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
    spud_agent::collectors::check(&config).unwrap();
    let mut s = spud_agent::collectors::open_supervisor(config, T0).unwrap();
    for n in 0..5 {
        append(&p, &exec_lines(100 + n, 1_800_000_000, &cmd("/usr/bin/true")));
    }
    s.tick(T0, &Cancellation::default()).unwrap();
    s.tick(T0 + 70_000, &Cancellation::default()).unwrap();
    let mut st = s.db().prepare("SELECT body FROM spool WHERE source='audit' ORDER BY rowid").unwrap();
    let routes: Vec<(String, bool)> = st
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|b| {
            let v = spud_proto::strict::parse(&b.unwrap(), &spud_proto::strict::Limits::EVENT).unwrap();
            let body = v.get("body").unwrap();
            let summary = body.get("data").unwrap().get("record").is_some();
            (body.get("route").and_then(Value::as_str).unwrap().to_owned(), summary)
        })
        .collect();
    assert_eq!(routes, vec![("alert".into(), false), ("retain_only".into(), true)]);
    // The rich health record names the source's figures: no identity tracked now,
    // none untracked, one summary, four repeats.
    let mut rich = MemorySink::with_capacity(4);
    spud_agent::health::runtime_report(s.db(), &mut rich, T0 + 80_000, true, &"03".repeat(32)).unwrap();
    let text = String::from_utf8_lossy(rich.events[0].encoded()).into_owned();
    assert!(text.contains(r#""audit_coalesce":[["exec",0,0,1,4]]"#), "{text}");
}

#[test]
fn coalesce_seconds_is_an_audit_exec_option_within_bounds() {
    let state = private();
    let input = private();
    let p = log_file(input.path());
    let base = |kind: Kind, seconds: u32| SourceConfig {
        argv_mode: Default::default(),
        id: "a".into(),
        kind: kind.clone(),
        path: Some(p.clone()),
        expected_uid: spud_store::fs::current_uid(),
        boot_id: if matches!(kind, Kind::AuditExec | Kind::Audit) { BOOT.into() } else { String::new() },
        root: None,
        root_id: String::new(),
        interval_ms: 1000,
        message_text: Vec::new(),
        line_text: false,
        detect: false,
        extra_roots: Vec::new(),
        from_start: false,
        coalesce_seconds: seconds,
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
    };
    let c = |s: SourceConfig| Config {
        state_dir: state.path().into(),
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
    };
    for ok in [0, 60, 300, 3600] {
        assert!(c(base(Kind::AuditExec, ok)).validate().is_ok(), "{ok}");
    }
    for bad in [1, 59, 3601] {
        assert!(c(base(Kind::AuditExec, bad)).validate().is_err(), "{bad}");
    }
    assert!(c(base(Kind::Tail, 60)).validate().is_err());
    assert!(c(base(Kind::Audit, 60)).validate().is_err());
}

// ------------------------------------------------------------------ stops at every step

/// Where the next admission stops (a crash in the middle of a collection).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stop {
    /// Before the events reach the spool.
    BeforeAdmission,
    /// After the spool committed them, before the cursor and the table commit.
    AfterAdmission,
}
struct Crashy {
    inner: MemorySink,
    stop: Option<Stop>,
}
impl EventSink for Crashy {
    fn admit(&mut self, batch: &[AgentEvent]) -> Result<Admission, SinkError> {
        match self.stop.take() {
            Some(Stop::BeforeAdmission) => Err(SinkError::Unavailable),
            Some(Stop::AfterAdmission) => {
                self.inner.admit(batch)?;
                Err(SinkError::Unavailable)
            }
            None => self.inner.admit(batch),
        }
    }
}

/// A scenario: collections at these times, each after appending its lines. It has
/// windows ending (60 s), repeats inside and across collections, several identities,
/// and a record group left open at the end of a collection (so the cursor is held
/// behind groups already decided) that completes in the next.
fn scenario() -> Vec<(i64, String)> {
    // `a` runs in three sessions: one identity, the sessions listed in its summaries.
    let a = |ses: u32| Cmd { auid: 1000, ses, ..cmd("/usr/bin/a") };
    let b = cmd("/usr/bin/b");
    let c = cmd("/usr/bin/c");
    let mut n = 100u64;
    // Audit times close together (milliseconds apart), as on a real host: the held
    // group stays open until its last record comes.
    let mut next = |c: &Cmd| {
        n += 1;
        exec_lines(n, 1_800_000_000, c)
    };
    let open_head = "type=SYSCALL msg=audit(1800000000.500:90): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 a2=3 a3=0 items=1 ppid=1 pid=7 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=1 comm=\"held\" exe=\"/usr/bin/held\" key=\"exec\"\ntype=EXECVE msg=audit(1800000000.500:90): argc=1 a0=\"held\"\n".to_owned();
    let open_tail = "type=CWD msg=audit(1800000000.500:90): cwd=\"/\"\ntype=PATH msg=audit(1800000000.500:90): item=0 name=\"/usr/bin/held\" inode=9 dev=08:01 mode=0100755 ouid=0 ogid=0 nametype=NORMAL\ntype=PROCTITLE msg=audit(1800000000.500:90): proctitle=68656C64\n".to_owned();
    vec![
        (T0, [next(&a(21)), next(&a(22)), next(&b)].concat()),
        (T0 + 1000, [open_head, next(&a(23)), next(&b), next(&c)].concat()),
        (T0 + 2000, [open_tail, next(&a(21)), next(&c)].concat()),
        (T0 + 30_000, [next(&a(24)), next(&b)].concat()),
        (T0 + 60_000, [next(&a(22)), next(&a(25))].concat()),
        (T0 + 61_000, [next(&b), next(&c), next(&c)].concat()),
        (T0 + 121_000, next(&a(26))),
        (T0 + 122_000, String::new()),
    ]
}
/// The sessions `/usr/bin/a` was written under.
fn written_sessions() -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for (_, lines) in scenario() {
        for l in lines.lines().filter(|l| l.starts_with("type=SYSCALL") && l.contains("exe=\"/usr/bin/a\"")) {
            out.insert(l.split(" ses=").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap());
        }
    }
    out
}
/// The sessions of `/usr/bin/a` that the events show: a full event's own and a summary's list.
fn shown_sessions(events: &[AgentEvent]) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for e in events.iter().filter(|e| exe_of(e) == "/usr/bin/a") {
        let d = data(e);
        if is_summary(e) {
            assert_eq!(d.get("identity").unwrap().get("process").unwrap().get("ses").and_then(Value::as_str), Some("set"));
            let Some(Value::Array(list)) = d.get("session_list") else { panic!("no session list") };
            assert_eq!(d.get("sessions").and_then(Value::as_u64), Some(list.len() as u64));
            assert_eq!(d.get("sessions_exact"), Some(&Value::Bool(true)));
            out.extend(list.iter().map(|v| v.as_u64().unwrap()));
        } else {
            out.insert(d.get("process").unwrap().get("ses").and_then(Value::as_u64).unwrap());
        }
    }
    out
}
fn written() -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for (_, lines) in scenario() {
        for l in lines.lines().filter(|l| l.starts_with("type=SYSCALL")) {
            let exe = l.split("exe=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
            *out.entry(exe).or_default() += 1;
        }
    }
    out
}
/// Run the scenario, stopping once at step `at` (if given), then end with a clean stop.
/// `later` repeats the stopped collection that much later instead of at the same time.
fn run(at: Option<(usize, Stop)>, later: i64) -> (BTreeMap<String, u64>, usize, BTreeSet<u64>) {
    let dir = private();
    let p = log_file(dir.path());
    let mut sink = Crashy { inner: MemorySink::with_capacity(10_000), stop: None };
    let mut shift = 0;
    for (i, (now, lines)) in scenario().into_iter().enumerate() {
        append(&p, &lines);
        let mut db = state::open_state(dir.path(), 1).unwrap();
        if let Some((k, stop)) = at
            && k == i
        {
            sink.stop = Some(stop);
            // A collection with nothing to admit has no step to stop between.
            collect(&mut db, &p, &mut sink, 60, now + shift);
            sink.stop = None;
            // The process ends here; the next start opens the state again.
            drop(db);
            db = state::open_state(dir.path(), 1).unwrap();
            shift += later;
        }
        assert_eq!(collect(&mut db, &p, &mut sink, 60, now + shift), "ok");
        if i == 1 && at.is_none() {
            // The open group holds the cursor behind groups already sent or counted.
            let open: i64 = db.query_row("SELECT count(*) FROM endpoint_audit_exec", [], |r| r.get(0)).unwrap();
            assert_eq!(open, 1);
        }
        if i == 2 && at.is_none() {
            // The next collection read them again and sent and counted nothing for them.
            assert!(state::counter(&db, "audit_exec_reread_suppressed").unwrap() >= 3);
        }
    }
    let db = state::open_state(dir.path(), 1).unwrap();
    audit_coalesce::drain(&db, &mut sink, "exec", BOOT, T0 + 200_000).unwrap();
    let left: i64 = db.query_row("SELECT count(*) FROM endpoint_audit_coalesce", [], |r| r.get(0)).unwrap();
    assert_eq!(left, 0);
    (accounted(&sink.inner.events), sink.inner.events.len(), shown_sessions(&sink.inner.events))
}

#[test]
fn without_a_stop_every_command_is_counted_exactly_once() {
    let (got, events, sessions) = run(None, 0);
    assert_eq!(got, written());
    assert_eq!(sessions, written_sessions());
    let total: u64 = written().values().sum();
    assert!((events as u64) < total, "{events} events for {total} commands");
}

#[test]
fn a_stop_between_any_two_steps_of_a_collection_loses_and_duplicates_nothing() {
    for k in 0..scenario().len() {
        for stop in [Stop::BeforeAdmission, Stop::AfterAdmission] {
            let (got, _, sessions) = run(Some((k, stop)), 0);
            assert_eq!(got, written(), "stop {stop:?} in collection {k}");
            assert_eq!(sessions, written_sessions(), "stop {stop:?} in collection {k}");
        }
    }
}

#[test]
fn a_stop_repeated_later_never_loses_a_command() {
    // Repeated 70 s later, a window can end between the two attempts: a command may
    // then be represented twice, never zero times.
    for k in 0..scenario().len() {
        for stop in [Stop::BeforeAdmission, Stop::AfterAdmission] {
            let (got, _, sessions) = run(Some((k, stop)), 70_000);
            for (exe, n) in written() {
                assert!(got.get(&exe).copied().unwrap_or(0) >= n, "{exe}: stop {stop:?} in collection {k}: {got:?}");
            }
            assert!(sessions.is_superset(&written_sessions()), "stop {stop:?} in collection {k}: {sessions:?}");
        }
    }
}

/// The clean stop's own steps: seal, admit, delete.
#[test]
fn a_stop_during_the_clean_stop_loses_and_duplicates_nothing() {
    for case in ["after_seal", "after_admission"] {
        let dir = private();
        let p = log_file(dir.path());
        let mut sink = Crashy { inner: MemorySink::with_capacity(1000), stop: None };
        let mut db = state::open_state(dir.path(), 1).unwrap();
        for n in 0..6 {
            append(&p, &exec_lines(100 + n, 1_800_000_000, &cmd(if n % 2 == 0 { "/usr/bin/x" } else { "/usr/bin/y" })));
        }
        collect(&mut db, &p, &mut sink, 300, T0);
        match case {
            "after_seal" => {
                // The first step committed, then the process ended.
                db.execute("UPDATE endpoint_audit_coalesce SET sealed=1", []).unwrap();
            }
            _ => {
                sink.stop = Some(Stop::AfterAdmission);
                assert!(audit_coalesce::drain(&db, &mut sink, "exec", BOOT, T0 + 1000).is_err());
            }
        }
        drop(db);
        // Next start: the first collection summarizes the sealed rows (inside their window).
        let mut db = state::open_state(dir.path(), 1).unwrap();
        append(&p, &exec_lines(200, 1_800_000_001, &cmd("/usr/bin/x")));
        collect(&mut db, &p, &mut sink, 300, T0 + 2000);
        audit_coalesce::drain(&db, &mut sink, "exec", BOOT, T0 + 3000).unwrap();
        let got = accounted(&sink.inner.events);
        assert_eq!(got.get("/usr/bin/x"), Some(&4), "{case}");
        assert_eq!(got.get("/usr/bin/y"), Some(&3), "{case}");
        let stops = sink.inner.events.iter().filter(|e| is_summary(e) && data(e).get("closed_by").and_then(Value::as_str) == Some("stop")).count();
        assert_eq!(stops, 2, "{case}: one stop summary per identity, the repeat de-duplicated");
    }
}

#[test]
fn turning_the_option_off_still_sends_what_was_counted() {
    let dir = private();
    let p = log_file(dir.path());
    let mut sink = MemorySink::with_capacity(1000);
    let mut db = state::open_state(dir.path(), 1).unwrap();
    for n in 0..4 {
        append(&p, &exec_lines(100 + n, 1_800_000_000, &cmd("/usr/bin/x")));
    }
    collect(&mut db, &p, &mut sink, 300, T0);
    assert_eq!(sink.events.len(), 1);
    append(&p, &exec_lines(200, 1_800_000_001, &cmd("/usr/bin/x")));
    collect(&mut db, &p, &mut sink, 0, T0 + 1000);
    assert_eq!(accounted(&sink.events).get("/usr/bin/x"), Some(&5));
    let left: i64 = db.query_row("SELECT count(*) FROM endpoint_audit_coalesce", [], |r| r.get(0)).unwrap();
    assert_eq!(left, 0);
}

fn base_source(p: &Path) -> SourceConfig {
    SourceConfig {
        argv_mode: Default::default(),
        id: "exec".into(),
        kind: Kind::AuditExec,
        path: Some(p.into()),
        expected_uid: spud_store::fs::current_uid(),
        boot_id: BOOT.into(),
        root: None,
        root_id: String::new(),
        interval_ms: 1000,
        message_text: Vec::new(),
        line_text: false,
        detect: false,
        extra_roots: Vec::new(),
        from_start: false,
        coalesce_seconds: 3600,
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
fn base_config(state_dir: &Path, source: SourceConfig) -> Config {
    Config {
        state_dir: state_dir.into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources: vec![source],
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
fn a_clean_service_stop_sends_the_open_windows() {
    let state_dir = private();
    let input = private();
    let p = log_file(input.path());
    let config = base_config(state_dir.path(), base_source(&p));
    let mut s: Supervisor = spud_agent::collectors::open_supervisor(config, T0).unwrap();
    for n in 0..3 {
        append(&p, &exec_lines(100 + n, 1_800_000_000, &cmd("/usr/bin/x")));
    }
    s.tick(T0, &Cancellation::default()).unwrap();
    assert_eq!(s.flush_coalesced(T0 + 5000).unwrap(), 1);
    let audit: i64 = s.db().query_row("SELECT count(*) FROM spool WHERE source='audit'", [], |r| r.get(0)).unwrap();
    assert_eq!(audit, 2, "the full event and the stop summary");
}


// ------------------------------------------------------------------ the countable sets

/// Collect `log` with a 300 s window, then again once the window has ended.
fn counted_run(log: &str) -> (Vec<AgentEvent>, Vec<AgentEvent>) {
    let dir = private();
    let p = log_file(dir.path());
    let mut db = state::open_state(dir.path(), 1).unwrap();
    let mut sink = MemorySink::with_capacity(1000);
    append(&p, log);
    collect(&mut db, &p, &mut sink, 300, T0);
    let first = sink.events.clone();
    collect(&mut db, &p, &mut sink, 300, T0 + 300_000);
    let later = sink.events.get(first.len()..).unwrap().to_vec();
    (first, later)
}
fn sessions(e: &AgentEvent) -> (u64, Vec<u64>, bool, bool) {
    let d = data(e);
    let list = match d.get("session_list") {
        Some(Value::Array(l)) => l.iter().map(|v| v.as_u64().unwrap()).collect(),
        _ => panic!("no session list"),
    };
    (d.get("sessions").and_then(Value::as_u64).unwrap(), list, d.get("sessions_more") == Some(&Value::Bool(true)), d.get("sessions_exact") == Some(&Value::Bool(true)))
}

#[test]
fn commands_that_differ_only_in_session_are_one_identity_and_the_summary_lists_the_sessions() {
    let run = |ses: u32, pid: u32| Cmd { auid: 1001, uid: 1001, ses, pid, ..cmd("/usr/bin/uptime") };
    let log = [exec_lines(100, 1_800_000_000, &run(10, 1)), exec_lines(101, 1_800_000_001, &run(11, 2)), exec_lines(102, 1_800_000_002, &run(12, 3)), exec_lines(103, 1_800_000_003, &run(11, 4))].concat();
    let (first, later) = counted_run(&log);
    assert_eq!(first.len(), 1, "one identity: the first in full, three counted");
    assert_eq!(data(&first[0]).get("process").unwrap().get("ses").and_then(Value::as_u64), Some(10), "the full event keeps its session number");
    assert_eq!(later.len(), 1);
    let d = data(&later[0]);
    assert_eq!(d.get("repeat_count").and_then(Value::as_u64), Some(3));
    assert_eq!(d.get("coalesce_set").and_then(Value::as_str), Some("command"));
    assert_eq!(sessions(&later[0]), (2, vec![11, 12], false, true));
    let ident = d.get("identity").unwrap().get("process").unwrap();
    assert_eq!(ident.get("ses").and_then(Value::as_str), Some("set"));
    assert_eq!(ident.get("auid").and_then(Value::as_u64), Some(1001));
}

#[test]
fn a_command_with_a_session_and_one_without_are_two_identities() {
    let with = Cmd { ses: 10, ..cmd("/usr/bin/uptime") };
    let without = cmd("/usr/bin/uptime");
    let log = [exec_lines(100, 1_800_000_000, &with), exec_lines(101, 1_800_000_000, &without), exec_lines(102, 1_800_000_000, &Cmd { ses: 11, ..with.clone() }), exec_lines(103, 1_800_000_000, &without)].concat();
    let (first, later) = counted_run(&log);
    assert_eq!(first.len(), 2, "one in full for each");
    assert_eq!(later.len(), 2);
    let mut got: Vec<_> = later.iter().map(sessions).collect();
    got.sort();
    assert_eq!(got, vec![(0, vec![], false, true), (1, vec![11], false, true)]);
}

#[test]
fn session_accounting_is_counted_per_login_shape_and_a_new_address_or_account_goes_in_full() {
    let log = [
        login(100, "USER_START", "svc1", "192.0.2.10", "success", 500),
        login(101, "USER_START", "svc1", "192.0.2.10", "success", 501),
        // Another address, another account: each a new identity, in full at once.
        login(102, "USER_START", "svc1", "192.0.2.11", "success", 502),
        login(103, "USER_START", "svc2", "192.0.2.10", "success", 503),
        // Another operation type of the same login.
        login(104, "USER_END", "svc1", "192.0.2.10", "success", 500),
        // Terminals: the pseudo-terminal number is per login, its kind is not.
        login_on(105, "USER_START", "svc1", "192.0.2.10", "success", 504, "/dev/pts/1"),
        login_on(106, "USER_START", "svc1", "192.0.2.10", "success", 505, "/dev/pts/2"),
        login(107, "USER_START", "svc1", "192.0.2.10", "success", 506),
        // Before a session exists (no session number).
        login(108, "CRED_ACQ", "svc1", "192.0.2.10", "success", 4294967295),
        login(109, "CRED_ACQ", "svc1", "192.0.2.10", "success", 4294967295),
    ]
    .concat();
    let (first, later) = counted_run(&log);
    let full: Vec<(String, String)> = first
        .iter()
        .map(|e| {
            let u = data(e).get("user_record").unwrap().clone();
            (u.get("acct").and_then(Value::as_str).unwrap().to_owned(), u.get("addr").and_then(Value::as_str).unwrap().to_owned())
        })
        .collect();
    assert_eq!(first.len(), 6, "{full:?}");
    assert!(full.contains(&("svc1".into(), "192.0.2.11".into())) && full.contains(&("svc2".into(), "192.0.2.10".into())));
    let mut got: Vec<_> = later.iter().map(|e| (data(e).get("repeat_count").and_then(Value::as_u64).unwrap(), sessions(e))).collect();
    got.sort();
    assert_eq!(got, vec![(1, (0, vec![], false, true)), (1, (1, vec![505], false, true)), (2, (2, vec![501, 506], false, true))]);
    assert!(later.iter().all(|e| data(e).get("coalesce_set").and_then(Value::as_str) == Some("session")));
}

#[test]
fn successful_system_calls_bpf_loads_and_unit_starts_are_counted() {
    let syscall = |n: u64| format!("type=SYSCALL msg=audit(1800000000.000:{n}): arch=c000003e syscall=257 success=yes exit=3 ppid=1 pid={} auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm=\"cat\" exe=\"/usr/bin/cat\" key=\"watch\"\ntype=CWD msg=audit(1800000000.000:{n}): cwd=\"/\"\ntype=PATH msg=audit(1800000000.000:{n}): item=0 name=\"/etc/example.conf\" inode=55 dev=08:01 mode=0100644 ouid=0 ogid=0 nametype=NORMAL\ntype=PROCTITLE msg=audit(1800000000.000:{n}): proctitle=636174\n", 100 + n);
    let bpf = |n: u64| format!("type=BPF msg=audit(1800000000.000:{n}): prog-id={n} op=LOAD\ntype=SYSCALL msg=audit(1800000000.000:{n}): arch=c000003e syscall=321 success=yes exit=9 ppid=0 pid=1 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" key=(null)\ntype=PROCTITLE msg=audit(1800000000.000:{n}): proctitle=2F7362696E2F696E6974\n");
    let unit = |n: u64, kind: &str, name: &str| format!("type={kind} msg=audit(1800000000.000:{n}): pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit={name} comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" hostname=? addr=? terminal=? res=success'\n");
    let log = [
        syscall(100), syscall(101), syscall(102),
        bpf(110), bpf(111), bpf(112),
        unit(120, "SERVICE_START", "a.service"), unit(121, "SERVICE_START", "b.service"), unit(122, "SERVICE_START", "a.service"),
        unit(130, "SERVICE_STOP", "a.service"), unit(131, "SERVICE_STOP", "a.service"),
    ]
    .concat();
    let (first, later) = counted_run(&log);
    // The unit's name is part of the identity: starts of a and b are two.
    assert_eq!(first.len(), 5, "one in full per identity");
    let mut got: Vec<(String, u64)> = later
        .iter()
        .map(|e| (data(e).get("coalesce_set").and_then(Value::as_str).unwrap().to_owned(), data(e).get("repeat_count").and_then(Value::as_u64).unwrap()))
        .collect();
    got.sort();
    assert_eq!(got, vec![("bpf".into(), 2), ("syscall".into(), 2), ("unit".into(), 1), ("unit".into(), 1)]);
    let names: BTreeSet<String> = later.iter().filter_map(|e| data(e).get("identity")?.get("user_record")?.get("unit")?.as_str().map(str::to_owned)).collect();
    assert_eq!(names, BTreeSet::from(["a.service".to_owned()]));
}

#[test]
fn a_command_with_file_capabilities_is_counted_and_its_capabilities_are_its_identity() {
    // The kernel adds BPRM_FCAPS after the SYSCALL when the program file has capabilities.
    let with = |n: u64, fp: &str| {
        let t = format!("1800000000.{:03}:{n}", n % 1000);
        exec_lines(n, 1_800_000_000, &cmd("/usr/bin/ping")).replacen(
            "type=EXECVE",
            &format!("type=BPRM_FCAPS msg=audit({t}): fver=2 fp={fp} fi=0 fe=1 old_pp=0 old_pi=0 old_pe=0 old_pa=0 pp={fp} pi=0 pe={fp} pa=0\ntype=EXECVE"),
            1,
        )
    };
    let log = [with(100, "0000000000002000"), with(101, "0000000000002000"), with(102, "0000000000002000"), with(103, "0000000000003000")].concat();
    let (first, later) = counted_run(&log);
    assert_eq!(first.len(), 2, "one in full per set of capabilities");
    assert!(first.iter().all(|e| data(e).get("bprm_fcaps").is_some()));
    assert_eq!(later.len(), 1);
    let d = data(&later[0]);
    assert_eq!(d.get("coalesce_set").and_then(Value::as_str), Some("command"));
    assert_eq!(d.get("repeat_count").and_then(Value::as_u64), Some(2));
    assert_eq!(d.get("identity").unwrap().get("bprm_fcaps").unwrap().get("fp").and_then(Value::as_str), Some("0000000000002000"));
}

#[test]
fn a_feed_with_eoe_is_counted_the_same_way() {
    let log = [
        exec_lines_eoe(100, 1_800_000_000, &cmd("/usr/bin/true")),
        exec_lines_eoe(101, 1_800_000_000, &cmd("/usr/bin/true")),
        exec_lines_eoe(102, 1_800_000_000, &cmd("/usr/bin/true")),
    ]
    .concat();
    let (first, later) = counted_run(&log);
    assert_eq!(first.len(), 1);
    assert_eq!(data(&first[0]).get("completion").and_then(Value::as_str), Some("eoe"));
    assert_eq!(later.len(), 1);
    assert_eq!(data(&later[0]).get("repeat_count").and_then(Value::as_u64), Some(2));
}

#[test]
fn a_lone_bpf_record_is_whole_at_once_and_its_operation_is_its_identity() {
    let alone = |n: u64, op: &str| format!("type=BPF msg=audit(1800000000.{:03}:{n}): prog-id={n} op={op}\n", n % 1000);
    let log = [alone(100, "LOAD"), alone(101, "LOAD"), alone(102, "UNLOAD"), alone(103, "UNLOAD"), alone(104, "LOAD")].concat();
    let dir = private();
    let p = log_file(dir.path());
    let mut db = state::open_state(dir.path(), 1).unwrap();
    let mut sink = MemorySink::with_capacity(100);
    append(&p, &log);
    collect(&mut db, &p, &mut sink, 300, T0);
    // Closed in the read that saw them: nothing held, nothing incomplete.
    let open: i64 = db.query_row("SELECT count(*) FROM endpoint_audit_exec", [], |r| r.get(0)).unwrap();
    assert_eq!(open, 0);
    assert!(!state::latches(&db).unwrap().iter().any(|l| l == "audit_incomplete"));
    assert_eq!(sink.events.len(), 2, "one LOAD and one UNLOAD in full");
    for e in &sink.events {
        let d = data(e);
        assert_eq!(d.get("completion").and_then(Value::as_str), Some("single"));
        assert_eq!(d.get("assembly_complete"), Some(&Value::Bool(true)));
        assert!(d.get("bpf_record").and_then(|b| b.get("op")).is_some());
    }
    collect(&mut db, &p, &mut sink, 300, T0 + 300_000);
    let mut got: Vec<(String, u64)> = sink.events[2..]
        .iter()
        .map(|e| {
            let d = data(e);
            assert_eq!(d.get("coalesce_set").and_then(Value::as_str), Some("bpf"));
            let op = d.get("identity").unwrap().get("bpf_record").unwrap().get("op").and_then(Value::as_str).unwrap().to_owned();
            (op, d.get("repeat_count").and_then(Value::as_u64).unwrap())
        })
        .collect();
    got.sort();
    assert_eq!(got, vec![("LOAD".into(), 2), ("UNLOAD".into(), 1)]);
}

/// Every event in `sinks`, and every audit serial they show in full.
fn serials(events: &[AgentEvent]) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for e in events.iter().filter(|e| !is_summary(e)) {
        *out.entry(data(e).get("serial").and_then(Value::as_str).unwrap().to_owned()).or_default() += 1;
    }
    out
}

#[test]
fn a_held_window_read_again_after_the_spool_delivered_it_sends_nothing_twice() {
    // Serial 90 stays open (its PROCTITLE comes later), so the cursor is held at it while
    // the groups after it are sent; the spool then delivers and drops them, so their
    // event ids are no longer known when they are read again.
    let head = "type=SYSCALL msg=audit(1800000000.500:90): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 a2=3 a3=0 items=1 ppid=1 pid=7 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=1 comm=\"held\" exe=\"/usr/bin/held\" key=\"exec\"\ntype=EXECVE msg=audit(1800000000.500:90): argc=1 a0=\"held\"\n";
    let tail_lines = "type=CWD msg=audit(1800000000.500:90): cwd=\"/\"\ntype=PATH msg=audit(1800000000.500:90): item=0 name=\"/usr/bin/held\" inode=9 dev=08:01 mode=0100755 ouid=0 ogid=0 nametype=NORMAL\ntype=PROCTITLE msg=audit(1800000000.500:90): proctitle=68656C64\n";
    let unit = "type=SERVICE_START msg=audit(1800000000.000:103): pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit=example comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" hostname=? addr=? terminal=? res=success'\n";
    let bpf = "type=BPF msg=audit(1800000000.000:104): prog-id=7 op=LOAD\n";
    for seconds in [0, 300] {
        let dir = private();
        let p = log_file(dir.path());
        let mut db = state::open_state(dir.path(), 1).unwrap();
        let mut all = Vec::new();
        let mut step = |db: &mut spud_store::Db, lines: &str, now: i64| {
            append(&p, lines);
            // A new sink each time: the spool has delivered and dropped what it had.
            let mut sink = MemorySink::with_capacity(100);
            assert_eq!(collect(db, &p, &mut sink, seconds, now), "ok");
            all.extend(sink.events.clone());
            sink.events.len()
        };
        let first = [head.to_owned(), exec_lines(101, 1_800_000_000, &cmd("/usr/bin/x")), exec_lines(102, 1_800_000_000, &cmd("/usr/bin/y")), unit.to_owned(), bpf.to_owned(), exec_lines(106, 1_800_000_000, &cmd("/usr/bin/x"))].concat();
        let sent = step(&mut db, &first, T0);
        assert_eq!(sent, if seconds == 0 { 5 } else { 4 }, "{seconds}");
        // Read again from the held cursor: nothing is sent again.
        assert_eq!(step(&mut db, "", T0 + 1000), 0, "{seconds}");
        // The held group completes: it alone (and the new group) is sent.
        let last = [tail_lines.to_owned(), exec_lines(107, 1_800_000_001, &cmd("/usr/bin/z"))].concat();
        assert_eq!(step(&mut db, &last, T0 + 1500), 2, "{seconds}");
        assert!(state::counter(&db, "audit_exec_reread_suppressed").unwrap() >= 10, "{seconds}");
        step(&mut db, "", T0 + 400_000);
        let got = serials(&all);
        assert!(got.values().all(|n| *n == 1), "{seconds}: {got:?}");
        let ids: BTreeSet<String> = all.iter().map(|e| e.id().as_str().to_owned()).collect();
        assert_eq!(ids.len(), all.len(), "{seconds}: an event was sent twice");
        let counted = accounted(&all);
        assert_eq!(counted.get("/usr/bin/x"), Some(&2), "{seconds}: {counted:?}");
        assert_eq!(counted.get("/usr/bin/held"), Some(&1), "{seconds}");
    }
}

/// The audit events in the spool, delivered and acknowledged (a stand-in manager).
fn delivered(db: &spud_store::rusqlite::Connection, out: &mut Vec<Value>) {
    let sink = spud_agent::spool::SpoolSink::new(
        db,
        spud_wire::ids::DeviceId::parse(&"01".repeat(32)).unwrap(),
        1,
        spud_proto::Sha256Hex::parse(&"02".repeat(32)).unwrap(),
        Default::default(),
    )
    .unwrap();
    while let Some(batch) = sink.offer(Default::default()).unwrap() {
        for e in &batch.events {
            if e.record.source == "audit" {
                out.push(e.record.body.get("data").unwrap().clone());
            }
        }
        let ack = spud_wire::msg::CommitAck { stream: batch.stream.clone(), epoch: 1, committed_through: batch.last_seq(), accepted: 0, duplicates: 0 };
        sink.acknowledge(&ack).unwrap();
    }
}

#[test]
fn the_supervisor_keeps_the_table_in_memory_and_every_command_is_still_counted_once() {
    let state_dir = private();
    let input = private();
    let p = log_file(input.path());
    let mut source = base_source(&p);
    source.coalesce_seconds = 60;
    let mut s: Supervisor = spud_agent::collectors::open_supervisor(base_config(state_dir.path(), source), T0).unwrap();
    let watch = state::open_state(state_dir.path(), 1).unwrap();
    let mut got = Vec::new();
    for (now, lines) in scenario() {
        append(&p, &lines);
        s.tick(now, &Cancellation::default()).unwrap();
        // Delivered and dropped at once, so a group read again would be sent again.
        delivered(&watch, &mut got);
    }
    s.flush_coalesced(T0 + 200_000).unwrap();
    delivered(&watch, &mut got);
    let mut counted: BTreeMap<String, u64> = BTreeMap::new();
    for d in &got {
        let summary = d.get("record").and_then(Value::as_str) == Some("coalesced_summary");
        let n = if summary { d.get("repeat_count").and_then(Value::as_u64).unwrap() } else { 1 };
        let d = if summary { d.get("identity").unwrap() } else { d };
        let exe = d.get("executable").and_then(|x| x.get("path")).and_then(Value::as_str).unwrap_or("?").to_owned();
        *counted.entry(exe).or_default() += n;
    }
    assert_eq!(counted, written());
    assert!(got.len() < written().values().sum::<u64>() as usize);
}

#[test]
fn an_unknown_record_type_is_always_sent_in_full() {
    let group = |n: u64| format!("type=SPUD_NEW_KIND msg=audit(1800000000.000:{n}): x=1\ntype=SYSCALL msg=audit(1800000000.000:{n}): arch=c000003e syscall=1 success=yes exit=0 pid={n} auid=0 uid=0 comm=\"w\" exe=\"/usr/bin/w\" key=(null)\ntype=PROCTITLE msg=audit(1800000000.000:{n}): proctitle=77\n");
    let single = |n: u64| format!("type=USER_SOMETHING_NEW msg=audit(1800000000.000:{n}): pid={n} uid=0 auid=0 ses=1 msg='op=x acct=\"user1\" exe=\"/usr/bin/x\" res=success'\n");
    let log = [group(100), group(101), group(102), single(110), single(111)].concat();
    let (first, later) = counted_run(&log);
    assert_eq!(first.len(), 5);
    assert!(later.is_empty());
}

/// Records of a login (serial `n`): the kernel's LOGIN record and the call that set
/// the login id, `old` and `new` login ids, new session `ses`.
fn login_call(n: u64, new: u32, ses: u32) -> String {
    let t = format!("1800000000.{:03}:{n}", n % 1000);
    format!(
        "type=LOGIN msg=audit({t}): pid={pid} uid=0 subj=unconfined old-auid=4294967295 auid={new} tty=(none) old-ses=4294967295 ses={ses} res=1\n\
         type=SYSCALL msg=audit({t}): arch=c000003e syscall=1 success=yes exit=4 a0=8 a1=7ffd a2=4 a3=0 items=0 ppid=1 pid={pid} auid={new} uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses={ses} comm=\"sshd\" exe=\"/usr/sbin/sshd\" key=(null)\n\
         type=PROCTITLE msg=audit({t}): proctitle=73736864\n",
        pid = 7000 + n
    )
}

#[test]
fn a_program_not_found_along_path_is_counted_and_every_other_failed_exec_goes_in_full() {
    let base = miss("/usr/local/sbin/job");
    let log = [
        // The same miss by the same caller for the same path: one identity.
        miss_lines(100, &base),
        miss_lines(101, &base),
        miss_lines(102, &base),
        // Each of these is new information: in full at once.
        miss_lines(103, &miss("/usr/local/bin/job")),
        miss_lines(104, &Miss { caller: "/usr/bin/bash", ..base.clone() }),
        miss_lines(105, &Miss { uid: 1001, auid: 1001, ses: 9, ..base.clone() }),
        // Permission denied, operation not permitted, any other code: always in full.
        miss_lines(106, &Miss { exit: -13, ..base.clone() }),
        miss_lines(107, &Miss { exit: -13, ..base.clone() }),
        miss_lines(108, &Miss { exit: -1, ..base.clone() }),
        miss_lines(109, &Miss { exit: -1, ..base.clone() }),
        miss_lines(110, &Miss { exit: -8, ..base.clone() }),
        miss_lines(111, &Miss { exit: -8, ..base.clone() }),
    ]
    .concat();
    let (first, later) = counted_run(&log);
    let full: Vec<(String, i64, bool)> = first
        .iter()
        .map(|e| {
            let d = data(e);
            let p = d.get("process").unwrap();
            (
                d.get("executable").and_then(|x| x.get("file")).and_then(Value::as_str).unwrap().to_owned(),
                p.get("exit").and_then(Value::as_i64).unwrap(),
                d.get("assembly_complete") == Some(&Value::Bool(true)),
            )
        })
        .collect();
    assert_eq!(first.len(), 10, "{full:?}");
    assert!(full.iter().all(|(_, _, complete)| *complete), "a failed exec is complete: {full:?}");
    for exit in [-13, -1, -8] {
        assert_eq!(full.iter().filter(|(_, e, _)| *e == exit).count(), 2, "exit {exit} in full each time");
    }
    assert_eq!(later.len(), 1);
    let d = data(&later[0]);
    assert_eq!(d.get("coalesce_set").and_then(Value::as_str), Some("exec_not_found"));
    assert_eq!(d.get("repeat_count").and_then(Value::as_u64), Some(2));
    let identity = d.get("identity").unwrap();
    assert_eq!(identity.get("executable").and_then(|x| x.get("file")).and_then(Value::as_str), Some("/usr/local/sbin/job"));
    assert_eq!(identity.get("process").and_then(|p| p.get("exit")).and_then(Value::as_i64), Some(-2));
}

#[test]
fn successful_logins_sudo_commands_and_credential_refreshes_are_counted() {
    let log = [
        // Logins of one account: one identity; the summary lists the new sessions.
        login_call(100, 1001, 500),
        login_call(101, 1001, 501),
        login_call(102, 1001, 502),
        // Another account: in full.
        login_call(103, 1002, 503),
        // The same sudo job three times, another job once.
        sudo(104, "/usr/bin/job --run", "res=success"),
        sudo(105, "/usr/bin/job --run", "res=success"),
        sudo(106, "/usr/bin/job --run", "res=success"),
        sudo(107, "/usr/bin/other --run", "res=success"),
        // The same job in another directory: in full.
        sudo(108, "/usr/bin/job --run", "res=success").replace("cwd=\"/\"", "cwd=\"/srv\""),
        // Credential refreshes, as the other credential records.
        login(109, "CRED_REFR", "root", "?", "success", 4294967295),
        login(110, "CRED_REFR", "root", "?", "success", 4294967295),
    ]
    .concat();
    let (first, later) = counted_run(&log);
    let kinds = |events: &[AgentEvent]| -> Vec<String> {
        events
            .iter()
            .map(|e| {
                let d = data(e);
                let d = if is_summary(e) { d.get("identity").unwrap().clone() } else { d };
                match d.get("record_types") {
                    Some(Value::Array(t)) => t.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("+"),
                    _ => String::new(),
                }
            })
            .collect()
    };
    assert_eq!(kinds(&first), ["LOGIN+PROCTITLE+SYSCALL", "LOGIN+PROCTITLE+SYSCALL", "USER_CMD", "USER_CMD", "USER_CMD", "CRED_REFR"]);
    // The working directory of a sudo command is in its event.
    assert_eq!(data(&first[4]).get("cwd").and_then(Value::as_str), Some("/srv"));
    let mut got: Vec<(String, u64)> = later
        .iter()
        .map(|e| {
            let d = data(e);
            (d.get("coalesce_set").and_then(Value::as_str).unwrap().to_owned(), d.get("repeat_count").and_then(Value::as_u64).unwrap())
        })
        .collect();
    got.sort();
    assert_eq!(got, [("login".to_owned(), 2), ("session".to_owned(), 1), ("user_cmd".to_owned(), 2)]);
    let login = later.iter().find(|e| data(e).get("coalesce_set").and_then(Value::as_str) == Some("login")).unwrap();
    assert_eq!(sessions(login), (2, vec![501, 502], false, true));
    let identity = data(login).get("identity").unwrap().clone();
    assert_eq!(
        spud_proto::canonical::to_string(identity.get("login_record").unwrap()),
        r#"{"auid":1001,"old_auid":4294967295,"old_ses":"unset","res":"success","ses":"set","tty":"(none)"}"#
    );
}
