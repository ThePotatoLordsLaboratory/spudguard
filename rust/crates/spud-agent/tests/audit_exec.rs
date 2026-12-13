//! Acceptance fixtures: audit component assembly, argv redaction, hex and
//! split arguments, executable identity, reordering, timeout, floods and
//! rotation. Every fixture is synthetic; nothing reads a host audit log.
//!
//! The logs are written the way the audit daemon writes them: no `EOE` record,
//! `PROCTITLE` last in every system call group. One test keeps a feed with `EOE`
//! (the kernel's own stream) to show it still works.
#![forbid(unsafe_code)]
use base64::Engine as _;
use spud_agent::{
    audit_exec::{AuditExecConsumer, MAX_CACHE_BYTES, MAX_GROUPS, redact_argv},
    event::{AgentEvent, MAX_EVENT_BYTES},
    state,
    supervisor::{SourceConfig, Supervisor},
    tail::{FinishContext, LineConsumer, LineContext},
};
use spud_proto::Value;
use spud_agent as agent;
use std::os::unix::fs::PermissionsExt;

#[path = "support/audit_exec.rs"]
mod fixtures;
use fixtures::*;

#[test]
fn normal_sensor_settings_hold_box_exec_and_accept_false_or_absent() {
    let dir = private();
    let state_dir = dir.path().join("state");
    let log = dir.path().join("audit.log");
    let settings = dir.path().join("agent.toml");
    file(&log, b"");
    let config = format!(
        r#"
state_dir = {state_dir:?}
device = "{}"
epoch = 1
policy_digest = "{}"
[blackbox]
[[sources]]
kind = "audit_exec"
id = "audit"
path = {log:?}
expected_uid = {}
boot_id = "fixture"
"#,
        "01".repeat(32),
        "02".repeat(32),
        spud_store::fs::current_uid(),
    );
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_spud-agent"))
            .arg("--config")
            .arg(&settings)
            .arg("--supervise")
            .args(args)
            .env("RUST_LOG", "error")
            .output()
            .unwrap()
    };
    for flag in ["", "box_exec = false\n"] {
        file(&settings, format!("{config}{flag}").as_bytes());
        let output = run(&["--check"]);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    }
    file(&settings, format!("{config}box_exec = true\n").as_bytes());
    for args in [&["--check"][..], &["--ticks", "1"][..]] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("\"box_exec_held\""), "{stderr}");
    }
    assert!(!state_dir.exists());
}

fn ctx(offset: u64, now: i64) -> LineContext<'static> {
    LineContext {
        collector_id: "a",
        device: 1,
        inode: 2,
        epoch: 1,
        start_offset: offset,
        line_sha256: "d",
        now_ms: now,
        path: std::path::Path::new("/var/log/fixture.log"),
        origin_verified: false,
    }
}
struct Feed {
    c: AuditExecConsumer,
    offset: u64,
    now: i64,
    out: Vec<AgentEvent>,
}
impl Feed {
    fn new() -> Feed {
        Feed { c: AuditExecConsumer::new("a", "boot0").unwrap(), offset: 0, now: 1000, out: Vec::new() }
    }
    fn line(&mut self, text: &str) {
        let events = self.c.consume(&ctx(self.offset, self.now), text.as_bytes()).unwrap();
        self.offset += text.len() as u64 + 1;
        self.out.extend(events);
    }
    fn finish(&mut self) -> Option<u64> {
        let f =
            self.c.finish(&FinishContext { now_ms: self.now, read_end: self.offset, budget_exhausted: false }).unwrap();
        self.out.extend(f.events);
        f.hold_offset
    }
    /// The group's last record as the kernel writes it, then the end of the read.
    fn end(&mut self, serial: u32) {
        self.line(&proctitle(serial, &["x"]));
        self.finish();
    }
    fn data(&self, i: usize) -> Value {
        self.out.get(i).unwrap().to_value().unwrap().get("data").unwrap().clone()
    }
}
fn syscall(serial: u32) -> String {
    syscall_items(serial, 2)
}
fn syscall_items(serial: u32, items: u32) -> String {
    format!(
        "type=SYSCALL msg=audit(1700000000.123:{serial}): arch=c000003e syscall=59 success=yes exit=0 a0=55d a1=66e a2=77f a3=0 items={items} ppid=500 pid=501 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=3 comm=\"curl\" exe=\"/usr/bin/curl\" key=\"exec\""
    )
}
fn path(serial: u32, item: u32, name: &str, inode: u64) -> String {
    format!(
        "type=PATH msg=audit(1700000000.123:{serial}): item={item} name=\"{name}\" inode={inode} dev=fd:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL"
    )
}
fn cwd(serial: u32, dir: &str) -> String {
    format!("type=CWD msg=audit(1700000000.123:{serial}): cwd=\"{dir}\"")
}
fn eoe(serial: u32) -> String {
    format!("type=EOE msg=audit(1700000000.123:{serial}): ")
}
fn proctitle(serial: u32, argv: &[&str]) -> String {
    let joined = argv.join("\u{0}");
    format!("type=PROCTITLE msg=audit(1700000000.123:{serial}): proctitle={}", hex(&joined))
}
fn unit(serial: u32) -> String {
    format!("type=SERVICE_START msg=audit(1700000000.123:{serial}): pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit=example-a comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" hostname=? addr=? terminal=? res=success'")
}
fn types(d: &Value) -> String {
    match d.get("record_types") {
        Some(Value::Array(t)) => t.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(","),
        _ => String::new(),
    }
}
fn text(v: &Value) -> String {
    spud_proto::canonical::to_string(v)
}

#[test]
fn execve_group_assembles_identity_hex_args_and_redacts() {
    let mut f = Feed::new();
    f.line(&syscall(100));
    f.line(&execve(
        100,
        &format!("argc=5 a0=\"curl\" a1=2D6C a2=\"-u\" a3=\"alice:hunter2\" a4={}", hex("https://x.example/")),
    ));
    f.line(&cwd(100, "/home/alice"));
    f.line(&path(100, 0, "/usr/bin/curl", 1234));
    f.line(&path(100, 1, "/lib64/ld-linux-x86-64.so.2", 99));
    assert!(f.out.is_empty(), "nothing is emitted before the group's PROCTITLE");
    assert_eq!(f.finish(), Some(0), "the cursor is held at the first open record");
    f.line(&proctitle(100, &["curl", "-l", "-u", "alice:hunter2"]));
    assert!(f.out.is_empty(), "closed by the next record of another serial or the end of the read");
    assert_eq!(f.finish(), None, "closed: the cursor may advance");
    assert_eq!(f.out.len(), 1);
    let d = f.data(0);
    assert_eq!(d.get("completion").and_then(Value::as_str), Some("proctitle"));
    assert_eq!(types(&d), "CWD,EXECVE,PATH,PROCTITLE,SYSCALL");
    assert_eq!(d.get("assembly_complete"), Some(&Value::Bool(true)));
    assert_eq!(d.get("args_complete"), Some(&Value::Bool(true)));
    assert_eq!(d.get("boot_id").and_then(Value::as_str), Some("boot0"));
    let argv = d.get("argv").unwrap();
    let args: Vec<&str> = argv.get("args").unwrap().as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    assert_eq!(args, ["curl", "-l", "-u", "[REDACTED]", "[REDACTED]"], "hex a1/a4 decoded, a3 redacted");
    assert_eq!(argv.get("redacted").and_then(Value::as_i64), Some(2));
    assert!(d.get("proctitle_argv").is_none(), "EXECVE wins over PROCTITLE");
    let exe = d.get("executable").unwrap();
    assert_eq!(exe.get("path").and_then(Value::as_str), Some("/usr/bin/curl"));
    assert_eq!(exe.get("inode").and_then(Value::as_i64), Some(1234));
    assert_eq!(exe.get("identity_confidence").and_then(Value::as_str), Some("audit_exe_and_path_item"));
    assert_eq!(exe.get("path_matches_comm"), Some(&Value::Bool(true)));
    assert_eq!(exe.get("content_hashed"), Some(&Value::Bool(false)));
    let p = d.get("process").unwrap();
    for (k, v) in [("auid", 1000), ("uid", 0), ("euid", 0), ("pid", 501), ("ppid", 500)] {
        assert_eq!(p.get(k).and_then(Value::as_i64), Some(v), "{k}");
    }
    assert_eq!(d.get("process_start_identity").and_then(Value::as_str), Some("unknown"));
    assert_eq!(d.get("ancestry").and_then(Value::as_str), Some("unknown"));
    assert_eq!(d.get("namespace_confidence").and_then(Value::as_str), Some("unknown"));
    assert_eq!(d.get("cwd").and_then(Value::as_str), Some("/home/alice"));
    assert_eq!(f.out[0].route(), spud_agent::Route::RetainOnly);
    assert!(f.out[0].encoded().len() <= MAX_EVENT_BYTES);
}

#[test]
fn secret_in_argv_never_leaves_the_host() {
    let secrets = [
        "hunter2",
        "S3cretPw",
        "tok-abc-123-xyz",
        "p4ssw0rd-url",
        "Bearer-abc123SECRET",
        "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        "AKIAABCDEFGHIJKLMNOP",
        "echo-inline-SECRETCODE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "userinfo-pass-9",
    ];
    let mut f = Feed::new();
    // 1) Plain, quoted and hex encodings in EXECVE.
    f.line(&syscall(1));
    f.line(&execve(
        1,
        &format!(
            "argc=11 a0=\"curl\" a1=\"-u\" a2=\"alice:{}\" a3=\"--token={}\" a4=\"--password\" a5={} a6=\"https://bob:{}@example.org/p\" a7={} a8=\"{}\" a9=\"AWS_SECRET_ACCESS_KEY={}\" a10={}",
            secrets[0],
            secrets[2],
            hex(secrets[1]),
            secrets[3],
            hex(&format!("Authorization: {}", secrets[4])),
            secrets[5],
            secrets[8],
            hex(secrets[6]),
        ),
    ));
    f.line(&path(1, 0, "/usr/bin/curl", 5));
    f.line(&proctitle(1, &["curl", "-u", &format!("alice:{}", secrets[0])]));
    // 2) Interpreter inline code, via EXECVE and via PROCTITLE only.
    f.line(&syscall(2));
    f.line(&execve(2, &format!("argc=3 a0=\"bash\" a1=\"-c\" a2={}", hex(&format!("echo {} | sh", secrets[7])))));
    f.line(&proctitle(2, &["bash", "-c", &format!("echo {} | sh", secrets[7])]));
    f.line(&syscall(3));
    f.line(&proctitle(3, &["mysql", "-u", "root", &format!("-p{}", secrets[1])]));
    // 3) USER_CMD with a hex-encoded command line and a failed USER_AUTH.
    f.line(&format!(
        "type=USER_CMD msg=audit(1700000000.123:4): pid=7 uid=1000 auid=1000 ses=3 msg='cwd=\"/\" cmd={} exe=\"/usr/bin/sudo\" terminal=pts/0 res=success'",
        hex(&format!("mysql -p{} --password {}", secrets[1], secrets[9]))
    ));
    f.line(
        "type=USER_AUTH msg=audit(1700000000.123:5): pid=8 uid=1000 auid=1000 ses=3 msg='op=PAM:authentication acct=\"alice\" exe=\"/usr/bin/sudo\" addr=192.0.2.5 terminal=/dev/pts/0 res=failed'",
    );
    // 4) A secret-shaped working directory and path name.
    f.line(&syscall(6));
    f.line(&cwd(6, &format!("https://u:{}@host/x", secrets[9])));
    f.line(&path(6, 0, secrets[5], 1));
    f.line(&proctitle(6, &["cat", secrets[5]]));
    f.finish();
    assert!(f.out.len() >= 6, "{}", f.out.len());
    for event in &f.out {
        let raw = String::from_utf8(event.encoded().to_vec()).unwrap();
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        for secret in secrets {
            for needle in [secret.to_owned(), hex(secret), hex(secret).to_ascii_lowercase(), b64(secret)] {
                assert!(!raw.contains(&needle), "leaked {secret:?} as {needle:?} in {raw}");
            }
        }
    }
    // The USER_AUTH record keeps non-secret audit metadata.
    let d = f.out.iter().map(|e| e.to_value().unwrap()).find(|v| text(v).contains("PAM:authentication")).unwrap();
    let u = d.get("data").unwrap().get("user_record").unwrap();
    assert_eq!(u.get("res").and_then(Value::as_str), Some("failed"));
    assert_eq!(u.get("acct").and_then(Value::as_str), Some("alice"));
    // Redaction is applied to the decoded bytes of the pure function too.
    let r = redact_argv(&[b"sshpass".to_vec(), b"-p".to_vec(), b"swordfish".to_vec(), b"ssh".to_vec()]);
    assert_eq!(r.args, ["sshpass", "-p", "[REDACTED]", "[REDACTED]"]);
}

#[test]
fn argv_hash_covers_only_the_redacted_argv() {
    let mut f = Feed::new();
    f.line(&syscall(1));
    f.line(&execve(1, "argc=3 a0=\"tool\" a1=\"--password\" a2=\"one-secret\""));
    f.line(&proctitle(1, &["tool", "--password", "one-secret"]));
    f.finish();
    let mut g = Feed::new();
    g.line(&syscall(1));
    g.line(&execve(1, "argc=3 a0=\"tool\" a1=\"--password\" a2=\"other-secret\""));
    g.line(&proctitle(1, &["tool", "--password", "other-secret"]));
    g.finish();
    let (a, b) = (f.data(0), g.data(0));
    assert_eq!(
        a.get("argv").unwrap().get("redacted_sha256"),
        b.get("argv").unwrap().get("redacted_sha256"),
        "different secrets, identical redacted argv, identical digest"
    );
    assert_eq!(f.out[0].id(), g.out[0].id());
}

#[test]
fn split_truncated_and_missing_arguments_can_never_be_complete() {
    // Split argument: a1 delivered in two pieces whose length matches.
    let mut f = Feed::new();
    f.line(&syscall(1));
    f.line(&execve(1, "argc=2 a0=\"echo\" a1_len=10 a1[0]=\"hello\" a1[1]=\"world\""));
    f.end(1);
    let d = f.data(0);
    assert_eq!(d.get("args_complete"), Some(&Value::Bool(true)));
    assert_eq!(d.get("argv").unwrap().get("split_args"), Some(&Value::Bool(true)));
    assert_eq!(
        d.get("argv").unwrap().get("args").unwrap().as_array().unwrap().get(1).and_then(Value::as_str),
        Some("[REDACTED]")
    );
    // Missing piece / wrong declared length / missing argument / no argc.
    for body in [
        "argc=2 a0=\"echo\" a1_len=10 a1[0]=\"hello\"",
        "argc=2 a0=\"echo\" a1_len=10 a1[1]=\"world\"",
        "argc=3 a0=\"echo\" a1=\"x\"",
        "a0=\"echo\" a1=\"x\"",
    ] {
        let mut f = Feed::new();
        f.line(&syscall(1));
        f.line(&execve(1, body));
        f.end(1);
        let d = f.data(0);
        assert_eq!(d.get("args_complete"), Some(&Value::Bool(false)), "{body}");
        assert_eq!(d.get("assembly_complete"), Some(&Value::Bool(false)), "{body}");
    }
    // execve syscall whose EXECVE record never arrived.
    let mut f = Feed::new();
    f.line(&syscall(1));
    f.end(1);
    assert_eq!(f.data(0).get("assembly_complete"), Some(&Value::Bool(false)));
    // Component fields continued across two EXECVE records of one serial.
    let mut f = Feed::new();
    f.line(&syscall(1));
    f.line(&execve(1, "argc=3 a0=\"a\" a1=\"b\""));
    f.line(&execve(1, "argc=3 a2=\"c\""));
    f.end(1);
    assert_eq!(f.data(0).get("args_complete"), Some(&Value::Bool(true)));
    // A malformed line inside the window taints open groups: never complete.
    let mut f = Feed::new();
    f.line(&syscall(1));
    f.c.rejected();
    f.line(&execve(1, "argc=1 a0=\"a\""));
    f.end(1);
    assert_eq!(f.data(0).get("assembly_complete"), Some(&Value::Bool(false)));
}

#[test]
fn reordered_components_timeout_and_late_evidence() {
    // EXECVE and PATH before SYSCALL: order within a serial is irrelevant (PROCTITLE
    // is last, as the kernel writes it).
    let mut f = Feed::new();
    f.line(&path(7, 0, "/usr/bin/id", 3));
    f.line(&execve(7, "argc=1 a0=\"id\""));
    f.line(&syscall_items(7, 1));
    f.line(&proctitle(7, &["id"]));
    // The next record of another serial closes it.
    f.line(&unit(8));
    assert_eq!(f.out.len(), 2);
    assert_eq!(f.data(0).get("completion").and_then(Value::as_str), Some("proctitle"));
    assert_eq!(f.data(0).get("assembly_complete"), Some(&Value::Bool(true)));
    // A component after its group was closed is linked as late evidence, not merged.
    f.line(&path(7, 1, "/lib/ld.so", 4));
    assert_eq!(f.out.len(), 3);
    assert_eq!(f.data(2).get("completion").and_then(Value::as_str), Some("late_component"));
    assert_eq!(f.data(2).get("assembly_complete"), Some(&Value::Bool(false)));
    assert_eq!(f.data(0).get("records"), Some(&Value::from(4usize)), "history is not rewritten");
    // Interleaved serials stay separate and never join across serials.
    let mut f = Feed::new();
    f.line(&syscall_items(10, 0));
    f.line(&syscall_items(11, 0));
    f.line(&execve(11, "argc=1 a0=\"b\""));
    f.line(&execve(10, "argc=1 a0=\"a\""));
    f.line(&proctitle(10, &["a"]));
    f.line(&proctitle(11, &["b"]));
    f.finish();
    let names: Vec<String> = (0..2).map(|i| text(f.data(i).get("argv").unwrap().get("args").unwrap())).collect();
    assert_eq!(names, [r#"["a"]"#, r#"["b"]"#]);
    assert!((0..2).all(|i| f.data(i).get("assembly_complete") == Some(&Value::Bool(true))));
    // Timeout: 2 s of receipt time once the read has reached the end, then an
    // explicit incomplete event.
    let mut f = Feed::new();
    f.line(&syscall(20));
    f.now += 1999;
    assert_eq!(f.finish(), Some(0));
    assert!(f.out.is_empty());
    f.now += 1;
    assert_eq!(f.finish(), None);
    assert_eq!(f.data(0).get("completion").and_then(Value::as_str), Some("timeout"));
    assert_eq!(f.data(0).get("assembly_complete"), Some(&Value::Bool(false)));
    // A clock that went backwards expires the group instead of extending it.
    let mut f = Feed::new();
    f.line(&syscall(40));
    f.now = 10;
    f.finish();
    assert_eq!(f.data(0).get("completion").and_then(Value::as_str), Some("timeout"));
}

#[test]
fn rotation_closes_open_groups_as_interrupted() {
    let mut f = Feed::new();
    f.line(&syscall(1));
    f.line(&syscall(2));
    // The new file (epoch 2) begins with another group's last record.
    let events = f.c.consume(&LineContext { epoch: 2, ..ctx(0, f.now) }, proctitle(3, &["x"]).as_bytes()).unwrap();
    assert!(events.is_empty());
    let events = f.c.consume(&LineContext { epoch: 2, ..ctx(40, f.now) }, unit(4).as_bytes()).unwrap();
    let completions: Vec<String> = events
        .iter()
        .map(|e| e.to_value().unwrap().get("data").unwrap().get("completion").and_then(Value::as_str).unwrap().to_owned())
        .collect();
    assert_eq!(completions, ["orphan_proctitle", "single"]);
    let f2 = f.c.finish(&FinishContext { now_ms: f.now, read_end: 80, budget_exhausted: false }).unwrap();
    let ends: Vec<String> = f2
        .events
        .iter()
        .map(|e| e.to_value().unwrap().get("data").unwrap().get("completion").and_then(Value::as_str).unwrap().to_owned())
        .collect();
    assert_eq!(ends, ["timeout", "timeout"], "the groups of the earlier file are closed at the end of the read");
    // A record of an open group in a new epoch interrupts it.
    let mut f = Feed::new();
    f.line(&syscall(1));
    let events = f.c.consume(&LineContext { epoch: 2, ..ctx(0, f.now) }, proctitle(1, &["x"]).as_bytes()).unwrap();
    let first = events.first().unwrap().to_value().unwrap();
    assert_eq!(first.get("data").unwrap().get("completion").and_then(Value::as_str), Some("rotation_interrupted"));
}

#[test]
fn event_and_decoder_flood_keep_the_cache_and_events_bounded() {
    // 5,000 distinct serials that never end: at most 256 stay open, 1 MiB cached.
    let mut f = Feed::new();
    let mut worst = 0usize;
    for serial in 1..=5000u32 {
        f.line(&syscall(serial));
        worst = worst.max(f.c.cached_bytes());
        assert!(f.c.open_groups() <= MAX_GROUPS);
    }
    assert!(worst <= MAX_CACHE_BYTES, "{worst}");
    assert_eq!(f.out.len(), 5000 - MAX_GROUPS, "every eviction is an explicit incomplete event");
    assert_eq!(f.c.evicted() as usize, 5000 - MAX_GROUPS);
    assert!(f.out.iter().all(|e| e.encoded().len() <= MAX_EVENT_BYTES));
    assert!(f.data(0).get("completion").and_then(Value::as_str) == Some("capacity"));
    assert!(f.out.iter().all(|e| !matches!(
        e.to_value().unwrap().get("data").unwrap().get("assembly_complete"),
        Some(Value::Bool(true))
    )));
    // A decoder flood: 125 arguments of 4000 bytes (hex) in one serial. The group
    // is cut at its byte ceiling and every event still fits the event cap.
    let mut g = Feed::new();
    g.line(&syscall(1));
    let big = hex(&"A1".repeat(2000));
    for chunk in 0..25 {
        let args: String = (0..5).map(|i| format!(" a{}={big}", chunk * 5 + i)).collect();
        g.line(&execve(1, &format!("argc=250{args}")));
        assert!(g.c.cached_bytes() <= MAX_CACHE_BYTES);
    }
    g.end(1);
    assert!(!g.out.is_empty());
    assert_eq!(g.data(0).get("completion").and_then(Value::as_str), Some("component_limit"));
    assert_eq!(g.data(0).get("assembly_complete"), Some(&Value::Bool(false)));
    for e in &g.out {
        assert!(e.encoded().len() <= MAX_EVENT_BYTES);
    }
    // 40 records of one serial stop at the 32-component limit, incomplete.
    let mut h = Feed::new();
    for _ in 0..40 {
        h.line(&path(9, 0, "/x", 1));
    }
    assert_eq!(h.data(0).get("completion").and_then(Value::as_str), Some("component_limit"));
    assert_eq!(h.data(0).get("assembly_complete"), Some(&Value::Bool(false)));
    // A giant serial number and a header-less line are rejected, not guessed at.
    assert!(h.c.consume(&ctx(0, 1), b"type=SYSCALL msg=audit(1.0:99999999999999999999999): a=1").is_err());
    assert!(h.c.consume(&ctx(0, 1), b"garbage").is_err());
}

#[test]
fn supervisor_holds_the_cursor_across_polls_restarts_and_rotation() {
    let inputs = private();
    let dir = private();
    let log = inputs.path().join("audit.log");
    let head = [syscall_items(1, 1), execve(1, "argc=2 a0=\"ls\" a1=\"-l\""), path(1, 0, "/usr/bin/ls", 8)];
    file(&log, lines(&head).as_bytes());
    let mut s = Supervisor::open(config(dir.path(), &log), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    assert!(audit_events(&s).is_empty(), "group still assembling");
    assert_eq!(spud_agent::tail::health(s.db(), "x").unwrap().offset, 0, "cursor held at the first open record");
    // Restart mid-group, then the group's last record arrives within the 2 s window.
    drop(s);
    let mut s = Supervisor::open(config(dir.path(), &log), 500, Default::default()).unwrap();
    append(&log, &lines(&[proctitle(1, &["ls", "-l"])]));
    tick(&mut s, 1000);
    let events = audit_events(&s);
    assert_eq!(events.len(), 1);
    assert_eq!(events.first().unwrap().get("assembly_complete"), Some(&Value::Bool(true)));
    let end = std::fs::metadata(&log).unwrap().len();
    assert_eq!(spud_agent::tail::health(s.db(), "x").unwrap().offset, end, "cursor advances once closed");
    // Re-reading the same window (a held cursor replays) yields the same event ID: no duplicates.
    s.db().execute("UPDATE tail_cursors SET offset=0 WHERE collector_id='x'", []).unwrap();
    s.db().execute("DELETE FROM tail_anchors WHERE collector_id='x'", []).unwrap();
    tick(&mut s, 5000);
    assert_eq!(audit_events(&s).len(), 1);
    // A group left open across a restart keeps its original first-seen time and expires.
    append(&log, &lines(&[syscall(2)]));
    tick(&mut s, 9000);
    assert_eq!(audit_events(&s).len(), 1);
    drop(s);
    let mut s = Supervisor::open(config(dir.path(), &log), 11_500, Default::default()).unwrap();
    tick(&mut s, 11_500);
    let events = audit_events(&s);
    assert_eq!(events.len(), 2);
    assert_eq!(events.last().unwrap().get("completion").and_then(Value::as_str), Some("timeout"));
    assert_eq!(events.last().unwrap().get("assembly_complete"), Some(&Value::Bool(false)));
    assert!(state::counter(s.db(), "audit_exec_incomplete").unwrap() >= 1);
    assert!(state::latches(s.db()).unwrap().iter().any(|l| l == "audit_incomplete"));
    // Rotation (renamed, new file) while a group is open: the rotated file is found
    // and followed, no gap. This group's last record never comes: it times out.
    append(&log, &lines(&[syscall(3)]));
    tick(&mut s, 20_000);
    let rotated = inputs.path().join("audit.log.1");
    std::fs::rename(&log, &rotated).unwrap();
    file(&log, lines(&[syscall_items(4, 0), proctitle(4, &["x"])]).as_bytes());
    tick(&mut s, 30_000);
    tick(&mut s, 40_000);
    assert_eq!(state::counter(s.db(), "gaps_tail").unwrap(), 0);
    assert_eq!(state::counter(s.db(), "tail_rotations_followed").unwrap(), 1);
    let all = audit_events(&s);
    let of = |serial: &str| all.iter().find(|d| d.get("serial").and_then(Value::as_str) == Some(serial)).cloned();
    assert_eq!(of("3").and_then(|d| d.get("completion").cloned()), Some(Value::from("timeout")));
    assert_eq!(of("4").and_then(|d| d.get("completion").cloned()), Some(Value::from("proctitle")));
    assert!(all.iter().all(|d| d.get("arguments_redacted") == Some(&Value::Bool(true))));
    // A rotated file that is gone: a visible gap, as before.
    append(&log, &lines(&[syscall(5)]));
    tick(&mut s, 50_000);
    std::fs::remove_file(&rotated).unwrap();
    std::fs::rename(&log, &rotated).unwrap();
    std::fs::remove_file(&rotated).unwrap();
    file(&log, lines(&[syscall_items(6, 0), proctitle(6, &["x"])]).as_bytes());
    tick(&mut s, 60_000);
    tick(&mut s, 70_000);
    assert_eq!(state::counter(s.db(), "gaps_tail").unwrap(), 1);
    let all = audit_events(&s);
    assert!(all.iter().any(|d| d.get("serial").and_then(Value::as_str) == Some("6")));
}

#[test]
fn strict_default_redacts_bare_values_in_all_argv_sources() {
    use spud_agent::audit_exec::{ArgvMode, redact_argv_mode};
    let args = [
        b"tool".to_vec(),
        b"hunter2[REDACTED]".to_vec(),
        b"--value=hunter2".to_vec(),
        b"--verbose".to_vec(),
        b"/etc/ssh".to_vec(),
    ];
    assert_eq!(redact_argv(&args).args, ["tool", "[REDACTED]", "--value=[REDACTED]", "--verbose", "/etc/ssh"]);
    assert_eq!(redact_argv_mode(&args, ArgvMode::Pattern).args[1], "hunter2[REDACTED]");
    for kind in 0..3 {
        let mut f = Feed::new();
        f.line(&syscall(1));
        match kind {
            0 => f.line(&execve(1, "argc=2 a0=\"tool\" a1=\"hunter2\"")),
            1 => f.line(&proctitle(1, &["tool", "hunter2"])),
            _ => f.line("type=USER_CMD msg=audit(1700000000.123:1): msg='cmd=746F6F6C2068756E74657232'"),
        }
        if kind != 1 {
            f.line(&proctitle(1, &["tool"]));
        }
        f.finish();
        let serialized = String::from_utf8_lossy(f.out[0].encoded());
        assert!(!serialized.contains("hunter2"));
        assert!(serialized.contains("spud-argv-strict-v2"));
        assert!(serialized.contains("[REDACTED]"));
    }
}

#[test]
fn pattern_mode_requires_explicit_source_configuration() {
    use spud_agent::audit_exec::ArgvMode;
    let config = "id='a'\nkind='audit_exec'\npath='/tmp/audit.log'\nboot_id='boot0'\n";
    let strict: SourceConfig = toml::from_str(config).unwrap();
    assert_eq!(strict.argv_mode, ArgvMode::Strict);
    let pattern: SourceConfig = toml::from_str(&format!("{config}argv_mode='pattern'\n")).unwrap();
    assert_eq!(pattern.argv_mode, ArgvMode::Pattern);
    let mut f = Feed::new();
    f.c = f.c.with_argv_mode(pattern.argv_mode);
    f.line(&syscall(1));
    f.line(&execve(1, "argc=2 a0=\"tool\" a1=\"hunter2\""));
    f.end(1);
    let serialized = String::from_utf8_lossy(f.out[0].encoded());
    assert!(serialized.contains("hunter2"));
    assert!(serialized.contains("spud-argv-v1"));
}

#[test]
fn synthetic_account_add_remove_preserve_typed_records_without_exec_ancestry() {
    let mut f = Feed::new();
    for (serial, kind) in [(21, "ADD_USER"), (22, "DEL_USER"), (23, "USER_MGMT")] {
        f.line(&format!("type={kind} msg=audit(1700000000.123:{serial}): pid=8 uid=0 auid=1000 msg='op=account acct=\"fixture-user\" exe=\"/usr/sbin/useradd\" res=success'"));
    }
    f.finish();
    assert_eq!(f.out.len(), 3);
    for (i, kind) in ["ADD_USER", "DEL_USER", "USER_MGMT"].iter().enumerate() {
        let data = f.data(i);
        assert!(data.get("record_types").and_then(Value::as_array).unwrap().iter().any(|v| v.as_str() == Some(*kind)));
        assert_eq!(data.get("ancestry").and_then(Value::as_str), Some("unknown"));
        assert_eq!(data.get("native_origin_verified").and_then(Value::as_bool), Some(false));
    }
}

/// `native_origin_verified` follows the tail's custody verdict for every record of a group
/// (`LineContext::origin_verified`): true only when all of them were read in verified root
/// custody, so one record read otherwise clears it.
#[test]
fn native_origin_verified_follows_the_custody_of_every_record_of_the_group() {
    let verified = |f: &mut Feed, text: &str, origin: bool| {
        let events = f.c.consume(&LineContext { origin_verified: origin, ..ctx(f.offset, f.now) }, text.as_bytes()).unwrap();
        f.offset += text.len() as u64 + 1;
        f.out.extend(events);
    };
    let flag = |f: &Feed, i: usize| f.data(i).get("native_origin_verified").and_then(Value::as_bool);
    // sudo's own denial record (USER_CMD res=failed), written alone, read in root custody.
    let denied = "type=USER_CMD msg=audit(1700000000.200:31): pid=9 uid=1001 auid=1001 ses=4 msg='cwd=\"/\" cmd=6964 exe=\"/usr/bin/sudo\" terminal=pts/0 res=failed'";
    let mut f = Feed::new();
    verified(&mut f, denied, true);
    f.finish();
    assert_eq!(f.out.len(), 1);
    assert_eq!(flag(&f, 0), Some(true));
    // The same record read outside root custody (another source, or a directory not root's).
    let mut f = Feed::new();
    verified(&mut f, denied, false);
    f.finish();
    assert_eq!(flag(&f, 0), Some(false));
    // An exec group: every record verified, then one record of the group not.
    for (last, expected) in [(true, true), (false, false)] {
        let mut f = Feed::new();
        verified(&mut f, &syscall(40), true);
        verified(&mut f, &cwd(40, "/"), true);
        verified(&mut f, &path(40, 0, "/usr/bin/sudo", 7), true);
        verified(&mut f, &proctitle(40, &["sudo", "-n", "true"]), last);
        f.finish();
        assert_eq!(f.out.len(), 1);
        assert_eq!(flag(&f, 0), Some(expected), "last record verified: {last}");
    }
    // An account change (the side effect measured before the flip): flagged like any other.
    let mut f = Feed::new();
    verified(&mut f, "type=ADD_USER msg=audit(1700000000.300:50): pid=8 uid=0 auid=1000 msg='op=adding user acct=\"fixture-user\" exe=\"/usr/sbin/useradd\" res=success'", true);
    f.finish();
    assert_eq!(flag(&f, 0), Some(true));
}

#[test]
fn records_written_alone_close_at_once_and_a_real_incomplete_group_still_waits() {
    let mut f = Feed::new();
    // A lone BPF record stays open only until the end of the read.
    f.line("type=BPF msg=audit(1700000000.100:900): prog-id=12 op=UNLOAD");
    assert!(f.out.is_empty());
    // A BPF record whose call's records follow in the same read is one group, as before.
    f.line("type=BPF msg=audit(1700000000.110:901): prog-id=13 op=LOAD");
    f.line("type=SYSCALL msg=audit(1700000000.110:901): arch=c000003e syscall=321 success=yes exit=9 ppid=0 pid=1 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" key=(null)");
    f.line("type=PROCTITLE msg=audit(1700000000.110:901): proctitle=2F7362696E2F696E6974");
    // User-space messages, including the system start record, are whole events.
    f.line("type=SYSTEM_BOOT msg=audit(1700000000.120:902): pid=700 uid=0 auid=4294967295 ses=4294967295 msg=' comm=\"systemd-update-utmp\" exe=\"/usr/lib/systemd/systemd-update-utmp\" hostname=? addr=? terminal=? res=success'");
    f.line("type=SERVICE_START msg=audit(1700000000.130:903): pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit=example-a comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" hostname=? addr=? terminal=? res=success'");
    // An exec whose EXECVE never comes is incomplete: it holds the cursor and waits.
    let held_at = f.offset;
    f.line(&syscall(904));
    assert_eq!(f.finish(), Some(held_at));
    assert_eq!(f.out.len(), 4);
    let by_serial = |f: &Feed, serial: &str| (0..f.out.len()).map(|i| f.data(i)).find(|d| d.get("serial").and_then(Value::as_str) == Some(serial)).unwrap();
    let alone = by_serial(&f, "900");
    assert_eq!(alone.get("completion").and_then(Value::as_str), Some("single"));
    assert_eq!(alone.get("assembly_complete"), Some(&Value::Bool(true)));
    assert_eq!(alone.get("bpf_record").and_then(|b| b.get("op")).and_then(Value::as_str), Some("UNLOAD"));
    let joined = by_serial(&f, "901");
    assert_eq!(joined.get("completion").and_then(Value::as_str), Some("proctitle"));
    assert_eq!(types(&joined), "BPF,PROCTITLE,SYSCALL");
    assert_eq!(joined.get("assembly_complete"), Some(&Value::Bool(true)));
    assert_eq!(joined.get("bpf_record").and_then(|b| b.get("op")).and_then(Value::as_str), Some("LOAD"));
    for serial in ["902", "903"] {
        let d = by_serial(&f, serial);
        assert_eq!(d.get("completion").and_then(Value::as_str), Some("single"), "{serial}");
        assert_eq!(d.get("assembly_complete"), Some(&Value::Bool(true)), "{serial}");
    }
    let unit = by_serial(&f, "903");
    assert_eq!(unit.get("user_record").and_then(|u| u.get("unit")).and_then(Value::as_str), Some("example-a"));
    // The timeout then closes the exec as incomplete, as before.
    f.now += 2000;
    assert_eq!(f.finish(), None);
    let late = by_serial(&f, "904");
    assert_eq!(late.get("completion").and_then(Value::as_str), Some("timeout"));
    assert_eq!(late.get("assembly_complete"), Some(&Value::Bool(false)));
}

#[test]
fn a_bpf_call_split_across_two_reads_is_two_whole_groups_not_a_late_component() {
    let mut f = Feed::new();
    f.line("type=BPF msg=audit(1700000000.100:910): prog-id=14 op=LOAD");
    assert_eq!(f.finish(), None, "nothing held");
    // The next read brings the call's own records.
    f.line("type=SYSCALL msg=audit(1700000000.100:910): arch=c000003e syscall=321 success=yes exit=9 ppid=0 pid=1 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" key=(null)");
    f.line("type=PROCTITLE msg=audit(1700000000.100:910): proctitle=2F7362696E2F696E6974");
    assert_eq!(f.finish(), None);
    assert_eq!(f.out.len(), 2);
    let second = f.data(1);
    assert_eq!(second.get("completion").and_then(Value::as_str), Some("proctitle"));
    assert_eq!(second.get("assembly_complete"), Some(&Value::Bool(true)));
    assert_eq!(types(&second), "PROCTITLE,SYSCALL");
    // Marked as the rest of a call whose first record went alone: never counted.
    assert_eq!(second.get("after_lone_record"), Some(&Value::Bool(true)));
    let Value::Object(m) = &second else { panic!() };
    assert!(spud_agent::audit_coalesce::eligible(m, "proctitle", false).is_none());
}

#[test]
fn a_unit_name_is_bounded_and_cleaned() {
    let mut f = Feed::new();
    let long = "u".repeat(400);
    f.line(&format!("type=SERVICE_STOP msg=audit(1700000000.100:920): pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit={long} comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" hostname=? addr=? terminal=? res=success'"));
    f.line("type=SERVICE_STOP msg=audit(1700000000.100:921): pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit=run-r0123456789abcdef0123456789abcdef comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" hostname=? addr=? terminal=? res=success'");
    let unit = |i: usize| f.data(i).get("user_record").unwrap().get("unit").and_then(Value::as_str).unwrap().to_owned();
    assert_eq!(unit(0), "u".repeat(128));
    assert_eq!(unit(1), "[REDACTED]", "token-shaped text is scrubbed like other audit text");
}

// ------------------------------------------------- the shape of a real audit log

fn login_record(ms: u64, serial: u32) -> String {
    rec("LOGIN", ms, serial, "pid=902 uid=0 subj=unconfined old-auid=4294967295 auid=1001 tty=(none) old-ses=4294967295 ses=8 res=1")
}
/// `LOGIN, SYSCALL, PROCTITLE`: the kernel writes LOGIN inside the call that sets the login id.
fn login_group(ms: u64, serial: u32) -> Vec<String> {
    vec![
        login_record(ms, serial),
        rec("SYSCALL", ms, serial, "arch=c000003e syscall=1 success=yes exit=4 a0=8 a1=7ffd a2=4 a3=0 items=0 ppid=1 pid=902 auid=1001 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=8 comm=\"sshd\" exe=\"/usr/sbin/sshd\" key=(null)"),
        rec("PROCTITLE", ms, serial, "proctitle=73736864"),
    ]
}
fn single_at(ms: u64, serial: u32) -> String {
    rec("USER_START", ms, serial, "pid=903 uid=0 auid=1001 ses=8 msg='op=PAM:session_open acct=\"user1\" exe=\"/usr/sbin/sshd\" hostname=192.0.2.1 addr=192.0.2.1 terminal=ssh res=success'")
}
fn completion(d: &Value) -> String {
    d.get("completion").and_then(Value::as_str).unwrap_or("?").to_owned()
}
fn set_of(d: &Value) -> Option<&'static str> {
    let Value::Object(m) = d else { return None };
    spud_agent::audit_coalesce::eligible(m, &completion(d), spud_agent::audit_coalesce::exec_call(m)).map(|c| c.name)
}

#[test]
fn the_daemons_group_shapes_close_by_their_proctitle_complete_with_nothing_late() {
    let mut f = Feed::new();
    let mut log = Vec::new();
    log.extend(command_group(T, 1, None));
    log.extend(file_group(T + 1, 2));
    log.extend(login_group(T + 2, 3));
    log.extend(command_group(T + 3, 4, Some("0000000000002000")));
    log.push(rec("BPF", T + 4, 5, "prog-id=31 op=LOAD"));
    log.push(single_at(T + 5, 6));
    log.extend(command_group(T + 6, 7, Some("0000000000003000")));
    for l in &log {
        f.line(l);
    }
    assert_eq!(f.finish(), None, "nothing left open");
    let got: Vec<(String, String, bool, Option<&str>)> = (0..f.out.len())
        .map(|i| {
            let d = f.data(i);
            (completion(&d), types(&d), d.get("assembly_complete") == Some(&Value::Bool(true)), set_of(&d))
        })
        .collect();
    let want = [
        ("proctitle", "CWD,EXECVE,PATH,PROCTITLE,SYSCALL", true, Some("command")),
        ("proctitle", "CWD,PATH,PROCTITLE,SYSCALL", true, Some("syscall")),
        ("proctitle", "LOGIN,PROCTITLE,SYSCALL", true, Some("login")),
        ("proctitle", "BPRM_FCAPS,CWD,EXECVE,PATH,PROCTITLE,SYSCALL", true, Some("command")),
        ("single", "USER_START", true, Some("session")),
        ("proctitle", "BPRM_FCAPS,CWD,EXECVE,PATH,PROCTITLE,SYSCALL", true, Some("command")),
        ("single", "BPF", true, Some("bpf")),
    ];
    let got: Vec<(&str, &str, bool, Option<&str>)> = got.iter().map(|(a, b, c, d)| (a.as_str(), b.as_str(), *c, *d)).collect();
    assert_eq!(got, want);
    // The capability record's content is in the event (and so in the identity).
    let fcaps = |i: usize| f.data(i).get("bprm_fcaps").cloned().unwrap();
    assert_eq!(fcaps(3).get("fp").and_then(Value::as_str), Some("0000000000002000"));
    assert_ne!(fcaps(3), fcaps(5));
    assert_eq!(f.data(3).get("decode_errors").and_then(Value::as_u64), Some(0));
    // The login group carries the login and the call's own record.
    let login = f.data(2);
    assert_eq!(login.get("process").unwrap().get("syscall").and_then(Value::as_u64), Some(1));
    assert!(login.get("user_record").is_some());
    // And what the LOGIN record changed.
    assert_eq!(
        text(login.get("login_record").unwrap()),
        r#"{"auid":1001,"old_auid":4294967295,"old_ses":4294967295,"res":"success","ses":8,"tty":"(none)"}"#
    );
    // The enriched part after the separator is never read.
    assert!(f.out.iter().all(|e| !String::from_utf8_lossy(e.encoded()).contains("unset")));
}

#[test]
fn an_eoe_feed_still_closes_by_eoe_and_an_eoe_after_its_proctitle_is_never_late() {
    let mut f = Feed::new();
    // The kernel's stream: PROCTITLE then EOE.
    for l in command_group(T, 1, None) {
        f.line(&l);
    }
    f.line(&rec("EOE", T, 1, ""));
    assert_eq!(f.out.len(), 1);
    let d = f.data(0);
    assert_eq!((completion(&d).as_str(), types(&d).as_str()), ("eoe", "CWD,EOE,EXECVE,PATH,PROCTITLE,SYSCALL"));
    assert_eq!(d.get("assembly_complete"), Some(&Value::Bool(true)));
    assert_eq!(set_of(&d), Some("command"));
    // Another group's record comes between a PROCTITLE and its EOE: the group closes
    // by its PROCTITLE and the EOE is taken in silently.
    for l in file_group(T + 10, 2) {
        f.line(&l);
    }
    f.line(&single_at(T + 11, 3));
    f.line(&rec("EOE", T + 10, 2, ""));
    // A second EOE for it, and a record after a closed group, are late evidence.
    f.line(&rec("EOE", T + 10, 2, ""));
    f.finish();
    let completions: Vec<String> = (0..f.out.len()).map(|i| completion(&f.data(i))).collect();
    assert_eq!(completions, ["eoe", "proctitle", "single", "late_component"]);
    // An EOE that never had a group is an orphan, never a complete chain.
    let mut f = Feed::new();
    f.line(&eoe(30));
    assert_eq!(completion(&f.data(0)), "orphan_eoe");
    assert_eq!(f.data(0).get("assembly_complete"), Some(&Value::Bool(false)));
    // A missing PATH is incomplete under EOE too.
    let mut f = Feed::new();
    let mut g = command_group(T, 40, None);
    g.remove(4);
    for l in &g {
        f.line(l);
    }
    f.line(&rec("EOE", T, 40, ""));
    assert_eq!(completion(&f.data(0)), "eoe");
    assert_eq!(f.data(0).get("assembly_complete"), Some(&Value::Bool(false)));
}

#[test]
fn what_a_group_declares_must_be_there_when_its_proctitle_comes() {
    // items=2 but one PATH: closed at once (nothing follows PROCTITLE), incomplete.
    let mut f = Feed::new();
    let mut g = command_group(T, 1, None);
    g.remove(4);
    for l in &g {
        f.line(l);
    }
    f.finish();
    let d = f.data(0);
    assert_eq!(completion(&d), "proctitle");
    assert_eq!(d.get("assembly_complete"), Some(&Value::Bool(false)));
    assert_eq!((d.get("paths_declared").and_then(Value::as_u64), d.get("paths_read").and_then(Value::as_u64)), (Some(2), Some(1)));
    assert_eq!(set_of(&d), None);
    // argc=3 with two arguments: incomplete.
    let mut f = Feed::new();
    let g: Vec<String> = command_group(T, 2, None).into_iter().map(|l| l.replace("argc=2", "argc=3")).collect();
    for l in &g {
        f.line(l);
    }
    f.finish();
    assert_eq!(f.data(0).get("args_complete"), Some(&Value::Bool(false)));
    assert_eq!(f.data(0).get("assembly_complete"), Some(&Value::Bool(false)));
    // Arguments split over two EXECVE records, one of them in pieces: complete once all came.
    let mut f = Feed::new();
    f.line(&call(T, 3, 59, 0));
    f.line(&rec("EXECVE", T, 3, "argc=3 a0=\"tool\" a1_len=10 a1[0]=\"hello\""));
    f.line(&rec("EXECVE", T, 3, "a1[1]=\"world\" a2=\"-q\""));
    f.line(&title(T, 3));
    f.finish();
    let d = f.data(0);
    assert_eq!(d.get("assembly_complete"), Some(&Value::Bool(true)), "{}", text(&d));
    assert_eq!(d.get("argv").unwrap().get("split_args"), Some(&Value::Bool(true)));
    assert!(d.get("paths_declared").is_none());
}

#[test]
fn a_login_is_one_event_with_its_call_and_a_lone_one_is_whole_without_waiting_two_seconds() {
    // LOGIN alone: a record of another serial 500 ms newer by the log's clock closes it
    // at once (the read has not ended, no receipt time has passed).
    let mut f = Feed::new();
    f.line(&login_record(T, 1));
    f.line(&single_at(T + 100, 2));
    assert_eq!(f.out.len(), 1, "100 ms later: still waiting for its SYSCALL");
    f.line(&single_at(T + 500, 3));
    assert_eq!(f.out.len(), 3);
    let d = f.data(1);
    assert_eq!((completion(&d).as_str(), types(&d).as_str()), ("single", "LOGIN"));
    assert_eq!(d.get("assembly_complete"), Some(&Value::Bool(true)));
    assert_eq!(set_of(&d), None, "a login is never counted");
    // At the end of a read that reached the end of the file it is closed too.
    let mut f = Feed::new();
    f.line(&login_record(T, 1));
    assert_eq!(f.finish(), None);
    assert_eq!(completion(&f.data(0)), "single");
    // But not at the end of a read that stopped on its budget: its SYSCALL may be next.
    let mut f = Feed::new();
    f.line(&login_record(T, 1));
    let fin = f.c.finish(&FinishContext { now_ms: f.now, read_end: f.offset, budget_exhausted: true }).unwrap();
    assert!(fin.events.is_empty());
    assert_eq!(fin.hold_offset, Some(0));
    // Another group's record between the LOGIN and its SYSCALL does not split them.
    let mut f = Feed::new();
    let g = login_group(T, 5);
    f.line(&g[0]);
    f.line(&single_at(T + 3, 6));
    f.line(&g[1]);
    f.line(&g[2]);
    f.finish();
    let completions: Vec<(String, String)> = (0..f.out.len()).map(|i| (completion(&f.data(i)), types(&f.data(i)))).collect();
    assert_eq!(completions, [("single".to_owned(), "USER_START".to_owned()), ("proctitle".to_owned(), "LOGIN,PROCTITLE,SYSCALL".to_owned())]);
    // A wrong guess (its SYSCALL comes after a record 500 ms newer) gives two whole
    // events and no late component; the rest of the call is never counted.
    let mut f = Feed::new();
    let g = login_group(T, 7);
    f.line(&g[0]);
    f.line(&single_at(T + 600, 8));
    f.line(&g[1]);
    f.line(&g[2]);
    f.finish();
    let got: Vec<(String, String, bool)> = (0..f.out.len())
        .map(|i| (completion(&f.data(i)), types(&f.data(i)), f.data(i).get("assembly_complete") == Some(&Value::Bool(true))))
        .collect();
    assert_eq!(
        got,
        [
            ("single".to_owned(), "LOGIN".to_owned(), true),
            ("single".to_owned(), "USER_START".to_owned(), true),
            ("proctitle".to_owned(), "PROCTITLE,SYSCALL".to_owned(), true),
        ]
    );
    assert_eq!(f.data(2).get("after_lone_record"), Some(&Value::Bool(true)));
    assert_eq!(set_of(&f.data(2)), None);
}

#[test]
fn interleaved_groups_and_small_steps_back_in_serial_and_time_are_complete() {
    let mut f = Feed::new();
    // Group 1's first record, then 269 lines of other groups, then the rest of group 1.
    let g1 = command_group(T, 1, None);
    f.line(&g1[0]);
    let mut foreign = 0;
    let mut serial = 100;
    while foreign < 269 {
        for l in file_group(T + 10, serial) {
            f.line(&l);
            foreign += 1;
        }
        serial += 1;
    }
    for l in &g1[1..] {
        f.line(l);
    }
    // Serial and time going back between consecutive groups (by 90 ms), interleaved pairs.
    let a = command_group(T + 1000, 300, None);
    let b = command_group(T + 910, 299, None);
    for (x, y) in a.iter().zip(&b) {
        f.line(x);
        f.line(y);
    }
    f.finish();
    assert_eq!(f.out.len(), serial as usize - 100 + 3);
    for i in 0..f.out.len() {
        let d = f.data(i);
        assert_eq!(completion(&d), "proctitle", "{}", text(&d));
        assert_eq!(d.get("assembly_complete"), Some(&Value::Bool(true)), "{}", text(&d));
    }
    assert!(f.out.iter().any(|e| e.to_value().unwrap().get("data").unwrap().get("serial").and_then(Value::as_str) == Some("1")));
}

#[test]
fn a_group_without_proctitle_times_out_by_the_logs_clock_not_by_how_many_lines_came() {
    // A backlog read in one go: receipt time does not move.
    let mut f = Feed::new();
    f.line(&call(T, 1, 59, 0));
    // Twenty other groups within 1.9 s of log time: group 1 stays open.
    for i in 0..20u32 {
        for l in file_group(T + 95 * u64::from(i), 10 + i) {
            f.line(&l);
        }
    }
    assert_eq!(f.out.len(), 19, "the last one waits for the next record");
    assert!((0..f.out.len()).all(|i| completion(&f.data(i)) == "proctitle"));
    // A record 2 s newer than group 1 closes it, incomplete, at once.
    f.line(&single_at(T + 2000, 50));
    let completions: Vec<String> = (19..f.out.len()).map(|i| completion(&f.data(i))).collect();
    assert_eq!(completions, ["proctitle", "timeout", "single"]);
    // A late record of it is late evidence.
    f.line(&title(T, 1));
    assert_eq!(completion(&f.data(f.out.len() - 1)), "late_component");
    // A live log with nothing more: receipt time, once the read reached the end.
    let mut f = Feed::new();
    f.line(&call(T, 1, 59, 0));
    f.now += 5000;
    let fin = f.c.finish(&FinishContext { now_ms: f.now, read_end: f.offset, budget_exhausted: true }).unwrap();
    assert!(fin.events.is_empty(), "more lines are waiting: not closed by receipt time");
    assert_eq!(f.finish(), None);
    assert_eq!(completion(&f.data(0)), "timeout");
}

#[test]
fn an_orphan_at_the_start_of_a_file_is_one_incomplete_event_once() {
    let inputs = private();
    let log = inputs.path().join("audit.log");
    // The file begins with the end of a group whose SYSCALL is in an older file, then a
    // group that stays open (its PROCTITLE comes later), so the next collections read
    // the orphan's window again.
    let mut head = vec![rec("CWD", T, 5, "cwd=\"/\""), rec("PROCTITLE", T, 5, "proctitle=78")];
    head.extend(file_group(T + 1, 6));
    head.push(call(T + 2, 7, 59, 0));
    head.extend(file_group(T + 3, 8));
    file(&log, lines(&head).as_bytes());
    // Kept running (the consumer is kept in memory and reads on), and restarted
    // before every collection (each loads the state and reads the held window again).
    let mut runs = Vec::new();
    for restart in [false, true] {
        let dir = private();
        file(&log, lines(&head).as_bytes());
        let open = |at| Supervisor::open(config(dir.path(), &log), at, Default::default()).unwrap();
        let mut s = open(0);
        for (k, at) in [0, 1000, 1500, 2500].into_iter().enumerate() {
            if restart {
                drop(s);
                s = open(at);
            }
            if k == 2 {
                append(&log, &lines(&[title(T + 2, 7)]));
            }
            tick(&mut s, at);
        }
        let events = audit_events(&s);
        let got: Vec<(String, String)> =
            events.iter().map(|d| (d.get("serial").and_then(Value::as_str).unwrap().to_owned(), completion(d))).collect();
        let want = [("5", "orphan_proctitle"), ("6", "proctitle"), ("8", "proctitle"), ("7", "proctitle")];
        assert_eq!(got, want.map(|(a, b)| (a.to_owned(), b.to_owned())));
        assert_eq!(events[0].get("assembly_complete"), Some(&Value::Bool(false)));
        let reread = state::counter(s.db(), "audit_exec_reread_suppressed").unwrap();
        if restart {
            assert!(reread >= 2, "a restart reads the held window again and sends nothing twice");
        } else {
            assert_eq!(reread, 0, "kept in memory, nothing is read twice");
        }
        assert_eq!(state::counter(s.db(), "audit_exec_closed_proctitle").unwrap(), 3);
        assert_eq!(state::counter(s.db(), "audit_exec_closed_orphan_proctitle").unwrap(), 1);
        runs.push(events);
    }
    assert_eq!(runs[0], runs[1], "the same events, byte for byte");
}

#[test]
fn the_rest_of_a_call_read_by_the_next_collection_is_still_marked_and_never_counted() {
    let inputs = private();
    let dir = private();
    let log = inputs.path().join("audit.log");
    let g = login_group(T, 9);
    file(&log, lines(&[g[0].clone()]).as_bytes());
    // The position table as the version before this one wrote it (no `leads`).
    {
        let db = state::open_state(dir.path(), 0).unwrap();
        db.execute_batch("CREATE TABLE endpoint_audit_exec_read(source TEXT PRIMARY KEY,epoch INTEGER NOT NULL,read_end INTEGER NOT NULL) WITHOUT ROWID;").unwrap();
    }
    let mut s = Supervisor::open(config(dir.path(), &log), 0, Default::default()).unwrap();
    // The read ends at the end of the file right after the LOGIN: taken as written alone.
    tick(&mut s, 0);
    let events = audit_events(&s);
    assert_eq!(events.len(), 1);
    assert_eq!((completion(&events[0]).as_str(), types(&events[0]).as_str()), ("single", "LOGIN"));
    // The call's records come in the next collection (after a restart, too).
    drop(s);
    let mut s = Supervisor::open(config(dir.path(), &log), 1000, Default::default()).unwrap();
    append(&log, &lines(&g[1..]));
    tick(&mut s, 1000);
    let events = audit_events(&s);
    assert_eq!(events.len(), 2);
    let rest = &events[1];
    assert_eq!((completion(rest).as_str(), types(rest).as_str()), ("proctitle", "PROCTITLE,SYSCALL"));
    assert_eq!(rest.get("assembly_complete"), Some(&Value::Bool(true)));
    assert_eq!(rest.get("after_lone_record"), Some(&Value::Bool(true)));
    assert_eq!(set_of(rest), None);
    assert_eq!(state::counter(s.db(), "audit_exec_closed_late_component").unwrap(), 0);
}

/// How the log is rotated.
#[derive(Clone, Copy, Debug)]
enum Rotation {
    /// Renamed to `audit.log.1`, a new file started (the audit daemon's own way).
    Rename,
    /// Copied to `audit.log.1`, then truncated in place (`copytruncate`).
    CopyTruncate,
}
/// Where the agent stops (and starts again from its state).
#[derive(Clone, Copy, Debug, PartialEq)]
enum StopAt {
    Never,
    /// After a collection that left a group open, before the log is rotated.
    BeforeRotation,
    /// After the first collection that read the rotated file and the new one, while
    /// the group is still open (the cursor is then held in the rotated file).
    AfterRotation,
}

/// A group whose first records are in the file before a rotation and whose last
/// ones begin the new file: one complete event, no timeout, no orphan, no gap, with a
/// stop on either side of the rotation.
fn split_by_rotation(how: Rotation, stop: StopAt) -> Vec<Value> {
    let inputs = private();
    let dir = private();
    let log = inputs.path().join("audit.log");
    let g2 = command_group(T + 10, 2, None);
    let mut before = command_group(T, 1, None);
    before.extend(g2[..3].iter().cloned());
    file(&log, lines(&before).as_bytes());
    let open = |at| Supervisor::open(config(dir.path(), &log), at, Default::default()).unwrap();
    let mut s = open(0);
    tick(&mut s, 0);
    let held = spud_agent::tail::health(s.db(), "x").unwrap();
    assert!(held.offset > 0 && held.offset < lines(&before).len() as u64, "held at the open group");
    if stop == StopAt::BeforeRotation {
        drop(s);
        s = open(100);
    }
    let rotated = inputs.path().join("audit.log.1");
    let mut after = vec![g2[3].clone()];
    after.extend(file_group(T + 20, 3));
    match how {
        Rotation::Rename => {
            std::fs::rename(&log, &rotated).unwrap();
            file(&log, lines(&after).as_bytes());
        }
        Rotation::CopyTruncate => {
            std::fs::copy(&log, &rotated).unwrap();
            std::fs::set_permissions(&rotated, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::OpenOptions::new().write(true).truncate(true).open(&log).unwrap();
            append(&log, &lines(&after));
        }
    }
    // Collections a turn apart (900 ms with the turn's slack), inside the group's 2 s.
    tick(&mut s, 900);
    // The group is still open: the cursor stays in the rotated file.
    let rotated_inode = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&rotated).unwrap());
    assert_eq!(spud_agent::tail::health(s.db(), "x").unwrap().inode, Some(rotated_inode), "{how:?} {stop:?}");
    if stop == StopAt::AfterRotation {
        drop(s);
        s = open(1000);
    }
    append(&log, &lines(&g2[4..]));
    tick(&mut s, 1800);
    tick(&mut s, 4000);
    assert_eq!(state::counter(s.db(), "gaps_tail").unwrap(), 0, "{how:?} {stop:?}");
    assert_eq!(state::counter(s.db(), "audit_exec_carried_across_rotation").unwrap(), 1, "{how:?} {stop:?}");
    let current = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&log).unwrap());
    let h = spud_agent::tail::health(s.db(), "x").unwrap();
    assert_eq!((h.inode, h.offset), (Some(current), std::fs::metadata(&log).unwrap().len()), "{how:?} {stop:?}");
    audit_events(&s)
}

#[test]
fn a_group_split_by_a_rotation_is_one_complete_event_with_a_stop_on_either_side() {
    let mut runs = Vec::new();
    for how in [Rotation::Rename, Rotation::CopyTruncate] {
        for stop in [StopAt::Never, StopAt::BeforeRotation, StopAt::AfterRotation] {
            let events = split_by_rotation(how, stop);
            let got: Vec<(String, String, bool)> = events
                .iter()
                .map(|d| {
                    (
                        d.get("serial").and_then(Value::as_str).unwrap().to_owned(),
                        completion(d),
                        d.get("assembly_complete") == Some(&Value::Bool(true)),
                    )
                })
                .collect();
            let want = [("1", "proctitle", true), ("3", "proctitle", true), ("2", "proctitle", true)];
            assert_eq!(got, want.map(|(a, b, c)| (a.to_owned(), b.to_owned(), c)), "{how:?} {stop:?}");
            // The carried group is the one it would have been in a single file.
            assert_eq!(types(&events[2]), "CWD,EXECVE,PATH,PROCTITLE,SYSCALL");
            assert_eq!(events[2].get("records").and_then(Value::as_u64), Some(6));
            runs.push(events);
        }
    }
    // With or without a stop the events are the same, byte for byte (the rotated
    // copy is another file: its events differ from the renamed one only where the
    // carried group starts, which is the same offset).
    for r in &runs[1..3] {
        assert_eq!(r, &runs[0]);
    }
    for r in &runs[4..6] {
        assert_eq!(r, &runs[3]);
    }
}

#[test]
fn a_kept_consumer_is_refused_when_the_bytes_it_holds_changed_and_the_state_is_read_again() {
    let inputs = private();
    let dir = private();
    let log = inputs.path().join("audit.log");
    let g = command_group(T, 1, None);
    file(&log, lines(&g[..5]).as_bytes());
    let mut s = Supervisor::open(config(dir.path(), &log), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    assert!(audit_events(&s).is_empty(), "the group is open and held in memory");
    // The open group's argument record is rewritten in place (same length), then its
    // last record comes. The kept consumer holds the old bytes: it is refused, and
    // the group is read again from the file as it is now.
    let text = std::fs::read_to_string(&log).unwrap().replace("a1=\"-q\"", "a1=\"-z\"");
    std::fs::write(&log, text).unwrap();
    append(&log, &lines(&g[5..]));
    tick(&mut s, 900);
    let events = audit_events(&s);
    assert_eq!(events.len(), 1);
    assert_eq!(text_of(events[0].get("argv").unwrap().get("args").unwrap()), r#"["tool","-z"]"#);
    assert_eq!(events[0].get("assembly_complete"), Some(&Value::Bool(true)));
}
fn text_of(v: &Value) -> String {
    spud_proto::canonical::to_string(v)
}

/// The other kernel records: written alone (closed at once), leading a call (alone or
/// with its records, never waiting out the timeout), or part of the call's own records.
#[test]
fn other_kernel_records_close_alone_or_with_their_call_and_never_wait_for_the_timeout() {
    let lead = |kind: &str, serial: u32, body: &str| rec(kind, T, serial, body);
    let leads = [
        ("CONFIG_CHANGE", "auid=1000 ses=7 subj=unconfined op=add_rule key=\"exec\" list=4 res=1"),
        ("NETFILTER_CFG", "table=filter family=2 entries=4 op=replace pid=900 subj=unconfined comm=\"tool\""),
        ("AVC", "avc:  denied  { read } for  pid=900 comm=\"tool\" name=\"x\" dev=\"sda1\" ino=5 scontext=a tcontext=b tclass=file permissive=0"),
        ("ANOM_PROMISCUOUS", "dev=eth0 prom=256 old_prom=0 auid=1000 uid=0 gid=0 ses=7"),
        ("ANOM_LINK", "op=linkat ppid=1 pid=900 auid=1000 uid=0 gid=0 euid=0 ses=7 comm=\"tool\" exe=\"/usr/bin/tool\" res=0"),
        ("MAC_STATUS", "enforcing=1 old_enforcing=0 auid=1000 ses=7 enabled=1 old-enabled=1 lsm=selinux res=1"),
        ("MAC_POLICY_LOAD", "auid=1000 ses=7 lsm=selinux res=1"),
        ("SECCOMP", "auid=1000 uid=0 gid=0 ses=7 pid=900 comm=\"tool\" exe=\"/usr/bin/tool\" sig=31 arch=c000003e syscall=2 compat=0 ip=0x1 code=0x0"),
        ("TIME_INJOFFSET", "sec=1 nsec=0"),
        ("TIME_ADJNTPVAL", "op=offset old=0 new=1"),
    ];
    for (n, (kind, body)) in leads.iter().enumerate() {
        let serial = 10 + n as u32 * 2;
        // Alone: whole and complete as soon as a record 500 ms newer is read.
        let mut f = Feed::new();
        f.line(&lead(kind, serial, body));
        f.line(&single_at(T + 500, serial + 1));
        let d = f.data(0);
        assert_eq!((completion(&d).as_str(), types(&d).as_str()), ("single", *kind), "{kind}");
        assert_eq!(d.get("assembly_complete"), Some(&Value::Bool(true)), "{kind}");
        assert_eq!(set_of(&d), None, "{kind} is never counted");
        // Alone at the end of a read: whole, no timeout either.
        let mut f = Feed::new();
        f.line(&lead(kind, serial, body));
        f.finish();
        assert_eq!(completion(&f.data(0)), "single", "{kind}");
        // With its call: one group, closed by the call's PROCTITLE.
        let mut f = Feed::new();
        f.line(&lead(kind, serial, body));
        f.line(&call(T, serial, 44, 0));
        f.line(&title(T, serial));
        f.finish();
        assert_eq!(f.out.len(), 1, "{kind}");
        let d = f.data(0);
        assert_eq!(completion(&d), "proctitle", "{kind}");
        let mut want = [*kind, "PROCTITLE", "SYSCALL"];
        want.sort_unstable();
        assert_eq!(types(&d), want.join(","), "{kind}");
        assert_eq!(set_of(&d), None, "{kind} is never counted");
    }
    // Several AVC records lead one call, or stand alone together.
    let avc = leads[2].1;
    let mut f = Feed::new();
    f.line(&lead("AVC", 40, avc));
    f.line(&lead("AVC", 40, avc));
    f.line(&single_at(T + 500, 41));
    assert_eq!((completion(&f.data(0)).as_str(), types(&f.data(0)).as_str()), ("single", "AVC"));
    assert_eq!(f.data(0).get("records").and_then(Value::as_u64), Some(2));
    // Records the kernel gives a serial of their own: closed at once.
    for (kind, body) in [
        ("ANOM_ABEND", "auid=1000 uid=1000 gid=1000 ses=7 pid=900 comm=\"tool\" exe=\"/usr/bin/tool\" sig=11 res=1"),
        ("NETFILTER_PKT", "mark=0x0 saddr=192.0.2.1 daddr=192.0.2.2 proto=6"),
        ("ANOM_LOGIN_FAILURES", "pid=903 uid=0 auid=1001 ses=8 msg='op=login acct=\"user1\" exe=\"/usr/bin/login\" res=success'"),
    ] {
        let mut f = Feed::new();
        f.line(&lead(kind, 50, body));
        assert_eq!(f.out.len(), 1, "{kind}");
        assert_eq!((completion(&f.data(0)).as_str(), types(&f.data(0)).as_str()), ("single", kind));
        assert_eq!(f.data(0).get("assembly_complete"), Some(&Value::Bool(true)), "{kind}");
        assert_eq!(set_of(&f.data(0)), None, "{kind} is never counted");
    }
    // KERN_MODULE is written with the call's records, after its SYSCALL: one group.
    let mut f = Feed::new();
    f.line(&call(T, 60, 313, 0));
    f.line(&lead("KERN_MODULE", 60, "name=\"dummy\""));
    f.line(&title(T, 60));
    f.finish();
    assert_eq!(f.out.len(), 1);
    assert_eq!((completion(&f.data(0)).as_str(), types(&f.data(0)).as_str()), ("proctitle", "KERN_MODULE,PROCTITLE,SYSCALL"));
}

/// An over-long line behind an open group (which holds the cursor before it) is one gap,
/// however often the held window is read again: kept running, or restarted before every
/// collection.
#[test]
fn an_oversized_line_read_again_behind_a_held_group_is_one_gap() {
    let inputs = private();
    let log = inputs.path().join("audit.log");
    let long = format!("type=USER_CMD msg=audit({}.000:90): {}", T + 1, "x".repeat(70_000));
    let head = [call(T, 7, 59, 0), long, rec("CWD", T + 2, 91, "cwd=\"/\"")];
    let gaps_of = |s: &Supervisor| -> i64 {
        s.db().query_row("SELECT count(*) FROM gaps WHERE reason='oversized_line_skipped'", [], |r| r.get(0)).unwrap()
    };
    for restart in [false, true] {
        let dir = private();
        file(&log, lines(&head).as_bytes());
        let open = |at| Supervisor::open(config(dir.path(), &log), at, Default::default()).unwrap();
        let mut s = open(0);
        for at in [0, 1000, 1500] {
            if restart {
                drop(s);
                s = open(at);
            }
            tick(&mut s, at);
        }
        assert!(s.db().query_row("SELECT count(*) FROM endpoint_audit_exec", [], |r| r.get::<_, i64>(0)).unwrap() >= 1, "the group is still open");
        assert_eq!(gaps_of(&s), 1, "restart {restart}");
        assert_eq!(state::counter(s.db(), "tail_oversized_lines_skipped").unwrap(), 1, "restart {restart}");
        let again = state::counter(s.db(), "tail_oversized_reread_suppressed").unwrap();
        assert!(if restart { again >= 1 } else { again == 0 }, "restart {restart}: {again}");
    }
}
