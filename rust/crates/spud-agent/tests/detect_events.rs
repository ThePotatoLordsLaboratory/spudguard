//! Records meant for detection: the `detect` source option, the argument
//! policy option, the group ids and the promiscuous-mode record of the audit
//! assembly, and the shared fixture of what the agent really emits
//! (`tests/fixtures/detect_events.jsonl`). Every fixture is synthetic.
#![forbid(unsafe_code)]
use spud_agent::{
    audit_exec::{ArgvMode, AuditExecConsumer},
    clock::ManualClock,
    event::{AgentEvent, Route, Source},
    fim_watch::{FimPack, PackConfig, RootKind, RootSpec},
    journal::{NativeItem, NativeJournalReader, project_native},
    journal_helper::{HelperConfig, Initial, JournalHelper},
    package_owner::OwnerConfig,
    state,
    supervisor::{Config, Kind, SourceConfig},
    tail::{FinishContext, LineConsumer, LineContext, LinesConsumer},
};
use spud_proto::{Map, Value};
use std::{os::unix::fs::PermissionsExt, path::Path, sync::Arc};

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

// ------------------------------------------------------------- configuration

fn source(id: &str, kind: Kind) -> SourceConfig {
    SourceConfig {
        argv_mode: Default::default(),
        id: id.into(),
        kind,
        path: None,
        expected_uid: spud_store::fs::current_uid(),
        boot_id: String::new(),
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
fn config(state: &Path, sources: Vec<SourceConfig>) -> Config {
    Config {
        state_dir: state.into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources,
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
fn log_file(dir: &Path, name: &str) -> std::path::PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, b"").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p
}

#[test]
fn detect_and_the_lighter_argument_policy_have_one_toml_spelling_and_default_off() {
    let plain: SourceConfig = toml::from_str("id='a'\nkind='audit_exec'\npath='/tmp/audit.log'\nboot_id='b'\n").unwrap();
    assert!(!plain.detect);
    assert_eq!(plain.argv_mode, ArgvMode::Strict);
    let on: SourceConfig =
        toml::from_str("id='a'\nkind='audit_exec'\npath='/tmp/audit.log'\nboot_id='b'\ndetect=true\nargv='pattern'\n")
            .unwrap();
    assert!(on.detect);
    assert_eq!(on.argv_mode, ArgvMode::Pattern);
    let long: SourceConfig =
        toml::from_str("id='a'\nkind='audit_exec'\npath='/tmp/audit.log'\nboot_id='b'\nargv_mode='pattern'\n").unwrap();
    assert_eq!(long.argv_mode, ArgvMode::Pattern);
    // Both spellings together, or an unknown value, are refused.
    assert!(
        toml::from_str::<SourceConfig>("id='a'\nkind='audit_exec'\nargv='pattern'\nargv_mode='strict'\n").is_err()
    );
    assert!(toml::from_str::<SourceConfig>("id='a'\nkind='audit_exec'\nargv='loose'\n").is_err());
}

#[test]
fn detect_is_valid_only_for_the_three_kinds_that_have_a_detecting_route() {
    let dir = private();
    let log = log_file(dir.path(), "x.log");
    let state = private();
    let mut kinds = vec![
        (Kind::NativeJournal, true),
        (Kind::FimExtended, true),
        (Kind::AuditExec, true),
        (Kind::Tail, false),
        (Kind::JournalImport, false),
        (Kind::Audit, false),
    ];
    kinds.push((Kind::Fim, false));
    for (kind, allowed) in kinds {
        let mut s = source("s", kind.clone());
        if !matches!(kind, Kind::NativeJournal | Kind::FimExtended) {
            s.path = Some(log.clone());
        }
        if matches!(kind, Kind::Audit | Kind::AuditExec) {
            s.boot_id = "boot0".into();
        }
        if kind == Kind::Fim {
            s.root = Some(dir.path().to_path_buf());
            s.root_id = "r".into();
            s.interval_ms = 60_000;
        }
        config(state.path(), vec![s.clone()]).validate().unwrap_or_else(|e| panic!("{kind:?} without detect: {e}"));
        s.detect = true;
        assert_eq!(config(state.path(), vec![s]).validate().is_ok(), allowed, "{kind:?}");
    }
}

#[test]
fn a_remote_policy_cannot_turn_detect_or_the_lighter_argument_policy_on() {
    let dir = private();
    let log = log_file(dir.path(), "audit.log");
    let state = private();
    let mut journal = source("j", Kind::NativeJournal);
    let mut fim = source("f", Kind::FimExtended);
    let mut audit = source("a", Kind::AuditExec);
    audit.path = Some(log);
    audit.boot_id = "boot0".into();
    let local = config(state.path(), vec![journal.clone(), fim.clone(), audit.clone()]);
    local.validate().unwrap();
    // The same sources: fine. Fewer sources: fine.
    local.narrow(&local).unwrap();
    local.narrow(&config(state.path(), vec![audit.clone()])).unwrap();
    // Each source asked to detect, or (audit_exec) to send arguments: refused.
    let (mut j, mut f, mut a, mut p) = (journal.clone(), fim.clone(), audit.clone(), audit.clone());
    j.detect = true;
    f.detect = true;
    a.detect = true;
    p.argv_mode = ArgvMode::Pattern;
    for (name, changed) in [("journal", j), ("fim", f), ("audit", a), ("argv", p)] {
        let id = changed.id.clone();
        let mut sources: Vec<SourceConfig> =
            [&journal, &fim, &audit].into_iter().filter(|s| s.id != id).cloned().collect();
        sources.push(changed);
        let candidate = config(state.path(), sources);
        candidate.validate().unwrap();
        assert!(local.narrow(&candidate).is_err(), "{name} was accepted");
    }
    // A host that itself detects can be narrowed to the same source, but a
    // candidate cannot add detection to a source that the ceiling had without.
    journal.detect = true;
    fim.detect = true;
    audit.detect = true;
    audit.argv_mode = ArgvMode::Pattern;
    let detecting = config(state.path(), vec![journal, fim, audit]);
    detecting.validate().unwrap();
    detecting.narrow(&detecting).unwrap();
    assert!(local.narrow(&detecting).is_err());
}

// ------------------------------------------------------------------- journal

const SCRIPT: &str = r#"#!/bin/sh
PATH=/usr/bin:/bin; export PATH
D=$(dirname "$0")
cf=""; cur=""; lines=""; follow=0
for a in "$@"; do case "$a" in
  --cursor-file=*) cf="${a#--cursor-file=}";;
  --cursor=*) cur="${a#--cursor=}";;
  --lines=*) lines="${a#--lines=}";;
  --follow) follow=1;;
esac; done
[ "$1" = "--selftest" ] && exit 0
J="$D/journal.jsonl"
min=-1
if [ -n "$cur" ]; then
  min=$(printf '%s' "$cur" | sed -n 's/.*i=\([0-9][0-9]*\).*/\1/p')
elif [ -n "$cf" ] && [ -s "$cf" ]; then
  n=$(sed -n 's/.*i=\([0-9][0-9]*\).*/\1/p' "$cf"); min=$((n+1))
elif [ "$lines" = "all" ]; then min=0; fi
if [ "$min" -ge 0 ]; then
  awk -v min="$min" 'BEGIN{n=0} { if (match($0,/i=[0-9]+/)) { n=substr($0,RSTART+2,RLENGTH-2)+0 } if (n>=min) { print; fflush() } }' "$J"
fi
if [ "$follow" = 1 ]; then exec tail -n 0 -f "$J"; fi
"#;

/// One journal entry as journalctl prints it with `-o json`, made up.
fn entry(i: u64, comm: &str, exe: &str, unit: Option<&str>, ident: &str, message: Option<&str>) -> String {
    let unit = unit.map(|u| format!(r#""_SYSTEMD_UNIT":"{u}","#)).unwrap_or_default();
    let message = message.map_or("null".to_owned(), |m| format!("\"{m}\""));
    format!(
        r#"{{"__CURSOR":"s=fixture;i={i};b=1;m=1;t=1;x=1","_BOOT_ID":"boot0","__REALTIME_TIMESTAMP":"{rt}","_HOSTNAME":"host1","_COMM":"{comm}","_EXE":"{exe}",{unit}"_UID":"0","SYSLOG_IDENTIFIER":"{ident}","MESSAGE":{message}}}"#,
        rt = 1_700_000_000_000_000u64 + i
    )
}
fn journal_entries() -> Vec<String> {
    let sshd = |i, m| entry(i, "sshd", "/usr/sbin/sshd", Some("ssh.service"), "sshd", Some(m));
    vec![
        sshd(
            1,
            "Accepted publickey for user1 from 192.0.2.10 port 50022 ssh2: ED25519 SHA256:EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE000",
        ),
        sshd(2, "Invalid user user2 from 2001:db8::1 port 50031"),
        entry(
            3,
            "sudo",
            "/usr/bin/sudo",
            None,
            "sudo",
            Some("user1 : TTY=pts/0 ; PWD=/srv/example/work/user1 ; USER=root ; COMMAND=/usr/bin/id"),
        ),
        sshd(4, "pam_unix(sshd:session): session opened for user user1(uid=1000) by (uid=0)"),
        entry(
            5,
            "cron",
            "/usr/sbin/cron",
            Some("cron.service"),
            "CRON",
            Some("pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)"),
        ),
        entry(6, "sudo", "/usr/bin/sudo", None, "sudo", None),
        sshd(7, "Accepted publickey for user1 from 192.0.2.10 port 50023 ssh2: ED25519 SHA256:EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE000"),
    ]
}
/// Read every entry through the real helper (fake `journalctl` script).
fn helper_records() -> Vec<Vec<u8>> {
    let dir = private();
    let script = dir.path().join("journalctl");
    std::fs::write(&script, SCRIPT).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut text = journal_entries().join("\n");
    text.push('\n');
    std::fs::write(dir.path().join("journal.jsonl"), text).unwrap();
    // Run it once, retrying, so a just-written script does not race a fork (ETXTBSY).
    for _ in 0..200 {
        match std::process::Command::new(&script).arg("--selftest").env_clear().status() {
            Ok(_) => break,
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
        }
    }
    let mut cfg = HelperConfig::production(dir.path().join("journal-helper"));
    cfg.journalctl = script;
    cfg.initial = Initial::Retained;
    cfg.first_wait_ms = 3000;
    cfg.probe_timeout_ms = 5000;
    cfg.files = None;
    cfg.message_text = vec!["sshd", "sudo", "cron"];
    let clock = ManualClock::new(10_000_000);
    let mut helper = JournalHelper::new(cfg, "journal1", Arc::new(clock)).unwrap();
    let mut after: Option<String> = None;
    let mut out = Vec::new();
    for _ in 0..50 {
        if out.len() >= journal_entries().len() {
            break;
        }
        let batch = helper.read_batch(after.as_deref(), 65536, 64).unwrap();
        if let Some(NativeItem::Event(b) | NativeItem::Skip(b)) = batch.items.last() {
            after = Some(spud_agent::journal::header(b).unwrap().0);
        }
        for item in batch.items {
            if let NativeItem::Event(b) = item {
                out.push(b);
            }
        }
    }
    out
}

#[test]
fn journal_records_alert_only_when_verified_text_or_its_omission_is_carried() {
    let records = helper_records();
    assert_eq!(records.len(), journal_entries().len());
    for (n, bytes) in records.iter().enumerate() {
        let on = project_native(bytes, "journal1", 5000, true).unwrap();
        let off = project_native(bytes, "journal1", 5000, false).unwrap();
        // The route is not part of the id, and nothing else differs.
        assert_eq!(on.id(), off.id(), "record {n}");
        assert_eq!(off.route(), Route::RetainOnly);
        assert_eq!(on.route(), Route::Alert, "record {n} carries text or says it was omitted");
        assert_eq!(
            String::from_utf8_lossy(on.encoded()).replace("\"route\":\"alert\"", "\"route\":\"retain_only\""),
            String::from_utf8_lossy(off.encoded()),
            "record {n}"
        );
    }
}

// --------------------------------------------------------------------- audit

fn ctx(offset: u64, now: i64) -> LineContext<'static> {
    LineContext {
        collector_id: "audit1",
        device: 64768,
        inode: 1001,
        epoch: 1,
        start_offset: offset,
        line_sha256: "d",
        now_ms: now,
        path: Path::new("/srv/example/log/audit/audit.log"),
        origin_verified: false,
    }
}
fn feed(c: &mut AuditExecConsumer, lines: &[&str], now: i64) -> Vec<AgentEvent> {
    let mut out = Vec::new();
    let mut offset = 0;
    for l in lines {
        out.extend(c.consume(&ctx(offset, now), l.as_bytes()).unwrap());
        offset += l.len() as u64 + 1;
    }
    out
}
fn data(e: &AgentEvent) -> Map {
    e.to_value().unwrap().get("data").and_then(Value::as_object).cloned().unwrap()
}

const DASH_SYSCALL: &str = "type=SYSCALL msg=audit(1700000100.123:300): arch=c000003e syscall=59 success=yes exit=0 a0=55d a1=66e a2=77f a3=0 items=1 ppid=1 pid=4100 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm=\"dash\" exe=\"/usr/bin/dash\" key=\"defense_exec\"";
const DASH_LINES: [&str; 6] = [
    DASH_SYSCALL,
    "type=EXECVE msg=audit(1700000100.123:300): argc=2 a0=\"dash\" a1=\"/srv/example/bin/job.sh\"",
    "type=CWD msg=audit(1700000100.123:300): cwd=\"/\"",
    "type=PATH msg=audit(1700000100.123:300): item=0 name=\"/usr/bin/dash\" inode=1234 dev=fd:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL",
    "type=PROCTITLE msg=audit(1700000100.123:300): proctitle=6461736800",
    "type=EOE msg=audit(1700000100.123:300): ",
];
const PROMISC: &str = "type=ANOM_PROMISCUOUS msg=audit(1700000200.456:301): dev=eth0 prom=256 old_prom=0 auid=1000 uid=0 gid=0 ses=3";
const PROMISC_SYSCALL: &str = "type=SYSCALL msg=audit(1700000200.456:301): arch=c000003e syscall=54 success=yes exit=0 a0=3 a1=107 a2=1 a3=7ffc items=0 ppid=700 pid=701 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=3 comm=\"tcpdump\" exe=\"/usr/bin/tcpdump\" key=(null)";
const PROMISC_EOE: &str = "type=EOE msg=audit(1700000200.456:301): ";

#[test]
fn audit_detect_marks_assembled_records_and_changes_nothing_else() {
    let mut off = AuditExecConsumer::new("audit1", "boot0").unwrap();
    let mut on = AuditExecConsumer::new("audit1", "boot0").unwrap().with_detect(true);
    let a = feed(&mut off, &DASH_LINES, 1000);
    let b = feed(&mut on, &DASH_LINES, 1000);
    assert_eq!((a.len(), b.len()), (1, 1));
    assert_eq!((a[0].route(), b[0].route()), (Route::RetainOnly, Route::Alert));
    assert_eq!(a[0].id(), b[0].id());
    assert_eq!(
        String::from_utf8_lossy(b[0].encoded()).replace("\"route\":\"alert\"", "\"route\":\"retain_only\""),
        String::from_utf8_lossy(a[0].encoded())
    );
    // Evidence closed by the clock rather than by its own end is assembled too.
    let mut on = AuditExecConsumer::new("audit1", "boot0").unwrap().with_detect(true);
    assert!(feed(&mut on, &DASH_LINES[..2], 1000).is_empty());
    let f = on.finish(&FinishContext { now_ms: 9000, read_end: 0, budget_exhausted: false }).unwrap();
    assert_eq!(f.events.len(), 1);
    assert_eq!(f.events[0].route(), Route::Alert);
}

#[test]
fn audit_process_carries_the_group_ids_when_the_record_has_them() {
    let mut c = AuditExecConsumer::new("audit1", "boot0").unwrap();
    let e = feed(&mut c, &DASH_LINES, 1000);
    let d = data(&e[0]);
    let p = d.get("process").and_then(Value::as_object).unwrap();
    for key in ["uid", "gid", "euid", "suid", "fsuid", "egid", "sgid", "fsgid"] {
        assert_eq!(p.get(key).and_then(Value::as_u64), Some(0), "{key}");
    }
    // A record without them has neither member, and one that has them keeps the value.
    let other = DASH_SYSCALL.replace("sgid=0 fsgid=0", "sgid=1000 fsgid=1001").replace(":300)", ":310)");
    let mut c = AuditExecConsumer::new("audit1", "boot0").unwrap();
    let e = feed(&mut c, &[&other, "type=EOE msg=audit(1700000100.123:310): "], 1000);
    let p = data(&e[0]).get("process").and_then(Value::as_object).cloned().unwrap();
    assert_eq!((p.get("sgid").and_then(Value::as_u64), p.get("fsgid").and_then(Value::as_u64)), (Some(1000), Some(1001)));
    let bare = DASH_SYSCALL.replace(" sgid=0 fsgid=0", "").replace(":300)", ":311)");
    let mut c = AuditExecConsumer::new("audit1", "boot0").unwrap();
    let e = feed(&mut c, &[&bare, "type=EOE msg=audit(1700000100.123:311): "], 1000);
    let p = data(&e[0]).get("process").and_then(Value::as_object).cloned().unwrap();
    assert!(!p.contains_key("sgid") && !p.contains_key("fsgid"));
}

#[test]
fn argv_pattern_policy_keeps_arguments_except_secret_looking_ones() {
    let lines = [
        DASH_SYSCALL.replace(":300)", ":320)"),
        "type=EXECVE msg=audit(1700000100.123:320): argc=4 a0=\"tool\" a1=\"report\" a2=\"--password\" a3=\"hunter2\"".into(),
        "type=EOE msg=audit(1700000100.123:320): ".into(),
    ];
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let text = |c: &mut AuditExecConsumer| String::from_utf8_lossy(feed(c, &refs, 1000)[0].encoded()).into_owned();
    let strict = text(&mut AuditExecConsumer::new("audit1", "boot0").unwrap());
    let pattern = text(&mut AuditExecConsumer::new("audit1", "boot0").unwrap().with_argv_mode(ArgvMode::Pattern));
    assert!(!strict.contains("report") && strict.contains("spud-argv-strict-v2"));
    assert!(pattern.contains("report") && pattern.contains("spud-argv-v1"));
    assert!(!pattern.contains("hunter2") && !strict.contains("hunter2"));
}

#[test]
fn promiscuous_mode_is_an_audit_event_of_its_own() {
    // With the syscall record the kernel writes after it.
    let mut c = AuditExecConsumer::new("audit1", "boot0").unwrap().with_detect(true);
    let e = feed(&mut c, &[PROMISC, PROMISC_SYSCALL, PROMISC_EOE], 1000);
    assert_eq!(e.len(), 1);
    let d = data(&e[0]);
    let types: Vec<&str> = d.get("record_types").and_then(Value::as_array).unwrap().iter().filter_map(Value::as_str).collect();
    assert_eq!(types, ["ANOM_PROMISCUOUS", "EOE", "SYSCALL"]);
    let p = d.get("promiscuous").and_then(Value::as_object).unwrap();
    assert_eq!(p.get("dev").and_then(Value::as_str), Some("eth0"));
    assert_eq!((p.get("prom").and_then(Value::as_u64), p.get("old_prom").and_then(Value::as_u64)), (Some(256), Some(0)));
    for (k, v) in [("auid", 1000), ("uid", 0), ("gid", 0), ("ses", 3)] {
        assert_eq!(p.get(k).and_then(Value::as_u64), Some(v), "{k}");
    }
    assert_eq!(d.get("assembly_complete"), Some(&Value::Bool(true)));
    assert_eq!(e[0].route(), Route::Alert);
    // Without a syscall record (no EOE either): a leading record alone, a whole
    // event when the read ends (no timeout); the record's own ids stand in for
    // the process ids.
    let mut c = AuditExecConsumer::new("audit1", "boot0").unwrap();
    assert!(feed(&mut c, &[PROMISC], 1000).is_empty());
    let f = c.finish(&FinishContext { now_ms: 1001, read_end: 0, budget_exhausted: false }).unwrap();
    let d = data(&f.events[0]);
    assert_eq!(d.get("completion").and_then(Value::as_str), Some("single"));
    assert_eq!(d.get("assembly_complete"), Some(&Value::Bool(true)));
    assert_eq!(d.get("process").and_then(Value::as_object).and_then(|p| p.get("auid")).and_then(Value::as_u64), Some(1000));
    assert!(d.contains_key("promiscuous"));
    // Hostile text is bounded and scrubbed; flags that are not numbers are left out.
    let long = format!(
        "type=ANOM_PROMISCUOUS msg=audit(1700000200.456:302): dev=\"{}\" prom=x old_prom=1 auid=1 uid=0 gid=0 ses=1",
        "e".repeat(150)
    );
    let mut c = AuditExecConsumer::new("audit1", "boot0").unwrap();
    let e = feed(&mut c, &[&long, "type=EOE msg=audit(1700000200.456:302): "], 1000);
    let p = data(&e[0]).get("promiscuous").and_then(Value::as_object).cloned().unwrap();
    assert!(p.get("dev").and_then(Value::as_str).is_some_and(|d| d.len() <= 32));
    assert_eq!(data(&e[0]).get("decode_errors").and_then(Value::as_u64), Some(0));
    assert!(!p.contains_key("prom") && p.get("old_prom").and_then(Value::as_u64) == Some(1));
}

// ---------------------------------------------------------------- file change

struct Watched {
    _state: tempfile::TempDir,
    tree: tempfile::TempDir,
    db: spud_store::Db,
    sink: spud_agent::event::MemorySink,
    pack: FimPack,
    now: i64,
}
fn watched(detect: bool) -> Watched {
    let state_dir = private();
    let tree = private();
    std::fs::create_dir(tree.path().join("watched")).unwrap();
    std::fs::write(tree.path().join("watched/app.conf"), b"setting=1\n").unwrap();
    let db = state::open_state(state_dir.path(), 0).unwrap();
    let spec = RootSpec {
        id: "example".into(),
        group: "test",
        path: tree.path().join("watched"),
        kind: RootKind::Dir { max_depth: 1 },
        hash: true,
        account: false,
    };
    let mut cfg = PackConfig::new(&"ab".repeat(32));
    // A machine without dpkg, whatever this one is: its package database would otherwise add
    // its own fields to the records.
    let dpkg = tree.path().join("no-dpkg");
    cfg.packages = Some(OwnerConfig {
        status: dpkg.join("status"),
        updates: dpkg.join("updates"),
        info: dpkg.join("info"),
        owner: spud_store::fs::current_uid(),
    });
    let pack = FimPack::new(cfg, vec![spec]).unwrap().with_detect(detect);
    Watched {
        _state: state_dir,
        tree,
        db,
        sink: spud_agent::event::MemorySink::with_capacity(1000),
        pack,
        now: 1_000_000,
    }
}
impl Watched {
    fn settle(&mut self) {
        for _ in 0..2 {
            self.pack.step(&self.db, &mut self.sink, self.now).unwrap();
            self.now += 1100;
            self.pack.step(&self.db, &mut self.sink, self.now).unwrap();
            self.now += 1100;
        }
    }
    /// The baseline, then one in-place content change.
    fn run(&mut self) -> usize {
        self.settle();
        let baseline = self.sink.len();
        std::fs::write(self.tree.path().join("watched/app.conf"), b"setting=2\n").unwrap();
        self.settle();
        baseline
    }
    fn events(&self) -> Vec<AgentEvent> {
        self.sink.events.clone()
    }
}

#[test]
fn file_changes_alert_after_the_baseline_only_with_detect() {
    let mut on = watched(true);
    let baseline = on.run();
    let events = on.events();
    assert!(baseline >= 1 && events.len() > baseline);
    assert!(events.iter().take(baseline).all(|e| e.route() == Route::RetainOnly), "baseline stays retain-only");
    let changed: Vec<_> = events.iter().skip(baseline).collect();
    assert!(changed.iter().any(|e| data(e).get("change").and_then(Value::as_str) == Some("modified")));
    assert!(changed.iter().all(|e| e.route() == Route::Alert));
    assert!(changed.iter().all(|e| data(e).get("initial_baseline") == Some(&Value::Bool(false))));
    let mut off = watched(false);
    off.run();
    assert!(off.events().iter().all(|e| e.route() == Route::RetainOnly));
}

// ------------------------------------------------------------------- fixture

const FIXTURE: &str = "tests/fixtures/detect_events.jsonl";

/// What the agent emits for each fixture line, produced by its own code, with
/// a label for what the line shows. Nothing is typed by hand: the inputs are
/// made-up journal entries, audit records, a tailed file's lines and a watched
/// directory; the output is whatever the agent builds from them.
fn generated() -> Vec<(&'static str, AgentEvent)> {
    let mut out: Vec<(&'static str, AgentEvent)> = Vec::new();
    // Journal: the real helper reads the entries, the real projection builds
    // the records, with `detect` on and the text options naming the profiles.
    let records = helper_records();
    let labels = [
        "journal ssh accepted key",
        "journal ssh invalid user",
        "journal sudo as root",
        "journal pam session opened by sshd",
        "journal pam session opened by CRON",
        "journal text omitted",
    ];
    for (label, bytes) in labels.iter().zip(&records) {
        out.push((label, project_native(bytes, "journal1", 1_700_000_000_000, true).unwrap()));
    }
    // With `detect` off: a retain-only example.
    out.push(("journal detect off", project_native(&records[6], "journal1", 1_700_000_000_000, false).unwrap()));
    // Tail: the lines consumer a `line_text` source uses.
    let mut lines = LinesConsumer::new(Route::Alert);
    let tail_lines: [(&'static str, &str); 2] = [
        ("tail json object line", r#"{"event":"login","user":"user1","src":"192.0.2.10","outcome":"success"}"#),
        (
            "tail web access line",
            r#"192.0.2.10 - user1 [10/Nov/2026:13:55:36 +0000] "GET /example/index.html HTTP/1.1" 200 2326 "https://example.invalid/start" "Mozilla/5.0 (X11; Linux x86_64)""#,
        ),
    ];
    let mut offset = 0;
    for (label, line) in tail_lines {
        let digest = spud_proto::digest::sha256_hex(line.as_bytes());
        let c = LineContext {
            collector_id: "tail1",
            device: 64768,
            inode: 2002,
            epoch: 1,
            start_offset: offset,
            line_sha256: digest.as_str(),
            now_ms: 1_700_000_050_000,
            path: Path::new("/srv/example/log/app/access.log"),
            origin_verified: false,
        };
        let mut events = lines.consume(&c, line.as_bytes()).unwrap();
        out.push((label, events.remove(0)));
        offset += line.len() as u64 + 1;
    }
    // Audit: the exec assembly and the promiscuous-mode record.
    let mut audit = AuditExecConsumer::new("audit1", "boot0").unwrap().with_detect(true);
    let mut dash = feed(&mut audit, &DASH_LINES, 1_700_000_100_000);
    out.push(("audit exec dash by root", dash.remove(0)));
    let mut promisc = feed(&mut audit, &[PROMISC, PROMISC_SYSCALL, PROMISC_EOE], 1_700_000_200_000);
    out.push(("audit promiscuous with syscall", promisc.remove(0)));
    let mut alone = AuditExecConsumer::new("audit1", "boot0").unwrap().with_detect(true);
    // Its own audit time is its envelope time: written 9 s before it is collected.
    let standalone = PROMISC.replace("audit(1700000200.456:301)", "audit(1700000309.000:302)");
    assert!(feed(&mut alone, &[&standalone], 1_700_000_318_000).is_empty());
    let finished = alone.finish(&FinishContext { now_ms: 1_700_000_318_000, read_end: 0, budget_exhausted: false });
    out.push(("audit promiscuous alone", finished.unwrap().events.remove(0)));
    // File change: the real watcher on a temporary tree. Its host-specific
    // numbers (inode, owner, times, the temporary root) are replaced by fixed
    // ones and the event is built again, so the line does not depend on the
    // machine; every other member is the watcher's own.
    let mut w = watched(true);
    let baseline = w.run();
    let changed = w
        .events()
        .into_iter()
        .skip(baseline)
        .find(|e| data(e).get("change").and_then(Value::as_str) == Some("modified"))
        .unwrap();
    out.push(("file changed under a watched root", pin_host_numbers(&changed)));
    out
}

/// Fixed stand-ins for the numbers that only describe the machine the test ran on.
fn pin_host_numbers(e: &AgentEvent) -> AgentEvent {
    let mut d = data(e);
    d.insert("root_path".into(), Value::from("/srv/example/watched"));
    for side in ["old", "new"] {
        let mut entry = d.get(side).and_then(Value::as_object).cloned().unwrap();
        let fixed: [(&str, i64); 6] = [
            ("uid", 1000),
            ("gid", 1000),
            ("device", 64768),
            ("inode", 4242),
            ("mtime_ns", 1_700_000_400_000_000_000),
            ("ctime_ns", 1_700_000_400_000_000_000),
        ];
        for (k, v) in fixed {
            if entry.contains_key(k) {
                entry.insert(k.into(), spud_agent::event::int(v));
            }
        }
        d.insert(side.into(), Value::Object(entry));
    }
    AgentEvent::build(Source::Fim, e.route(), 1_700_000_400_000, d).unwrap()
}

/// Regenerates every line of the fixture through the agent's own code and fails
/// if any differs from the file.
///
/// To refresh the file on purpose (after a change to a record's shape):
///   SPUD_PRINT_DETECT_FIXTURE=1 RUST_TEST_NOCAPTURE=1 cargo test -p spud-agent --locked \
///     --test detect_events fixture_lines_are_what_the_agent_emits
/// then copy the lines printed between the `---- begin` and `---- end` markers
/// into `tests/fixtures/detect_events.jsonl` (one line each, nothing else),
/// and review the diff: every changed line is a change of what the manager sees.
#[test]
fn fixture_lines_are_what_the_agent_emits() {
    let lines: Vec<(&str, String)> =
        generated().into_iter().map(|(label, e)| (label, String::from_utf8(e.encoded().to_vec()).unwrap())).collect();
    if std::env::var_os("SPUD_PRINT_DETECT_FIXTURE").is_some() {
        println!("---- begin detect_events.jsonl");
        for (_, line) in &lines {
            println!("{line}");
        }
        println!("---- end detect_events.jsonl");
        return;
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE);
    let file = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let have: Vec<&str> = file.lines().collect();
    assert_eq!(have.len(), lines.len(), "the fixture has {} lines, the agent emits {}", have.len(), lines.len());
    for ((label, want), have) in lines.iter().zip(&have) {
        assert_eq!(want, have, "fixture line for `{label}` differs from what the agent emits");
    }
    assert!(file.ends_with('\n') && !file.contains('\r'));
}

#[test]
fn fixture_lines_carry_the_routes_the_manager_expects() {
    let routes: Vec<(&str, Route)> = generated().iter().map(|(l, e)| (*l, e.route())).collect();
    for (label, route) in routes {
        let want = if label == "journal detect off" { Route::RetainOnly } else { Route::Alert };
        assert_eq!(route, want, "{label}");
    }
}
