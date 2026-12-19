#![forbid(unsafe_code)]
use spud_agent::{
    journal::{JournalGap, NativeJournalReader, NativeRead},
    state,
    supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor},
};
use std::{
    collections::{BTreeMap, VecDeque},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex},
};
fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn file(p: &Path, b: &[u8]) {
    std::fs::write(p, b).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}
fn source(p: &Path, id: &str, kind: Kind) -> SourceConfig {
    // These tests write lines before the first poll and expect them read.
    let from_start = kind == Kind::Tail;
    SourceConfig {
        argv_mode: Default::default(),
        id: id.into(),
        kind,
        path: Some(p.into()),
        expected_uid: spud_store::fs::current_uid(),
        boot_id: String::new(),
        root: None,
        root_id: String::new(),
        interval_ms: 1000,
        message_text: Vec::new(),
        line_text: false,
        detect: false,
        extra_roots: Vec::new(),
        from_start,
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
fn rows(s: &Supervisor, source: &str) -> Vec<spud_proto::Value> {
    let mut st = s.db().prepare("SELECT body FROM spool WHERE source=?1 ORDER BY seq").unwrap();
    st.query_map([source], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|r| {
            let v = spud_proto::strict::parse(&r.unwrap(), &spud_proto::strict::Limits::EVENT).unwrap();
            v.get("body").unwrap().get("data").unwrap().clone()
        })
        .collect()
}
fn count(s: &Supervisor, table: &str) -> i64 {
    s.db().query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap()
}
fn tick(s: &mut Supervisor, n: i64) {
    s.tick(n, &Cancellation::default()).unwrap();
}
#[test]
fn mixed_sources_round_robin_bounded_restart_and_privacy() {
    let inputs = private();
    let dir = private();
    let t = inputs.path().join("tail");
    file(&t, b"TEST_SECRET\nTEST_SECRET\n");
    let j = inputs.path().join("journal");
    file(&j,br#"{"__CURSOR":"c1","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"1","_UID":"0","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"TEST_SECRET"}
"#);
    let a = inputs.path().join("audit");
    file(&a, b"type=EXECVE msg=audit(1.0:1): a0=TEST_SECRET\ntype=EOE msg=audit(1.0:1):\n");
    let f = inputs.path().join("fim");
    file(&f, b"TEST_SECRET");
    let mut audit = source(&a, "audit", Kind::Audit);
    audit.boot_id = "boot".into();
    let mut fim = source(&f, "fim", Kind::Fim);
    fim.root = Some(inputs.path().into());
    fim.root_id = "r1".into();
    fim.interval_ms = 60000;
    let make = || {
        config(
            dir.path(),
            vec![
                source(&t, "tail", Kind::Tail),
                source(&j, "journal", Kind::JournalImport),
                audit.clone(),
                fim.clone(),
            ],
        )
    };
    let mut s = Supervisor::open(make(), 0, Default::default()).unwrap();
    for n in 0..4 {
        let r = s.tick(n * 1000, &Cancellation::default()).unwrap();
        // Every due source is served in the same turn (not one per turn).
        if n == 0 {
            assert_eq!(r.attempted, 4);
        }
        assert!(!r.incomplete);
    }
    assert_eq!(rows(&s, "tail").len(), 2);
    assert_eq!(rows(&s, "audit").len(), 1);
    assert_eq!(rows(&s, "journal").len(), 1);
    assert_eq!(rows(&s, "fim").len(), 1);
    assert!(rows(&s, "journal")[0].get("trusted_journal_fields").unwrap().as_object().unwrap().is_empty());
    for src in ["tail", "audit", "journal", "fim"] {
        for r in rows(&s, src) {
            assert!(!format!("{r:?}").contains("TEST_SECRET"));
        }
    }
    assert_eq!(rows(&s, "fim")[0].get("sha256").unwrap().as_str(), Some(""));
    let before = count(&s, "spool");
    drop(s);
    let mut s = Supervisor::open(make(), 4000, Default::default()).unwrap();
    for n in 4..8 {
        tick(&mut s, n * 1000);
    }
    assert_eq!(count(&s, "spool"), before);
    assert_eq!(state::counter(s.db(), "supervisor_starts").unwrap(), 2);
    assert_eq!(state::STATE_DB_MAX_BYTES, 72 * 1024 * 1024);
    assert_eq!(state::STATE_DB_CACHE_KIB, 512);
}
#[test]
fn cancel_idle_backoff_and_config_narrowing_are_bounded() {
    let input = private();
    let dir = private();
    let p = input.path().join("empty");
    file(&p, b"");
    let make = || config(dir.path(), vec![source(&p, "t", Kind::Tail)]);
    let mut c = make();
    c.max_records = 1;
    assert!(make().narrow(&c).is_ok());
    c.max_bytes = 512 * 1024;
    assert!(make().narrow(&c).is_err());
    let mut c = make();
    c.sources[0].path = Some(input.path().join("other"));
    assert!(make().narrow(&c).is_err());
    let mut s = Supervisor::open(make(), 0, Default::default()).unwrap();
    assert_eq!(s.tick(0, &Cancellation::default()).unwrap().attempted, 1);
    assert_eq!(s.tick(1000, &Cancellation::default()).unwrap().attempted, 0);
    assert_eq!(s.tick(2000, &Cancellation::default()).unwrap().attempted, 1);
    assert_eq!(s.tick(2001, &Cancellation::default()).unwrap().attempted, 0);
    let cancel = Cancellation::default();
    cancel.cancel();
    let n = count(&s, "spool");
    assert!(s.tick(9000, &cancel).unwrap().cancelled);
    assert_eq!(count(&s, "spool"), n);
    assert!(s.tick(0, &Cancellation::default()).is_err());
    drop(s);
    let mut c = make();
    c.sources[0].path = Some(input.path().join("other"));
    assert!(Supervisor::open(c, 10000, Default::default()).is_err());
}
fn spooled_event(s: &Supervisor, source: &str) -> spud_proto::Value {
    let body: Vec<u8> = s
        .db()
        .query_row("SELECT body FROM spool WHERE source=?1 ORDER BY seq LIMIT 1", [source], |r| r.get(0))
        .unwrap();
    let record = spud_proto::strict::parse(&body, &spud_proto::strict::Limits::EVENT).unwrap();
    record.get("body").cloned().unwrap()
}
#[test]
fn line_text_is_tail_only_and_a_remote_policy_cannot_enable_it() {
    let input = private();
    let dir = private();
    let p = input.path().join("access.log");
    file(&p, b"");
    let make = || config(dir.path(), vec![source(&p, "t", Kind::Tail)]);
    // Off by default, and a tail source may turn it on.
    assert!(!make().sources[0].line_text);
    let mut on = make();
    on.sources[0].line_text = true;
    assert!(on.validate().is_ok());
    // Any other kind refuses it, exactly like `hash_content` and `argv_mode`.
    let mut journal = source(&p, "journal", Kind::NativeJournal);
    journal.path = None;
    assert!(config(dir.path(), vec![journal.clone()]).validate().is_ok());
    journal.line_text = true;
    assert_eq!(config(dir.path(), vec![journal]).validate().unwrap_err().code(), "source_line_text");
    // A policy candidate must leave every source exactly as configured, so it
    // can neither add the option nor take it away.
    let mut candidate = make();
    candidate.sources[0].line_text = true;
    assert_eq!(make().narrow(&candidate).unwrap_err().code(), "policy_escalation");
    assert_eq!(on.narrow(&make()).unwrap_err().code(), "policy_escalation");
    assert!(on.narrow(&on).is_ok());
    // The TOML spelling: absent (and so off) unless written.
    let text = |line: &str| {
        format!(
            "state_dir = \"/var/lib/spud-agent\"\n\
             device = \"{}\"\n\
             epoch = 1\n\
             policy_digest = \"{}\"\n\
             [[sources]]\n\
             id = \"access\"\n\
             kind = \"tail\"\n\
             path = \"/var/log/example/access.log\"\n{line}",
            "01".repeat(32),
            "02".repeat(32),
        )
    };
    let parsed: Config = toml::from_str(&text("")).unwrap();
    assert!(!parsed.sources[0].line_text);
    let parsed: Config = toml::from_str(&text("line_text = true\n")).unwrap();
    assert!(parsed.sources[0].line_text);
}
#[test]
fn line_text_carries_the_line_while_the_default_carries_none() {
    let input = private();
    let p = input.path().join("access.log");
    let line = "192.0.2.10 - user1 [x] \"GET /index HTTP/1.1\" 200";
    file(&p, format!("{line}\n").as_bytes());
    let poll_once = |on: bool| {
        let dir = private();
        let mut s = source(&p, "t", Kind::Tail);
        s.line_text = on;
        let mut sup = Supervisor::open(config(dir.path(), vec![s]), 0, Default::default()).unwrap();
        tick(&mut sup, 1000);
        assert_eq!(rows(&sup, "tail").len(), 1);
        spooled_event(&sup, "tail")
    };
    // Default: metadata only, retain-only, and no part of the line.
    let off = poll_once(false);
    let data = off.get("data").unwrap();
    assert_eq!(off.get("route").and_then(spud_proto::Value::as_str), Some("retain_only"));
    assert_eq!(data.get("content_collected"), Some(&spud_proto::Value::Bool(false)));
    assert_eq!(data.get("bytes").and_then(spud_proto::Value::as_u64), Some(line.len() as u64));
    assert_eq!(data.get("path").and_then(spud_proto::Value::as_str), p.to_str());
    assert!(data.get("line").is_none());
    assert!(!format!("{off:?}").contains("192.0.2.10"));
    // On: the same record carries the bounded line, as written, for alerting.
    let on = poll_once(true);
    let data = on.get("data").unwrap();
    assert_eq!(on.get("route").and_then(spud_proto::Value::as_str), Some("alert"));
    assert_eq!(data.get("content_collected"), Some(&spud_proto::Value::Bool(true)));
    assert_eq!(data.get("path").and_then(spud_proto::Value::as_str), p.to_str());
    let carried = data.get("line").and_then(|l| l.get("value")).and_then(spud_proto::Value::as_str);
    assert_eq!(carried, Some(line));
    // The carried field digests exactly the bytes it holds (the line without
    // its newline); `line_sha256` beside it covers the newline as read.
    assert_eq!(
        data.get("line").and_then(|l| l.get("sha256")).and_then(spud_proto::Value::as_str),
        Some(spud_proto::digest::sha256_hex(line.as_bytes()).as_str())
    );
}
#[test]
fn full_spool_preserves_cursors_counters_and_health_failure_on_restart() {
    let input = private();
    let dir = private();
    let p = input.path().join("log");
    file(&p, b"a\nb\nc\n");
    let make = || config(dir.path(), vec![source(&p, "t", Kind::Tail)]);
    let limits = spud_agent::spool::Limits { records: 2, ..Default::default() };
    let mut s = Supervisor::open_with_limits(make(), 0, Default::default(), limits).unwrap();
    assert!(s.tick(0, &Cancellation::default()).unwrap().incomplete);
    assert_eq!(spud_agent::tail::health(s.db(), "t").unwrap().offset, 0);
    assert_eq!(count(&s, "spool"), 2);
    assert_eq!(state::counter(s.db(), "source_failures").unwrap(), 1);
    tick(&mut s, 60000);
    assert!(state::counter(s.db(), "health_admission_failures").unwrap() > 0);
    let n = state::counter(s.db(), "source_failures").unwrap();
    drop(s);
    let mut s = Supervisor::open_with_limits(make(), 70000, Default::default(), limits).unwrap();
    tick(&mut s, 70000);
    assert!(state::counter(s.db(), "source_failures").unwrap() >= n);
    assert_eq!(count(&s, "spool"), 2);
    assert_eq!(spud_agent::tail::health(s.db(), "t").unwrap().offset, 0);
}
#[test]
fn audit_groups_persist_until_eoe_and_timeout_late_never_becomes_complete() {
    let input = private();
    let dir = private();
    let p = input.path().join("audit");
    file(&p, b"type=EXECVE msg=audit(1.0:42): argc=1 a0=TEST_SECRET\n");
    let mut src = source(&p, "a", Kind::Audit);
    src.boot_id = "boot".into();
    let make = || config(dir.path(), vec![src.clone()]);
    let mut s = Supervisor::open(make(), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    assert_eq!(count(&s, "endpoint_audit"), 1);
    assert!(rows(&s, "audit").is_empty());
    drop(s);
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
    f.write_all(b"type=EOE msg=audit(1.0:42):\n").unwrap();
    drop(f);
    let mut s = Supervisor::open(make(), 1000, Default::default()).unwrap();
    tick(&mut s, 1000);
    assert_eq!(count(&s, "endpoint_audit"), 0);
    assert_eq!(rows(&s, "audit")[0].get("assembly_complete"), Some(&spud_proto::Value::Bool(true)));
    let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
    f.write_all(b"type=EXECVE msg=audit(2.0:43): a0=TEST_SECRET\n").unwrap();
    drop(f);
    tick(&mut s, 2000);
    tick(&mut s, 4000);
    assert_eq!(state::counter(s.db(), "audit_incomplete_groups").unwrap(), 1);
    let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
    f.write_all(b"type=EXECVE msg=audit(2.0:43): a0=x\ntype=EOE msg=audit(2.0:43):\n").unwrap();
    drop(f);
    tick(&mut s, 6000);
    for r in rows(&s, "audit").into_iter().skip(1) {
        assert_eq!(r.get("assembly_complete"), Some(&spud_proto::Value::Bool(false)));
        assert!(!format!("{r:?}").contains("TEST_SECRET"));
    }
}
#[test]
fn audit_bad_lines_taint_groups_and_rotation_preserves_loss() {
    let input = private();
    let dir = private();
    let p = input.path().join("audit");
    file(&p, b"type=EXECVE msg=audit(1.0:1): a0=x\nMALFORMED_SECRET\ntype=EOE msg=audit(1.0:1):\n");
    let mut src = source(&p, "a", Kind::Audit);
    src.boot_id = "b".into();
    let mut s = Supervisor::open(config(dir.path(), vec![src]), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    assert_eq!(rows(&s, "audit")[0].get("assembly_complete"), Some(&spud_proto::Value::Bool(false)));
    // The refused line is quarantined and the read goes on: the source is not failing.
    let status = |s: &Supervisor| -> String {
        s.db().query_row("SELECT status FROM endpoint_sources WHERE id='a'", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(status(&s), "ok");
    assert_eq!(state::counter(s.db(), "source_failures").unwrap(), 0);
    // The grouped kind does not follow a rotation: lines are lost, a gap, and the
    // source is failing for that turn with the gap's reason.
    std::fs::rename(&p, input.path().join("old")).unwrap();
    file(&p, b"type=EXECVE msg=audit(2.0:2): a0=x\n");
    tick(&mut s, 2000);
    assert_eq!(spud_agent::tail::health(s.db(), "a").unwrap().gaps, 1);
    assert_eq!(status(&s), "source_changed_or_truncated");
    file(&p, b"");
    tick(&mut s, 3000);
    assert_eq!(spud_agent::tail::health(s.db(), "a").unwrap().gaps, 2);
    assert!(!rows(&s, "gap").is_empty());
    assert_eq!(state::counter(s.db(), "source_failures").unwrap(), 2);
    // Nothing lost in the next turn: healthy again.
    tick(&mut s, 5000);
    assert_eq!(status(&s), "ok");
}
struct Reader {
    items: VecDeque<NativeRead>,
    seen: Arc<Mutex<Vec<Option<String>>>>,
}
impl NativeJournalReader for Reader {
    fn read(&mut self, after: Option<&str>, max: usize) -> Result<NativeRead, spud_agent::AgentError> {
        assert!(max <= 65536);
        self.seen.lock().unwrap().push(after.map(str::to_owned));
        Ok(self.items.pop_front().unwrap_or(NativeRead::Idle))
    }
}
fn native_source() -> SourceConfig {
    let mut s = source(Path::new("/unused"), "j", Kind::NativeJournal);
    s.path = None;
    s
}
fn native_line(c: &str) -> Vec<u8> {
    format!(r#"{{"__CURSOR":"{c}","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"1","_UID":"0","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"TEST_SECRET"}}"#).into_bytes()
}
#[test]
fn native_reader_doubles_cursor_vacuum_missing_truncated_and_reopen() {
    let dir = private();
    let make = || config(dir.path(), vec![native_source()]);
    assert!(Supervisor::open(make(), 0, Default::default()).is_err());
    assert!(!dir.path().join(state::STATE_DB_NAME).exists());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let adapter = Reader {
        items: VecDeque::from([
            NativeRead::Record(native_line("c1")),
            NativeRead::Discontinuity(JournalGap::Vacuum),
            NativeRead::Discontinuity(JournalGap::MissingCursor),
            NativeRead::Discontinuity(JournalGap::Truncated),
            NativeRead::Record(native_line("c2")),
        ]),
        seen: seen.clone(),
    };
    let mut readers: BTreeMap<String, Box<dyn NativeJournalReader>> = BTreeMap::new();
    readers.insert("j".into(), Box::new(adapter));
    let mut s = Supervisor::open(make(), 0, readers).unwrap();
    for n in [0, 1000, 3000, 7000, 15000] {
        tick(&mut s, n);
    }
    assert_eq!(state::counter(s.db(), "gaps_journal").unwrap(), 3);
    assert_eq!(rows(&s, "journal").len(), 2);
    assert_eq!(rows(&s, "journal")[0].get("trusted_journal_fields").unwrap().get("_UID").unwrap().as_str(), Some("0"));
    assert_eq!(seen.lock().unwrap().last().unwrap().as_deref(), Some("c1"));
    drop(s);
    let mut readers: BTreeMap<String, Box<dyn NativeJournalReader>> = BTreeMap::new();
    readers.insert("j".into(), Box::new(Reader { items: Default::default(), seen: seen.clone() }));
    let mut s = Supervisor::open(make(), 20000, readers).unwrap();
    tick(&mut s, 20000);
    assert_eq!(seen.lock().unwrap().last().unwrap().as_deref(), Some("c2"));
    assert_eq!(state::counter(s.db(), "gaps_journal").unwrap(), 3);
}
#[test]
fn native_oversize_bad_json_and_full_sink_never_commit_cursor() {
    for data in [vec![b'x'; 65537], br#"{"__CURSOR":"a","__CURSOR":"b"}"#.to_vec(), native_line("valid")] {
        let dir = private();
        let mut readers: BTreeMap<String, Box<dyn NativeJournalReader>> = BTreeMap::new();
        readers.insert(
            "j".into(),
            Box::new(Reader { items: VecDeque::from([NativeRead::Record(data)]), seen: Default::default() }),
        );
        let limits = spud_agent::spool::Limits { records: 1, ..Default::default() };
        let mut s =
            Supervisor::open_with_limits(config(dir.path(), vec![native_source()]), 0, readers, limits).unwrap();
        assert!(s.tick(0, &Cancellation::default()).unwrap().incomplete);
        assert_eq!(count(&s, "journal_state"), 0);
    }
}
#[test]
fn fim_baseline_rename_chmod_and_symlink_hardlink_refuse() {
    let input = private();
    let dir = private();
    let p = input.path().join("file");
    file(&p, b"secret");
    let mut src = source(&p, "f", Kind::Fim);
    src.root = Some(input.path().into());
    src.root_id = "root".into();
    src.interval_ms = 60000;
    let make = || config(dir.path(), vec![src.clone()]);
    let mut s = Supervisor::open(make(), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
    tick(&mut s, 60000);
    assert_eq!(rows(&s, "fim").len(), 2);
    drop(s);
    let mut s = Supervisor::open(make(), 120000, Default::default()).unwrap();
    let replacement = input.path().join("new");
    file(&replacement, b"new");
    std::fs::rename(&replacement, &p).unwrap();
    tick(&mut s, 120000);
    assert_eq!(rows(&s, "fim").len(), 3);
    std::fs::rename(&p, input.path().join("old")).unwrap();
    std::os::unix::fs::symlink(input.path().join("old"), &p).unwrap();
    assert!(s.tick(180000, &Cancellation::default()).unwrap().incomplete);
    assert_eq!(rows(&s, "fim").len(), 3);
    std::fs::remove_file(&p).unwrap();
    std::fs::hard_link(input.path().join("old"), &p).unwrap();
    assert!(s.tick(240000, &Cancellation::default()).unwrap().incomplete);
    assert_eq!(rows(&s, "fim").len(), 3);
}
#[test]
fn health_cadence_size_and_monotone_counter_saturation() {
    let input = private();
    let dir = private();
    let p = input.path().join("t");
    file(&p, b"");
    let mut s = Supervisor::open(config(dir.path(), vec![source(&p, "t", Kind::Tail)]), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    let before = rows(&s, "health").len();
    tick(&mut s, 59000);
    assert_eq!(rows(&s, "health").len(), before);
    tick(&mut s, 60000);
    assert_eq!(rows(&s, "health").len(), before + 1);
    tick(&mut s, 900000);
    assert_eq!(rows(&s, "health").len(), before + 3);
    let mut st = s.db().prepare("SELECT length(body) FROM spool WHERE source='health'").unwrap();
    let lengths: Vec<i64> = st.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
    assert!(lengths.iter().all(|n| *n < 4500));
    drop(st);
    state::bump(s.db(), "saturate", u64::MAX).unwrap();
    state::bump(s.db(), "saturate", 1).unwrap();
    assert_eq!(state::counter(s.db(), "saturate").unwrap(), i64::MAX as u64);
}
/// A running sensor's health records carry its own resident memory (bytes, a whole number,
/// read from /proc) on every record, and its average processor use in thousandths of a core
/// from the second reading on, once enough real time has passed.
#[test]
fn health_records_carry_the_sensors_own_memory_and_processor_use() {
    let input = private();
    let dir = private();
    let p = input.path().join("t");
    file(&p, b"");
    let mut s = Supervisor::open(config(dir.path(), vec![source(&p, "t", Kind::Tail)]), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    let first = rows(&s, "health");
    assert!(!first.is_empty());
    for d in &first {
        let rss = d.get("rss_bytes").and_then(spud_proto::Value::as_u64).unwrap();
        assert!(rss > 100_000 && rss.is_multiple_of(1024), "{rss}");
        assert_eq!(d.get("cpu_millicores"), None, "no earlier reading: {d:?}");
        assert_eq!(d.get("budget_measured"), Some(&spud_proto::Value::Bool(false)));
    }
    std::thread::sleep(std::time::Duration::from_millis(150));
    tick(&mut s, 60000);
    let health = rows(&s, "health");
    assert_eq!(health.len(), first.len() + 1);
    let last = health.last().unwrap();
    assert_eq!(last.get("rich"), Some(&spud_proto::Value::Bool(false)));
    assert!(last.get("rss_bytes").and_then(spud_proto::Value::as_u64).is_some_and(|n| n > 100_000));
    let millis = last.get("cpu_millicores").and_then(spud_proto::Value::as_u64);
    assert!(millis.is_some_and(|m| m <= 4_096_000), "{last:?}");
}
/// Changed on purpose: an over-long line no longer stalls the
/// source (it was incomplete at offset 0 for good). The line is skipped as far as it
/// goes; the cursor waits inside it for its newline, and the source is not failing.
#[test]
fn byte_and_record_work_bounds_and_oversized_tail_is_skipped() {
    let input = private();
    let dir = private();
    let p = input.path().join("t");
    file(&p, &vec![b'x'; 300000]);
    let mut c = config(dir.path(), vec![source(&p, "t", Kind::Tail)]);
    // One 16-record slice per turn: the per-poll and per-turn bounds coincide.
    c.turn.records = 16;
    let mut s = Supervisor::open(c, 0, Default::default()).unwrap();
    assert!(!s.tick(0, &Cancellation::default()).unwrap().incomplete);
    let offset = spud_agent::tail::health(s.db(), "t").unwrap().offset;
    assert!(offset > 65536 && offset <= 300000, "{offset}");
    file(&p, &b"line\n".repeat(1000));
    tick(&mut s, 2000);
    assert!(spud_agent::tail::health(s.db(), "t").unwrap().offset <= 16 * 5);
    assert!(rows(&s, "tail").len() <= 16);
}
struct Blocked(Arc<std::sync::atomic::AtomicUsize>, std::sync::mpsc::SyncSender<()>);
impl spud_agent::worker::UploadAttempt for Blocked {
    fn attempt(&mut self, _: i64, c: tokio_util::sync::CancellationToken) -> Result<usize, spud_agent::AgentError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.1.send(()).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(c.cancelled());
        Err(spud_agent::error::reject("uplink_cancelled"))
    }
}
#[test]
fn one_blocked_worker_never_blocks_collection_and_is_joined_on_cancel() {
    let input = private();
    let dir = private();
    let p = input.path().join("t");
    file(&p, b"fixture\n");
    let mut s = Supervisor::open(config(dir.path(), vec![source(&p, "t", Kind::Tail)]), 0, Default::default()).unwrap();
    let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (started, started_rx) = std::sync::mpsc::sync_channel(1);
    let mut w = spud_agent::worker::Worker::start(Blocked(n.clone(), started), dir.path().into()).unwrap();
    w.tick(0).unwrap();
    started_rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
    for now in 1..100 {
        w.tick(now).unwrap();
    }
    tick(&mut s, 0);
    assert_eq!(rows(&s, "tail").len(), 1);
    w.stop().unwrap();
    assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(state::counter(s.db(), "uplink_cancelled_attempts").unwrap(), 1);
}

#[test]
fn audit_flood_component_limit_and_state_are_bounded() {
    let input = private();
    let dir = private();
    let p = input.path().join("a");
    let data = (0..600).map(|n| format!("type=EXECVE msg=audit(1.0:{n}): a0=SECRET\n")).collect::<String>();
    file(&p, data.as_bytes());
    let mut src = source(&p, "a", Kind::Audit);
    src.boot_id = "boot".into();
    let mut s = Supervisor::open(config(dir.path(), vec![src]), 0, Default::default()).unwrap();
    for n in 0..45 {
        tick(&mut s, n * 1000);
        assert!(count(&s, "endpoint_audit") <= 256);
        assert!(count(&s, "endpoint_audit_done") <= 1);
    }
    assert!(state::counter(s.db(), "audit_incomplete_groups").unwrap() > 0);
    for r in rows(&s, "audit") {
        assert_eq!(r.get("assembly_complete"), Some(&spud_proto::Value::Bool(false)));
        assert!(!format!("{r:?}").contains("SECRET"));
    }
}
#[test]
fn audit_metadata_retained_and_component_limit_eoe_cannot_complete_late() {
    let input = private();
    let dir = private();
    let p = input.path().join("a");
    let line = "type=SYSCALL msg=audit(1.0:99): auid=1000 euid=0 pid=12 ppid=1 a0=SECRET\n";
    file(&p, format!("{}type=EOE msg=audit(1.0:99):\n", line.repeat(34)).as_bytes());
    let mut src = source(&p, "a", Kind::Audit);
    src.boot_id = "boot".into();
    let mut c = config(dir.path(), vec![src]);
    c.max_records = 16;
    let mut s = Supervisor::open(c, 0, Default::default()).unwrap();
    for n in 0..4 {
        tick(&mut s, n * 1000);
    }
    assert!(!rows(&s, "audit").is_empty());
    for r in rows(&s, "audit") {
        assert_eq!(r.get("assembly_complete"), Some(&spud_proto::Value::Bool(false)));
    }
    assert_eq!(rows(&s, "audit")[0].get("process_metadata").unwrap().get("euid").unwrap().as_i64(), Some(0));
}
#[test]
fn rich_health_budget_with_sixteen_maximum_ids_and_cursors() {
    let dir = private();
    let mut sources = Vec::new();
    let mut readers: BTreeMap<String, Box<dyn NativeJournalReader>> = BTreeMap::new();
    for n in 0..16 {
        let mut src = native_source();
        src.id = format!("s{n:02}{}", "a".repeat(45));
        readers.insert(
            src.id.clone(),
            Box::new(Reader {
                items: VecDeque::from([NativeRead::Record(native_line(&format!("cursor{n}")))]),
                seen: Default::default(),
            }),
        );
        sources.push(src);
    }
    let mut s = Supervisor::open(config(dir.path(), sources), 0, readers).unwrap();
    for n in 0..16 {
        tick(&mut s, n * 1000);
    }
    tick(&mut s, 900000);
    assert_eq!(state::counter(s.db(), "health_admission_failures").unwrap(), 0);
}
#[test]
fn full_spool_audit_eoe_replay_preserves_durable_pending_group() {
    let input = private();
    let dir = private();
    let p = input.path().join("a");
    file(&p, b"type=EXECVE msg=audit(1.0:4): a0=SECRET\n");
    let mut src = source(&p, "a", Kind::Audit);
    src.boot_id = "boot".into();
    let c = config(dir.path(), vec![src]);
    let limits = spud_agent::spool::Limits { records: 2, ..Default::default() };
    let mut s = Supervisor::open_with_limits(c, 0, Default::default(), limits).unwrap();
    tick(&mut s, 0);
    let before = spud_agent::tail::health(s.db(), "a").unwrap().offset;
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
    f.write_all(b"type=EOE msg=audit(1.0:4):\n").unwrap();
    drop(f);
    assert!(s.tick(1000, &Cancellation::default()).unwrap().incomplete);
    assert_eq!(spud_agent::tail::health(s.db(), "a").unwrap().offset, before);
    assert_eq!(count(&s, "endpoint_audit"), 1);
}

#[test]
fn audit_global_capacity_emits_partial_without_unbounded_groups() {
    let input = private();
    let dir = private();
    let p = input.path().join("a");
    file(&p, b"type=EXECVE msg=audit(1.0:999): a0=SECRET\n");
    let mut a = source(&p, "a", Kind::Audit);
    a.boot_id = "boot".into();
    let other = input.path().join("b");
    file(&other, b"");
    let mut b = source(&other, "b", Kind::Audit);
    b.boot_id = "boot".into();
    let mut s = Supervisor::open(config(dir.path(), vec![a, b]), 0, Default::default()).unwrap();
    for n in 0..256 {
        s.db()
            .execute(
                "INSERT INTO endpoint_audit VALUES('b',?1,0,0,1,0,0,?2)",
                spud_store::rusqlite::params![n.to_string(), b"{}".to_vec()],
            )
            .unwrap();
    }
    tick(&mut s, 0);
    assert_eq!(count(&s, "endpoint_audit"), 256);
    assert_eq!(rows(&s, "audit")[0].get("completion").unwrap().as_str(), Some("group_capacity"));
    assert_eq!(state::counter(s.db(), "audit_incomplete_groups").unwrap(), 1);
}
#[test]
fn configuration_cannot_add_commands_escape_roots_or_expand_work() {
    let input = private();
    let dir = private();
    let p = input.path().join("a");
    let mut c = config(dir.path(), vec![source(&p, "t", Kind::Tail)]);
    c.max_records = 17;
    assert!(c.validate().is_err());
    c.max_records = 1;
    c.sources[0].path = Some(input.path().join("../escape"));
    assert!(c.validate().is_err());
    let cfg = input.path().join("c.toml");
    file(
        &cfg,
        format!(
            "state_dir={:?}\ndevice='{}'\nepoch=1\npolicy_digest='{}'\ncommand='/bin/sh'\nsources=[]\n",
            dir.path(),
            "01".repeat(32),
            "02".repeat(32)
        )
        .as_bytes(),
    );
    assert!(Config::load(&cfg).is_err());
    assert!(!dir.path().join(state::STATE_DB_NAME).exists());
}

#[test]
fn repeated_partial_audit_increments_loss_without_rich_health_flood() {
    let input = private();
    let dir = private();
    let p = input.path().join("a");
    file(&p, b"type=EOE msg=audit(1.0:1):\n");
    let mut a = source(&p, "a", Kind::Audit);
    a.boot_id = "boot".into();
    let mut s = Supervisor::open(config(dir.path(), vec![a]), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    let health = rows(&s, "health").len();
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
    f.write_all(b"type=EOE msg=audit(2.0:2):\n").unwrap();
    drop(f);
    tick(&mut s, 1000);
    assert_eq!(state::counter(s.db(), "audit_incomplete_groups").unwrap(), 2);
    assert_eq!(rows(&s, "health").len(), health);
}
/// A tailed file missing at its path (a rotation's rename before the new file) is
/// normal for 30 seconds and looked for every turn; past that the source is failing
/// (`source_unavailable`). A new file then is read; the old one is gone, so its loss is
/// a gap and the source is failing for that one turn, then healthy.
#[test]
fn a_missing_file_is_normal_for_its_grace_then_unavailable() {
    let input = private();
    let dir = private();
    let p = input.path().join("app.log");
    file(&p, b"one\n");
    let mut s = Supervisor::open(config(dir.path(), vec![source(&p, "t", Kind::Tail)]), 0, Default::default()).unwrap();
    let status = |s: &Supervisor| -> String {
        s.db().query_row("SELECT status FROM endpoint_sources WHERE id='t'", [], |r| r.get(0)).unwrap()
    };
    tick(&mut s, 0);
    assert_eq!(status(&s), "ok");
    std::fs::remove_file(&p).unwrap();
    for t in 1..=31 {
        tick(&mut s, t * 1000);
        assert_eq!(status(&s), "ok", "second {t}");
    }
    assert_eq!(state::counter(s.db(), "tail_path_missing").unwrap(), 31, "looked for every turn");
    tick(&mut s, 32_000);
    assert_eq!(status(&s), "source_unavailable");
    file(&p, b"two\n");
    for t in 33..40 {
        tick(&mut s, t * 1000);
    }
    let failures = state::counter(s.db(), "source_failures").unwrap();
    assert!(failures >= 2, "unavailable, then the lost file: {failures}");
    assert_eq!(status(&s), "ok");
    assert_eq!(state::counter(s.db(), "gaps_tail").unwrap(), 1);
}

/// One false alarm: the condition is latched, then quiet. After 24 hours of the agent's own
/// running time it retires (`fault_retired`): no longer latched, counted, in the history, and
/// the rich record that follows says so. A restart keeps the running time; the time the
/// agent was stopped does not count.
#[test]
fn a_latched_condition_retires_after_a_day_of_quiet_running() {
    let inputs = private();
    let dir = private();
    let t = inputs.path().join("tail");
    file(&t, b"one\n");
    let mut s = Supervisor::open(config(dir.path(), vec![source(&t, "t", Kind::Tail)]), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    state::latch(s.db(), "uplink_incomplete", 0).unwrap();
    // Twelve hours of running, a stop of a week, twelve hours less a minute more.
    let mut now = 0;
    for _ in 0..720 {
        now += 60_000;
        tick(&mut s, now);
    }
    drop(s);
    now += 7 * 86_400_000;
    let mut s =
        Supervisor::open(config(dir.path(), vec![source(&t, "t", Kind::Tail)]), now, Default::default()).unwrap();
    tick(&mut s, now);
    for _ in 0..719 {
        now += 60_000;
        tick(&mut s, now);
    }
    assert_eq!(state::latches(s.db()).unwrap(), vec!["uplink_incomplete".to_owned()]);
    now += 60_000;
    tick(&mut s, now);
    assert!(state::latches(s.db()).unwrap().is_empty());
    assert_eq!(state::counter(s.db(), "latches_retired").unwrap(), 1);
    assert_eq!(state::latch_history(s.db(), 4).unwrap()[0].name, "uplink_incomplete");
    // The change of fault state sends a rich record at once: it lists no latched condition.
    let last = rows(&s, "health").into_iter().last().unwrap();
    assert_eq!(last.get("rich"), Some(&spud_proto::Value::Bool(true)));
    assert_eq!(last.get("fault_latched"), Some(&spud_proto::Value::Bool(false)));
    assert_eq!(spud_proto::canonical::to_string(last.get("latches").unwrap()), "[]");
}

/// One turn reads a tail file (two lines, stamped with the turn) and then journal lines that
/// happened before it: they leave in the order they happened, the journal's first, each
/// source in its own order. A turn in which only one source had records moves nothing.
#[test]
fn a_turn_sends_its_records_in_the_order_they_happened() {
    use std::io::Write;
    let inputs = private();
    let dir = private();
    let t = inputs.path().join("tail");
    file(&t, b"one\ntwo\n");
    let j = inputs.path().join("journal");
    let line = |c: &str, us: i64| {
        format!(
            r#"{{"__CURSOR":"{c}","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"{us}","_UID":"0","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"x"}}"#
        )
    };
    file(&j, format!("{}\n{}\n", line("c1", 1_000_000), line("c2", 2_000_000)).as_bytes());
    let c = config(dir.path(), vec![source(&t, "a", Kind::Tail), source(&j, "journal", Kind::JournalImport)]);
    let mut s = Supervisor::open(c, 5000, Default::default()).unwrap();
    tick(&mut s, 5000);
    let order: Vec<(String, String)> = {
        let mut st =
            s.db().prepare("SELECT source,body FROM spool WHERE source IN ('tail','journal') ORDER BY seq").unwrap();
        st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
            .unwrap()
            .map(|r| {
                let (source, body) = r.unwrap();
                let v = spud_proto::strict::parse(&body, &spud_proto::strict::Limits::EVENT).unwrap();
                let data = v.get("body").unwrap().get("data").unwrap().clone();
                let mark = data
                    .get("cursor")
                    .or_else(|| data.get("offset"))
                    .map(spud_proto::canonical::to_string)
                    .unwrap_or_default();
                (source, mark)
            })
            .collect()
    };
    let sources: Vec<&str> = order.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(sources, ["journal", "journal", "tail", "tail"], "{order:?}");
    assert_eq!(order[0].1, "\"c1\"");
    assert_eq!(order[1].1, "\"c2\"");
    let moved = state::counter(s.db(), "turn_records_reordered").unwrap();
    assert_eq!(moved, 4);
    // Only the tail has something new: nothing moves.
    std::fs::OpenOptions::new().append(true).open(&t).unwrap().write_all(b"three\n").unwrap();
    tick(&mut s, 6000);
    assert_eq!(state::counter(s.db(), "turn_records_reordered").unwrap(), moved);
}

/// The envelope time of each record collected in one turn, with its source, in sequence order:
/// `(source, observed_ms)` of the records after sequence `after`.
fn envelopes(s: &Supervisor, after: i64) -> Vec<(String, i64)> {
    let mut st = s
        .db()
        .prepare("SELECT source,body FROM spool WHERE seq>?1 AND source IN ('journal','audit','fim') ORDER BY seq")
        .unwrap();
    st.query_map([after], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
        .unwrap()
        .map(|r| {
            let (source, body) = r.unwrap();
            let v = spud_proto::strict::parse(&body, &spud_proto::strict::Limits::EVENT).unwrap();
            let outer = v.get("observed_ms").and_then(spud_proto::Value::as_i64).unwrap();
            assert_eq!(v.get("received_ms").and_then(spud_proto::Value::as_i64), Some(outer));
            let inner = v.get("body").unwrap().get("observed_ms").and_then(spud_proto::Value::as_i64);
            assert_eq!(inner, Some(outer), "the envelope inside the record says the same time");
            (source, outer)
        })
        .collect()
}

/// One turn reads journal entries seconds apart (one an hour old, one after the turn's own
/// time), audit events of both audit kinds and a file change. Each record's envelope time is
/// its own time (the journal's realtime, the audit time stamp); the file change keeps the
/// time the scan saw it. The hour-old entry keeps its time and is counted as old, the one
/// after the turn is given the turn's time and counted, and the turn leaves in an order that
/// agrees with the times.
#[test]
fn envelope_times_are_when_each_record_happened() {
    use std::io::Write;
    let inputs = private();
    let dir = private();
    let t0: i64 = 1_700_000_000_000;
    let t = t0 + 60_000;
    let j = inputs.path().join("journal");
    let a = inputs.path().join("audit");
    let x = inputs.path().join("exec");
    let f = inputs.path().join("watched");
    file(&j, b"");
    file(&a, b"");
    file(&x, b"");
    file(&f, b"before");
    let mut legacy = source(&a, "a", Kind::Audit);
    legacy.boot_id = "boot0".into();
    let mut exec = source(&x, "x", Kind::AuditExec);
    exec.boot_id = "boot0".into();
    let mut fim = source(&f, "f", Kind::Fim);
    fim.root = Some(inputs.path().into());
    fim.root_id = "r1".into();
    fim.interval_ms = 60_000;
    let c = config(dir.path(), vec![source(&j, "j", Kind::JournalImport), legacy, exec, fim]);
    let mut s = Supervisor::open(c, t0, Default::default()).unwrap();
    tick(&mut s, t0);
    let before: i64 = s.db().query_row("SELECT coalesce(max(seq),0) FROM spool", [], |r| r.get(0)).unwrap();
    let append = |p: &Path, text: String| {
        std::fs::OpenOptions::new().append(true).open(p).unwrap().write_all(text.as_bytes()).unwrap();
    };
    let entry = |c: &str, ms: i64| {
        format!(
            "{{\"__CURSOR\":\"{c}\",\"_BOOT_ID\":\"b\",\"__REALTIME_TIMESTAMP\":\"{}\",\"_UID\":\"0\",\"SYSLOG_IDENTIFIER\":\"sudo\",\"MESSAGE\":\"x\"}}\n",
            ms * 1000 + 999
        )
    };
    let stamp = |ms: i64, serial: u32| format!("audit({}.{:03}:{serial})", ms / 1000, ms % 1000);
    append(
        &j,
        [entry("c1", t - 3_600_000), entry("c2", t - 4_000), entry("c3", t - 1_000), entry("c4", t + 30_000)].concat(),
    );
    append(
        &a,
        format!("type=SYSCALL msg={}: pid=7 uid=0\ntype=EOE msg={}:\n", stamp(t - 3_500, 20), stamp(t - 3_500, 20)),
    );
    let promisc = |ms: i64, serial: u32| {
        format!(
            "type=ANOM_PROMISCUOUS msg={}: dev=eth0 prom=256 old_prom=0 auid=1000 uid=0 gid=0 ses=3\n",
            stamp(ms, serial)
        )
    };
    append(&x, [promisc(t - 3_000, 10), promisc(t - 2_500, 11)].concat());
    file(&f, b"after!");
    tick(&mut s, t);
    let got = envelopes(&s, before);
    let mut want = vec![
        ("journal", t - 3_600_000),
        ("journal", t - 4_000),
        ("audit", t - 3_500),
        ("audit", t - 3_000),
        ("audit", t - 2_500),
        ("journal", t - 1_000),
        ("journal", t),
        ("fim", t),
    ];
    // The two records at the turn's own time leave in the order they were admitted.
    let tail: Vec<&str> = got.iter().skip(6).map(|(s, _)| s.as_str()).collect();
    if tail == ["fim", "journal"] {
        want.swap(6, 7);
    }
    let want: Vec<(String, i64)> = want.into_iter().map(|(s, t)| (s.to_owned(), t)).collect();
    assert_eq!(got, want);
    assert!(got.windows(2).all(|w| w[0].1 <= w[1].1), "the order agrees with the envelope times: {got:?}");
    assert_eq!(state::counter(s.db(), "collected_old_journal").unwrap(), 1);
    assert_eq!(state::counter(s.db(), "time_clamped_journal").unwrap(), 1);
    assert_eq!(state::counter(s.db(), "collected_old_audit").unwrap(), 0);
    assert_eq!(state::counter(s.db(), "time_clamped_audit").unwrap(), 0);
    // The backlog's age in the health record is still that of its collection.
    let oldest: i64 =
        s.db().query_row("SELECT min(admitted_ms) FROM spool WHERE seq>?1", [before], |r| r.get(0)).unwrap();
    assert_eq!(oldest, t);
}

/// A group of the older `audit` kind that is still open at the end of one turn keeps the audit
/// time of its first record when a later turn closes it (the time is saved beside the group).
#[test]
fn an_audit_group_open_across_turns_keeps_its_own_time() {
    use std::io::Write;
    let inputs = private();
    let dir = private();
    let t: i64 = 1_700_000_000_000;
    let a = inputs.path().join("audit");
    file(&a, b"");
    let mut legacy = source(&a, "a", Kind::Audit);
    legacy.boot_id = "boot0".into();
    let mut s = Supervisor::open(config(dir.path(), vec![legacy]), t, Default::default()).unwrap();
    tick(&mut s, t);
    let mut w = std::fs::OpenOptions::new().append(true).open(&a).unwrap();
    w.write_all(b"type=SYSCALL msg=audit(1699999999.250:30): pid=7 uid=0\n").unwrap();
    tick(&mut s, t + 60_000);
    assert!(envelopes(&s, 0).is_empty(), "the group is still open");
    assert_eq!(count(&s, "endpoint_audit"), 1, "the group is still open");
    let saved: i64 =
        s.db().query_row("SELECT audit_ms FROM endpoint_audit_time WHERE serial='30'", [], |r| r.get(0)).unwrap();
    assert_eq!(saved, 1_699_999_999_250);
    w.write_all(b"type=EOE msg=audit(1699999999.250:30):\n").unwrap();
    tick(&mut s, t + 61_000);
    assert_eq!(envelopes(&s, 0), [("audit".to_owned(), 1_699_999_999_250)]);
    assert_eq!(rows(&s, "audit")[0].get("completion").and_then(spud_proto::Value::as_str), Some("eoe"));
    assert_eq!(count(&s, "endpoint_audit_time"), 0, "a closed group's time is not kept");
}

#[test]
fn blackbox_delivery_routes_routine_net_conn_locally_until_pulled_while_alerts_stream() {
    use std::net::Ipv4Addr;
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    };
    use std::time::Duration;
    let inputs = private();
    let dir = private();
    let proc_net = private();

    let hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    let hex_v4 = |ip: Ipv4Addr| format!("{:08X}", u32::from_ne_bytes(ip.octets()));
    let line = |l: Ipv4Addr, lp: u16, r: Ipv4Addr, rp: u16, st: u8, uid: u32| {
        format!(
            "   0: {}:{:04X} {}:{:04X} {:02X} 00000000:00000000 00:00000000 00000000 {:5}        0 12345\n",
            hex_v4(l),
            lp,
            hex_v4(r),
            rp,
            st,
            uid
        )
    };
    let tcp_path = proc_net.path().join("tcp");
    let mut init = String::from(hdr);
    init.push_str(&line(Ipv4Addr::UNSPECIFIED, 22, Ipv4Addr::UNSPECIFIED, 0, 0x0A, 0));
    file(&tcp_path, init.as_bytes());

    let mut net_src = source(inputs.path(), "net", Kind::NetConn);
    net_src.path = None;
    net_src.detect = true;
    net_src.delivery = spud_agent::supervisor::DeliveryMode::Blackbox;
    net_src.watch_ports = vec![4444];
    let mut cfg = config(dir.path(), vec![net_src]);
    cfg.blackbox = Some(spud_agent::blackbox::BlackboxConfig {
        allow_pull: true,
        min_free_bytes: spud_agent::blackbox::MIN_MIN_FREE_BYTES,
        ..Default::default()
    });

    let mut s = Supervisor::open(cfg, 1_000, Default::default()).unwrap();
    let now = Arc::new(AtomicU64::new(0));
    let reader = now.clone();
    s.set_recording_clock(Box::new(move || Duration::from_millis(reader.load(Relaxed))));
    let recorder_tick = |s: &mut Supervisor, at: i64| {
        now.store(at as u64, Relaxed);
        tick(s, at);
    };
    // The box reports only after a manager has offered support in a session; this test
    // has no uplink, so it records that statement as a session would.
    spud_agent::blackbox::set_peer_supported(s.db(), true).unwrap();
    s.set_net_conn_proc_dir("net", proc_net.path().to_path_buf()).unwrap();
    recorder_tick(&mut s, 1_000);
    assert!(rows(&s, "net").is_empty(), "baseline stays local in blackbox");
    // D3: records are buffered before a member is written; the box holds both.
    let held = |s: &mut Supervisor| {
        let b = s.blackbox_mut().unwrap().summary();
        b.records + b.buffered_records
    };
    assert_eq!(held(&mut s), 1);

    let local = Ipv4Addr::new(192, 0, 2, 10);
    let mut step2 = init;
    step2.push_str(&line(local, 41000, Ipv4Addr::new(198, 51, 100, 20), 443, 0x01, 1000));
    step2.push_str(&line(local, 41001, Ipv4Addr::new(198, 51, 100, 21), 4444, 0x01, 1000));
    file(&tcp_path, step2.as_bytes());

    recorder_tick(&mut s, 3_000);
    let spooled_net = rows(&s, "net");
    assert_eq!(spooled_net.len(), 1, "only the alert-eligible watch_port event goes to spool: {spooled_net:?}");
    let kinds: Vec<&str> =
        spooled_net.iter().filter_map(|d| d.get("kind").and_then(spud_proto::Value::as_str)).collect();
    assert!(kinds.contains(&"net_watch_port"), "{kinds:?}");
    assert!(!kinds.contains(&"net_conn_new"), "routine conn must stay in blackbox: {kinds:?}");
    assert!(held(&mut s) >= 2);

    let req = spud_wire::msg::BlackboxPullRequest {
        pull_id: "pull-net-1".into(),
        case_id: "case-net-1".into(),
        from_ms: 0,
        to_ms: 10_000,
        sources: vec!["net".into()],
        max_records: 16,
        max_bytes: 65_536,
        expires_ms: 0,
    };
    spud_agent::blackbox::stage_inbox_request(dir.path(), &req).unwrap();
    recorder_tick(&mut s, 5_000);

    // B1: a pulled record goes up as a copy of source `pull`, the original inside it.
    let pulled = rows(&s, "pull");
    assert!(
        pulled.iter().any(|d| {
            d.get("original_source").and_then(spud_proto::Value::as_str) == Some("net")
                && d.get("original").is_some_and(|o| {
                    o.get("kind").and_then(spud_proto::Value::as_str) == Some("net_conn_new")
                        && o.get("local_port").and_then(spud_proto::Value::as_i64) == Some(41001)
                        && o.get("remote_port").and_then(spud_proto::Value::as_i64) == Some(4444)
                        && o.get("first_seen").and_then(spud_proto::Value::as_str) == Some("open")
                })
        }),
        "the pulled watched connection's open copy must stage into spool: {pulled:?}"
    );
    let policy_rows = rows(&s, "blackbox");
    assert!(
        policy_rows.iter().any(|d| {
            d.get("kind").and_then(spud_proto::Value::as_str) == Some("blackbox_pull_result")
                && d.get("status").and_then(spud_proto::Value::as_str) == Some("completed")
        }),
        "missing completion policy event: {policy_rows:?}"
    );

    recorder_tick(&mut s, 70_000);
    let health = rows(&s, "health");
    // D4/D6/E4: every heartbeat carries the box's state and chain: inside the short health
    // record, or, when that record has no room for it, as its own control record.
    let alone: Vec<_> = rows(&s, "blackbox")
        .into_iter()
        .filter(|d| d.get("kind").and_then(spud_proto::Value::as_str) == Some(spud_agent::blackbox::HEARTBEAT_KIND))
        .collect();
    let last = health.last().unwrap();
    let bb = last.get("bb").or_else(|| alone.last().and_then(|d| d.get("bb"))).unwrap();
    assert!(last.get("bb").is_some() || alone.len() == 1, "one value per heartbeat: {alone:?}");
    assert_eq!(bb.get("st").and_then(spud_proto::Value::as_str), Some("recording"));
    assert_eq!(bb.get("h").and_then(spud_proto::Value::as_str).map(str::len), Some(32), "a chain head after flushes");
}

#[test]
fn opt_in_arp_watch_and_posture_export_wire_into_supervisor_and_refuse_bad_configs() {
    use spud_agent::supervisor::ConfigFile;

    let dir = private();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let inputs = dir.path().join("in");
    std::fs::create_dir_all(&inputs).unwrap();
    let log_path = inputs.join("app.log");
    file(&log_path, b"hello\n");
    let proc_net = dir.path().join("proc_net");
    std::fs::create_dir_all(&proc_net).unwrap();
    let posture_out = dir.path().join("posture-snapshot.json");

    let cfg_path = dir.path().join("agent.toml");
    let toml_text = format!(
        r#"state_dir = "{state}"
device = "0101010101010101010101010101010101010101010101010101010101010101"
epoch = 1
policy_digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[[sources]]
id = "app"
kind = "tail"
path = "{log}"
expected_uid = {uid}

[arp_watch]
enabled = true
interval_ms = 5000
gateway_ips = ["192.0.2.1"]

[posture_export]
enabled = true
output_path = "{posture}"
host_id = "sensor-host.example"
interval_secs = 60
ttl_secs = 600
"#,
        state = state.display(),
        log = log_path.display(),
        uid = spud_store::fs::current_uid(),
        posture = posture_out.display(),
    );
    file(&cfg_path, toml_text.as_bytes());

    // Seed /proc/net/arp baseline and /proc/net/tcp listener before starting.
    let arp_path = proc_net.join("arp");
    file(
        &arp_path,
        b"IP address       HW type     Flags       HW address            Mask     Device\n\
192.0.2.1        0x1         0x2         00:00:5e:00:53:01     *        eth0\n",
    );
    let tcp_path = proc_net.join("tcp");
    file(
        &tcp_path,
        b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10001 1 0 0 0\n",
    );

    let ConfigFile { config, canary, arp_watch, posture_export, proc_watch, persistence_watch } =
        ConfigFile::parse(&cfg_path).unwrap();
    assert!(canary.is_none() && proc_watch.is_none() && persistence_watch.is_none());
    assert!(arp_watch.as_ref().is_some_and(|a| a.active()));
    assert!(posture_export.as_ref().is_some_and(|p| p.active()));

    let mut sup = Supervisor::open(config, 1_800_000_000_000, BTreeMap::new())
        .unwrap()
        .with_arp_watch(arp_watch)
        .unwrap()
        .with_posture_export(posture_export)
        .unwrap();
    sup.set_arp_watch_proc_dir(proc_net.clone()).unwrap();
    sup.set_posture_export_proc_dir(proc_net.clone()).unwrap();

    // Tick 1: baseline ARP table (0 flips) and write initial posture snapshot (0600).
    let cancel = Cancellation::default();
    sup.tick(1_800_000_000_000, &cancel).unwrap();
    assert_eq!(sup.arp_watch_flips(), 0);
    assert_eq!(sup.posture_export_counts(), (1, 0));
    let mode = std::fs::symlink_metadata(&posture_out).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let snap =
        spud_proto::strict::parse(&std::fs::read(&posture_out).unwrap(), &spud_proto::strict::Limits::EVENT).unwrap();
    assert_eq!(snap.get("schema").and_then(spud_proto::Value::as_str), Some("spudguard.posture-pack.snapshot.v1"));
    assert_eq!(snap.get("host_id").and_then(spud_proto::Value::as_str), Some("sensor-host.example"));
    assert_eq!(snap.get("listeners_complete").and_then(spud_proto::Value::as_bool), Some(true));
    let listeners = snap.get("listeners").and_then(spud_proto::Value::as_array).unwrap();
    assert_eq!(listeners.len(), 1);
    assert_eq!(listeners[0].get("port").and_then(spud_proto::Value::as_i64), Some(22));

    // Tick 2 (+6s): gateway MAC flips -> arp_mac_flip alert admitted to spool.
    file(
        &arp_path,
        b"IP address       HW type     Flags       HW address            Mask     Device\n\
192.0.2.1        0x1         0x2         00:00:5e:00:53:02     *        eth0\n",
    );
    sup.tick(1_800_000_006_000, &cancel).unwrap();
    assert_eq!(sup.arp_watch_flips(), 1);
    let net_rows = rows(&sup, "net");
    assert_eq!(net_rows.len(), 1, "{net_rows:?}");
    assert_eq!(net_rows[0].get("kind").and_then(spud_proto::Value::as_str), Some("arp_mac_flip"));
    assert_eq!(net_rows[0].get("ip").and_then(spud_proto::Value::as_str), Some("192.0.2.1"));
    assert_eq!(net_rows[0].get("is_gateway").and_then(spud_proto::Value::as_bool), Some(true));
    // Posture snapshot interval (60s) has not elapsed yet -> still 1 write.
    assert_eq!(sup.posture_export_counts(), (1, 0));

    // Config refusal checks: non-canonical/unspecified/multicast/broadcast IPs in [arp_watch]
    // and state_dir overlap / leading punctuation in [posture_export].
    for bad_gw in ["not-an-ip", "0.0.0.0", "224.0.0.1", "255.255.255.255"] {
        let bad_arp = dir.path().join("bad-arp.toml");
        file(&bad_arp, toml_text.replace("192.0.2.1", bad_gw).as_bytes());
        assert_eq!(ConfigFile::parse(&bad_arp).unwrap_err().code(), "arp_watch_config", "{bad_gw}");
    }

    let bad_posture = dir.path().join("bad-posture.toml");
    let overlap = state.join("posture.json");
    file(
        &bad_posture,
        toml_text.replace(&posture_out.display().to_string(), &overlap.display().to_string()).as_bytes(),
    );
    assert_eq!(ConfigFile::parse(&bad_posture).unwrap_err().code(), "posture_export_config");

    // Leading punctuation in posture host_id is refused to match spud-intel::text::is_token.
    let bad_host = dir.path().join("bad-host.toml");
    file(&bad_host, toml_text.replace("sensor-host.example", ".leading-dot").as_bytes());
    assert_eq!(ConfigFile::parse(&bad_host).unwrap_err().code(), "posture_export_config");

    // Partial ARP admission on spool capacity exhaustion still records committed prefix
    // accounting (records, bytes, progress) and spool ordering runs.
    let pdir = dir.path().join("partial");
    let pstate = pdir.join("state");
    let pproc = pdir.join("proc_net");
    std::fs::create_dir_all(&pstate).unwrap();
    std::fs::set_permissions(&pstate, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir_all(&pproc).unwrap();
    let plog = pdir.join("tail.log");
    file(&plog, b"");
    let pcfg_path = pdir.join("agent.toml");
    let ptoml = format!(
        r#"state_dir = "{state}"
device = "0202020202020202020202020202020202020202020202020202020202020202"
epoch = 1
policy_digest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

[spool]
max_records = 256
control_reserve_percent = 50

[[sources]]
id = "t1"
kind = "tail"
path = "{log}"
expected_uid = {uid}

[arp_watch]
enabled = true
interval_ms = 5000
"#,
        state = pstate.display(),
        log = plog.display(),
        uid = spud_store::fs::current_uid(),
    );
    file(&pcfg_path, ptoml.as_bytes());
    let mut base_arp = String::from("IP address       HW type     Flags       HW address            Mask     Device\n");
    let mut flip_arp = base_arp.clone();
    for i in 1u8..=192 {
        base_arp
            .push_str(&format!("198.51.100.{i}    0x1         0x2         02:00:00:00:01:{i:02x}     *        eth0\n"));
        flip_arp
            .push_str(&format!("198.51.100.{i}    0x1         0x2         02:00:00:00:02:{i:02x}     *        eth0\n"));
    }
    file(&pproc.join("arp"), base_arp.as_bytes());
    let ConfigFile { config: pcfg, arp_watch: parp, .. } = ConfigFile::parse(&pcfg_path).unwrap();
    let mut psup = Supervisor::open(pcfg, 1_800_000_000_000, BTreeMap::new()).unwrap().with_arp_watch(parp).unwrap();
    psup.set_arp_watch_proc_dir(pproc.clone()).unwrap();
    let t1 = psup.tick(1_800_000_000_000, &cancel).unwrap();
    assert_eq!(t1.records, 0);
    assert_eq!(t1.bytes, base_arp.len() as u64, "exact raw /proc/net/arp bytes must be charged");

    // Append a tail line in the same turn as 192 ARP flips so both tail and arp_watch runs enter
    // spool::order_turn together, while ARP hits spool_full after committing its initial chunk.
    let tail_line = b"same-turn tail event\n";
    file(&plog, tail_line);
    file(&pproc.join("arp"), flip_arp.as_bytes());
    let t2 = psup.tick(1_800_000_006_000, &cancel).unwrap();
    let committed = psup.arp_watch_flips();
    assert!(committed == 64 || committed == 128, "expected partial prefix before spool_full, got {committed}");
    assert_eq!(t2.records as u64, committed + 1, "tail + committed ARP prefix must both be accounted");
    assert!(
        t2.bytes >= (flip_arp.len() + tail_line.len()) as u64,
        "source + admitted bytes must be charged: {}",
        t2.bytes
    );
    assert!(t2.progress, "committed prefix must mark turn progress");
    assert!(t2.budget_exhausted, "remaining pending flips must signal more work");
    assert_eq!(rows(&psup, "net").len() as u64, committed);
    assert_eq!(rows(&psup, "tail").len(), 1);

    // Cross-source turn ordering: free committed spool rows, then run turn 3 at +6s with a newer
    // tail record (t = ...012_000) arriving in the same turn as older pending ARP flips
    // (observed_ms = ...006_000, still pending from t2). Even when a later ARP chunk hits spool_full,
    // spool::order_turn must place every older pending `net` observation BEFORE the newer `tail` row.
    psup.db().execute("DELETE FROM spool", []).unwrap();
    {
        use std::io::Write;
        std::fs::OpenOptions::new().append(true).open(&plog).unwrap().write_all(b"newer-tail-after-arp\n").unwrap();
    }
    let t3 = psup.tick(1_800_000_012_000, &cancel).unwrap();
    assert!(t3.progress);
    let ordered_sources: Vec<String> = {
        let mut st = psup.db().prepare("SELECT source FROM spool WHERE source IN ('tail','net') ORDER BY seq").unwrap();
        st.query_map([], |r| r.get::<_, String>(0)).unwrap().map(|r| r.unwrap()).collect()
    };
    assert!(ordered_sources.len() >= 65, "expected >=64 older ARP flips + 1 newer tail, got {}", ordered_sources.len());
    let tail_pos = ordered_sources.iter().position(|s| s == "tail").expect("newer tail row");
    assert_eq!(
        tail_pos,
        ordered_sources.len() - 1,
        "older pending ARP flips (t=...006_000) must sort ahead of newer tail (t=...012_000): {ordered_sources:?}"
    );
    assert!(ordered_sources[..tail_pos].iter().all(|s| s == "net"));
    assert!(
        state::counter(psup.db(), "turn_records_reordered").unwrap() >= ordered_sources.len() as u64,
        "spool::order_turn must record reordered cross-source count"
    );

    // Step with remaining byte budget below 96 KiB snapshot ceiling must defer without reading.
    let mut low_budget_col = spud_agent::arp_watch::ArpWatchCollector::new(spud_agent::arp_watch::ArpWatchConfig {
        id: "arp-low".to_owned(),
        proc_net_dir: pproc.clone(),
        gateway_ips: Default::default(),
        entry_ttl_ms: 600_000,
        cooldown_ms: 60_000,
    });
    struct NoopSink;
    impl spud_agent::EventSink for NoopSink {
        fn admit(&mut self, events: &[spud_agent::AgentEvent]) -> Result<spud_agent::Admission, spud_agent::SinkError> {
            Ok(spud_agent::Admission { accepted: events.len(), duplicates: 0 })
        }
    }
    let deferred = low_budget_col.step_bounded(&mut NoopSink, 1_800_000_000_000, 64, 4096, || false);
    assert_eq!(deferred.accepted, 0);
    assert_eq!(deferred.bytes, 0);
    assert!(deferred.more, "snapshot exceeding remaining byte allowance must defer");
    assert!(deferred.error.is_none());
}

#[test]
fn opt_in_proc_watch_and_persistence_watch_wire_into_supervisor() {
    use spud_agent::supervisor::ConfigFile;
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let proc_root = dir.path().join("proc");
    let ld_preload = dir.path().join("ld.so.preload");
    let cron_dir = dir.path().join("cron.d");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir_all(proc_root.join("777")).unwrap();
    std::fs::create_dir_all(&cron_dir).unwrap();
    let log = dir.path().join("tail.log");
    file(&log, b"");
    symlink("/memfd:stage2 (deleted)", proc_root.join("777/exe")).unwrap();
    file(&proc_root.join("777/comm"), b"stage2\n");
    file(&proc_root.join("modules"), b"ext4 1024 1 - Live 0x0\n");

    let cfg_path = dir.path().join("agent.toml");
    let toml_text = format!(
        r#"state_dir = "{state}"
device = "0303030303030303030303030303030303030303030303030303030303030303"
epoch = 1
policy_digest = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

[[sources]]
id = "t1"
kind = "tail"
path = "{log}"
expected_uid = {uid}

[proc_watch]
enabled = true
interval_ms = 5000

[persistence_watch]
enabled = true
interval_ms = 5000
"#,
        state = state.display(),
        log = log.display(),
        uid = spud_store::fs::current_uid(),
    );
    file(&cfg_path, toml_text.as_bytes());
    let ConfigFile { config, proc_watch, persistence_watch, .. } = ConfigFile::parse(&cfg_path).unwrap();
    let mut sup = Supervisor::open(config, 1_800_000_000_000, BTreeMap::new())
        .unwrap()
        .with_proc_watch(proc_watch)
        .unwrap()
        .with_persistence_watch(persistence_watch)
        .unwrap();
    sup.set_proc_watch_test_paths(proc_root.clone(), ld_preload.clone()).unwrap();
    sup.set_persistence_watch_targets(vec![spud_agent::persistence_watch::PersistenceTarget {
        category: "cron",
        path: cron_dir.clone(),
        is_dir: true,
    }])
    .unwrap();

    let cancel = Cancellation::default();
    // Tick 1: memfd fires immediately; persistence_watch silently baselines.
    sup.tick(1_800_000_000_000, &cancel).unwrap();
    assert_eq!(sup.proc_watch_alerts(), 1);
    assert_eq!(sup.persistence_watch_changes(), 0);
    let audit_rows = rows(&sup, "audit");
    assert_eq!(audit_rows.len(), 1);
    assert_eq!(audit_rows[0].get("kind").and_then(spud_proto::Value::as_str), Some("proc_memfd_exec"));

    // Tick 2 (+6s): drop a cron persistence file -> Source::Fim alert admitted to spool.
    file(&cron_dir.join("evil-job"), b"* * * * * root /usr/bin/id\n");
    sup.tick(1_800_000_006_000, &cancel).unwrap();
    assert_eq!(sup.persistence_watch_changes(), 1);
    let fim_rows = rows(&sup, "fim");
    assert_eq!(fim_rows.len(), 1);
    assert_eq!(fim_rows[0].get("kind").and_then(spud_proto::Value::as_str), Some("persistence_change"));
    assert_eq!(fim_rows[0].get("category").and_then(spud_proto::Value::as_str), Some("cron"));
    assert_eq!(fim_rows[0].get("action").and_then(spud_proto::Value::as_str), Some("added"));
}
