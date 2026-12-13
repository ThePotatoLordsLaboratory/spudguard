#![forbid(unsafe_code)]
use spud_agent::{
    state,
    supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor},
};
use std::{io::Write, os::unix::fs::PermissionsExt, path::Path};
fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn file(p: &Path, b: &[u8]) {
    std::fs::write(p, b).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}
fn append(p: &Path, b: &[u8]) {
    std::fs::OpenOptions::new().append(true).open(p).unwrap().write_all(b).unwrap();
}
fn source(p: &Path, id: &str, kind: Kind) -> SourceConfig {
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
fn config(p: &Path, sources: Vec<SourceConfig>) -> Config {
    Config {
        state_dir: p.into(),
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
fn rows(s: &Supervisor, src: &str) -> Vec<spud_proto::Value> {
    let mut st = s.db().prepare("SELECT body FROM spool WHERE source=?1 ORDER BY seq").unwrap();
    st.query_map([src], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|r| {
            spud_proto::strict::parse(&r.unwrap(), &spud_proto::strict::Limits::EVENT)
                .unwrap()
                .get("body")
                .unwrap()
                .get("data")
                .unwrap()
                .clone()
        })
        .collect()
}
fn tick(s: &mut Supervisor, n: i64) {
    s.tick(n, &Cancellation::default()).unwrap();
}

#[test]
fn review_audit_malformed_prefix_taint_survives_poll_boundary() {
    let input = private();
    let dir = private();
    let p = input.path().join("audit");
    // A rejected header can be a missing component of the immediately following group.
    file(&p,b"type=SYSCALL msg=audit(1.0:42):bad_header\ntype=EXECVE msg=audit(1.0:42): argc=1 a0=REVIEW_ARG_SENTINEL\ntype=EOE msg=audit(1.0:42):\n");
    // Deliberately malformed first header must fail parse: omit the required ): sequence.
    file(&p,b"type=SYSCALL msg=audit(1.0:42 BROKEN\ntype=EXECVE msg=audit(1.0:42): argc=1 a0=REVIEW_ARG_SENTINEL\ntype=EOE msg=audit(1.0:42):\n");
    let mut src = source(&p, "a", Kind::Audit);
    src.boot_id = "boot".into();
    let make = || {
        let mut c = config(dir.path(), vec![src.clone()]);
        c.max_records = 1;
        c
    };
    let mut s = Supervisor::open(make(), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    assert_eq!(spud_agent::tail::health(s.db(), "a").unwrap().quarantined_records, 1);
    // Reopen adds a restart to the same natural batch boundary.
    drop(s);
    let mut s = Supervisor::open(make(), 2000, Default::default()).unwrap();
    tick(&mut s, 2000);
    tick(&mut s, 3000);
    let r = rows(&s, "audit");
    assert_eq!(r.len(), 1);
    println!(
        "audit_after_rejected_prefix={:?}; incomplete_groups={}",
        r,
        state::counter(s.db(), "audit_incomplete_groups").unwrap()
    );
    assert!(!format!("{r:?}").contains("REVIEW_ARG_SENTINEL"));
    assert_eq!(
        r[0].get("assembly_complete"),
        Some(&spud_proto::Value::Bool(false)),
        "rejected component cannot become a complete assembly merely across a poll boundary"
    );
}

#[test]
fn review_source_round_robin_survives_finite_restarts() {
    let input = private();
    let dir = private();
    let a = input.path().join("a");
    let b = input.path().join("b");
    file(&a, b"a\n");
    file(&b, b"b\n");
    let make = || config(dir.path(), vec![source(&a, "a", Kind::Tail), source(&b, "b", Kind::Tail)]);
    for n in 0..4 {
        if n > 0 {
            append(&a, b"a\n");
        }
        let mut s = Supervisor::open(make(), n * 1000, Default::default()).unwrap();
        tick(&mut s, n * 1000);
    }
    let s = Supervisor::open(make(), 4000, Default::default()).unwrap();
    let a_offset = spud_agent::tail::health(s.db(), "a").unwrap().offset;
    let b_offset = spud_agent::tail::health(s.db(), "b").unwrap().offset;
    println!("after_four_one_tick_runs a_offset={a_offset} b_offset={b_offset}");
    assert!(
        b_offset > 0,
        "a continuously ready first source must not starve a ready second source across supported finite runs"
    );
}

#[test]
fn review_health_recovers_after_restart_clock_rollback() {
    let input = private();
    let dir = private();
    let p = input.path().join("log");
    file(&p, b"a\n");
    let make = || config(dir.path(), vec![source(&p, "a", Kind::Tail)]);
    let mut s = Supervisor::open(make(), 3_600_000, Default::default()).unwrap();
    tick(&mut s, 3_600_000);
    let h = rows(&s, "health").len();
    drop(s);
    append(&p, b"b\n");
    let mut s = Supervisor::open(make(), 0, Default::default()).unwrap();
    tick(&mut s, 60_000);
    tick(&mut s, 120_000);
    println!(
        "health_before={h} health_after_rollback_120s={} tail_offset={}",
        rows(&s, "health").len(),
        spud_agent::tail::health(s.db(), "a").unwrap().offset
    );
    assert!(
        rows(&s, "health").len() > h,
        "a recovered collecting agent must resume bounded health reports after a backward clock restart"
    );
}

struct Failed(std::sync::mpsc::SyncSender<()>);
impl spud_agent::worker::UploadAttempt for Failed {
    fn attempt(&mut self, _: i64, _: tokio_util::sync::CancellationToken) -> Result<usize, spud_agent::AgentError> {
        self.0.send(()).unwrap();
        Err(spud_agent::error::reject("review_failure"))
    }
}
#[test]
fn review_uplink_recovers_after_restart_clock_rollback() {
    fn observe(path: &std::path::Path) -> spud_store::Db {
        spud_store::open_ro(
            &spud_store::DbPath::new(path.join(state::STATE_DB_NAME)).unwrap(),
            &spud_store::OpenOptions::read_only(),
        )
        .unwrap()
    }
    fn durable(db: &spud_store::Db, expected: u64) {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while state::counter(db, "uplink_attempts").unwrap() < expected {
            assert!(std::time::Instant::now() < until, "entered upload did not become durable");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    let dir = private();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let mut w = spud_agent::worker::Worker::start(Failed(tx.clone()), dir.path().into()).unwrap();
    let db = observe(dir.path());
    w.tick(3_600_000).unwrap();
    rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
    durable(&db, 1);
    drop(db);
    w.stop().unwrap();
    let mut w = spud_agent::worker::Worker::start(Failed(tx), dir.path().into()).unwrap();
    let db = observe(dir.path());
    for n in [0, 60_000] {
        w.tick(n).unwrap();
    }
    // Isolate rollback scheduling: require durable accounting as well as
    // adapter entry before advancing the next simulated clock sample.
    rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
    durable(&db, 2);
    w.tick(120_000).unwrap();
    drop(db);
    w.stop().unwrap();
    let db = state::open_state(dir.path(), 120_000).unwrap();
    let attempts = state::counter(&db, "uplink_attempts").unwrap();
    println!("attempts_after_rollback_120s={attempts}");
    assert!(
        attempts > 1,
        "persisted future-wall deadline must not suppress attempts for an hour after restart rollback"
    );
    assert_eq!(attempts, 2);
    assert_eq!(state::counter(&db, "uplink_clock_rebases").unwrap(), 1);
}

#[test]
fn review_audit_timeout_does_not_depend_on_missing_file_reopening() {
    let input = private();
    let dir = private();
    let p = input.path().join("audit");
    file(&p, b"type=SYSCALL msg=audit(1.0:7): pid=12\n");
    let mut a = source(&p, "a", Kind::Audit);
    a.boot_id = "boot".into();
    let mut s = Supervisor::open(config(dir.path(), vec![a]), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    std::fs::rename(&p, input.path().join("retained-old-audit")).unwrap();
    for n in [1000, 3000, 7000, 15000, 31000, 63000] {
        tick(&mut s, n);
    }
    let pending: i64 = s.db().query_row("SELECT count(*) FROM endpoint_audit", [], |r| r.get(0)).unwrap();
    println!(
        "after_missing_source_63s pending={pending} audit_summaries={} source_failures={}",
        rows(&s, "audit").len(),
        state::counter(s.db(), "source_failures").unwrap()
    );
    assert!(
        !rows(&s, "audit").is_empty(),
        "already-durable audit groups must produce a bounded timeout summary even when the source cannot reopen"
    );
}
