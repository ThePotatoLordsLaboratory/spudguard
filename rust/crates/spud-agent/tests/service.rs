//! Continuous service mode: SIGTERM/SIGINT shutdown, restart without loss or
//! duplicates, an unreachable manager with bounded spool and paced retries.
//! Loopback only: the "manager" address is a closed loopback port.
#![forbid(unsafe_code)]
use nix::{sys::signal::Signal, unistd::Pid};
use spud_agent::{
    AgentError, state,
    supervisor::{Config, Kind, SourceConfig, Supervisor},
};
use std::{
    collections::BTreeSet,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command},
    time::{Duration, Instant},
};

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn file(p: &Path, b: &[u8]) {
    std::fs::write(p, b).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}
/// `n` lines of exactly 8 bytes each.
fn lines(n: usize) -> Vec<u8> {
    (0..n).map(|i| format!("line{i:03}\n")).collect::<String>().into_bytes()
}
fn observer(state: &Path) -> spud_store::Db {
    spud_store::open_ro(
        &spud_store::DbPath::new(state.join(state::STATE_DB_NAME)).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap()
}
fn offset(db: &spud_store::rusqlite::Connection) -> i64 {
    db.query_row("SELECT coalesce(max(offset),0) FROM tail_cursors", [], |r| r.get(0)).unwrap()
}
/// Tail offsets of every spooled tail record, in spool order.
fn tail_offsets(db: &spud_store::rusqlite::Connection) -> Vec<u64> {
    let mut st = db.prepare("SELECT body FROM spool WHERE source='tail' ORDER BY seq").unwrap();
    st.query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|b| {
            let v = spud_proto::strict::parse(&b.unwrap(), &spud_proto::strict::Limits::EVENT).unwrap();
            v.get("body").unwrap().get("data").unwrap().get("offset").unwrap().as_u64().unwrap()
        })
        .collect()
}
struct Setup {
    _dir: tempfile::TempDir,
    state: PathBuf,
    config: PathBuf,
}
fn setup(input: &[u8], uplink: Option<String>) -> Setup {
    let dir = private();
    let inputs = dir.path().join("input");
    std::fs::create_dir(&inputs).unwrap();
    std::fs::set_permissions(&inputs, std::fs::Permissions::from_mode(0o700)).unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let source = inputs.join("log");
    file(&source, input);
    let config = dir.path().join("agent.toml");
    file(
        &config,
        format!(
            // `[turn] records=16` keeps a turn to one 16-line slice, so these
            // timed tests can stop the service mid-collection.
            "state_dir={state:?}\ndevice='{}'\nepoch=1\npolicy_digest='{}'\n{}\n[turn]\nrecords=16\n[[sources]]\nid='fixture'\nkind='tail'\npath={source:?}\nexpected_uid={}\nfrom_start=true\n",
            "01".repeat(32),
            "02".repeat(32),
            uplink.unwrap_or_default(),
            spud_store::fs::current_uid()
        )
        .as_bytes(),
    );
    Setup { _dir: dir, state, config }
}
fn start(cfg: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_spud-agent"))
        .arg("--config")
        .arg(cfg)
        .args(["--supervise", "--service"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap()
}
fn signal(child: &Child, sig: Signal) {
    nix::sys::signal::kill(Pid::from_raw(i32::try_from(child.id()).unwrap()), sig).unwrap();
}
fn wait_exit(mut child: Child) -> std::process::ExitStatus {
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < until, "service did not stop after the signal");
        std::thread::sleep(Duration::from_millis(50));
    }
}
/// utime+stime in clock ticks (USER_HZ=100 on Linux).
fn cpu_ticks(pid: u32) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let rest = &stat[stat.rfind(')').unwrap() + 2..];
    let f: Vec<&str> = rest.split(' ').collect();
    f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap()
}

#[test]
fn service_mode_is_explicit() {
    let s = setup(b"", None);
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_spud-agent")).arg("--config").arg(&s.config).args(args).output().unwrap()
    };
    assert!(!run(&["--service"]).status.success());
    assert!(!run(&["--supervise", "--service", "--ticks", "1"]).status.success());
    assert!(!run(&["--supervise", "--service", "--once"]).status.success());
    assert!(run(&["--supervise", "--service", "--check"]).status.success());
    // Finite mode is unchanged.
    assert!(run(&["--supervise", "--ticks", "1"]).status.success());
}

/// What systemd hears from a sensor with nothing to collect: ready, a ping every turn, the stop.
#[test]
fn a_quiet_service_pings_its_watchdog_every_turn() {
    let s = setup(b"", None);
    let path = s.state.with_file_name("notify");
    let socket = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_spud-agent"))
        .arg("--config")
        .arg(&s.config)
        .args(["--supervise", "--service"])
        .env("NOTIFY_SOCKET", &path)
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let hear = || {
        let mut buf = [0; 64];
        let n = socket.recv(&mut buf).unwrap();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    };
    assert_eq!(hear(), "READY=1");
    for _ in 0..4 {
        assert_eq!(hear(), "WATCHDOG=1");
    }
    signal(&child, Signal::SIGTERM);
    loop {
        match hear().as_str() {
            "WATCHDOG=1" => {}
            other => break assert_eq!(other, "STOPPING=1"),
        }
    }
    assert!(wait_exit(child).success());
}

#[test]
fn sigterm_mid_collection_then_restart_has_no_loss_or_duplicate() {
    const N: usize = 80; // 16 lines per 1 s turn: about five turns of work.
    let s = setup(&lines(N), None);
    let child = start(&s.config);
    std::thread::sleep(Duration::from_millis(1500));
    signal(&child, Signal::SIGTERM);
    let status = wait_exit(child);
    assert!(status.success(), "{status:?}");
    let db = state::open_state(&s.state, 1).unwrap();
    let first = offset(&db);
    assert!(first > 0 && first < (N * 8) as i64, "stopped mid-collection at {first}");
    // Cursor and spool agree exactly at the stop point.
    assert_eq!(tail_offsets(&db).len() * 8, first as usize);
    drop(db);

    // Restart (SIGINT this time) and let it finish the file.
    let child = start(&s.config);
    let obs = observer(&s.state);
    let until = Instant::now() + Duration::from_secs(30);
    while offset(&obs) < (N * 8) as i64 {
        assert!(Instant::now() < until, "restarted service made no progress");
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(obs);
    signal(&child, Signal::SIGINT);
    assert!(wait_exit(child).success());
    let db = state::open_state(&s.state, 2).unwrap();
    let offsets = tail_offsets(&db);
    let unique: BTreeSet<u64> = offsets.iter().copied().collect();
    assert_eq!(offsets.len(), N, "every line exactly once");
    assert_eq!(unique, (0..N as u64).map(|i| i * 8).collect());
    assert_eq!(state::counter(&db, "service_stops").unwrap(), 2);
    assert_eq!(state::counter(&db, "supervisor_starts").unwrap(), 2);
    assert!(!state::latches(&db).unwrap().iter().any(|l| l.starts_with("service")));
}

fn uplink_section(dir: &Path, port: u16) -> String {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let leaf = CertificateParams::new(vec!["agent.example.test".into()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let cert = leaf.signed_by(&key, &issuer).unwrap();
    let (ca_file, cert_file, key_file) = (dir.join("ca.pem"), dir.join("cert.pem"), dir.join("key.pem"));
    file(&ca_file, ca_cert.pem().as_bytes());
    file(&cert_file, cert.pem().as_bytes());
    file(&key_file, key.serialize_pem().as_bytes());
    format!(
        "[uplink]\naddress='127.0.0.1:{port}'\nserver_name='manager.example.test'\nca_file={ca_file:?}\ncertificate_file={cert_file:?}\nprivate_key_file={key_file:?}\nmanager_spki_pin='{}'\npin_generation=1\nboot_id='boot1'\n",
        "aa".repeat(32)
    )
}

#[test]
fn unreachable_manager_keeps_collecting_backs_off_and_reports_backlog() {
    // A loopback port that was bound and released: connections are refused.
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let pki = private();
    let s = setup(&lines(40), Some(uplink_section(pki.path(), port)));
    let child = start(&s.config);
    let pid = child.id();
    std::thread::sleep(Duration::from_millis(6500));
    let cpu = cpu_ticks(pid);
    signal(&child, Signal::SIGTERM);
    assert!(wait_exit(child).success());
    // A busy loop would use about 650 ticks here; the paced service uses few.
    assert!(cpu < 200, "cpu ticks {cpu} in 6.5 s");
    let db = state::open_state(&s.state, 1).unwrap();
    let attempts = state::counter(&db, "uplink_attempts").unwrap();
    // Backoff 1 s, 2 s, 4 s ...: at most four attempts in 6.5 s, never a storm.
    assert!((1..=4).contains(&attempts), "attempts {attempts}");
    assert_eq!(state::counter(&db, "uplink_attempt_failures").unwrap(), attempts);
    // Delivery has failed (latched) once two attempts in a row failed; one is only retried.
    let latched = state::latches(&db).unwrap().contains(&"uplink_incomplete".to_owned());
    assert_eq!(latched, attempts >= 2, "attempts {attempts}");
    // Collection continued into the spool; nothing was acknowledged or dropped.
    assert_eq!(tail_offsets(&db).len(), 40);
    // Heartbeats carry the backlog for the manager to see once delivery resumes.
    let mut st = db.prepare("SELECT body FROM spool WHERE source='health' ORDER BY seq").unwrap();
    let beats: Vec<spud_proto::Value> = st
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|b| {
            let v = spud_proto::strict::parse(&b.unwrap(), &spud_proto::strict::Limits::EVENT).unwrap();
            v.get("body").unwrap().get("data").unwrap().clone()
        })
        .collect();
    assert!(!beats.is_empty());
    assert!(beats.iter().all(|b| b.get("backlog_records").is_some() && b.get("uplink_attempt_failures").is_some()));
}

struct Unreachable;
impl spud_agent::worker::UploadAttempt for Unreachable {
    fn attempt(&mut self, _: i64, _: tokio_util::sync::CancellationToken) -> Result<usize, AgentError> {
        Err(spud_agent::error::reject("connect_refused"))
    }
}

#[test]
fn bounded_spool_under_outage_holds_cursor_then_drains_without_loss() {
    const N: u64 = 60;
    let input = private();
    let dir = private();
    let p = input.path().join("log");
    file(&p, &lines(N as usize));
    let config = || Config {
        state_dir: dir.path().into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources: vec![SourceConfig {
            argv_mode: Default::default(),
            id: "fixture".into(),
            kind: Kind::Tail,
            path: Some(p.clone()),
            expected_uid: spud_store::fs::current_uid(),
            boot_id: String::new(),
            root: None,
            root_id: String::new(),
            interval_ms: 1000,
            message_text: Vec::new(),
            line_text: false,
            detect: false,
            extra_roots: Vec::new(),
            // These tests write lines before the first poll and expect them read.
            from_start: true,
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
    };
    let limits = spud_agent::spool::Limits { records: 20, ..Default::default() };
    let mut s = Supervisor::open_with_limits(config(), 0, Default::default(), limits).unwrap();
    let worker = spud_agent::worker::Worker::start(Unreachable, dir.path().into()).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let report = rt
        .block_on(spud_agent::service::run(&mut s, Some(worker), std::future::pending(), Some(4)))
        .unwrap();
    assert_eq!(report.turns, 4);
    let db = s.db();
    let spooled: i64 = db.query_row("SELECT count(*) FROM spool", [], |r| r.get(0)).unwrap();
    assert!(spooled <= 20, "spool bounded: {spooled}");
    // Full spool is backpressure: the cursor covers exactly what was admitted.
    let held = tail_offsets(db);
    assert_eq!(offset(db) as usize, held.len() * 8);
    assert!(held.len() < N as usize);
    assert!(state::counter(db, "spool_full_refusals").unwrap() >= 1);
    let status: String =
        db.query_row("SELECT status FROM endpoint_sources WHERE id='fixture'", [], |r| r.get(0)).unwrap();
    assert_eq!(status, "spool_full");
    assert!((1..=4).contains(&state::counter(db, "uplink_attempts").unwrap()));

    // The manager returns: acknowledge everything offered, then keep collecting.
    let spool_db = state::open_state(dir.path(), 1).unwrap();
    let sink = spud_agent::spool::SpoolSink::new(
        &spool_db,
        spud_wire::ids::DeviceId::parse(&"01".repeat(32)).unwrap(),
        1,
        spud_proto::Sha256Hex::parse(&"02".repeat(32)).unwrap(),
        limits,
    )
    .unwrap();
    let mut delivered = Vec::new();
    let ack_all = |delivered: &mut Vec<u64>| {
        while let Some(batch) = sink.offer(Default::default()).unwrap() {
            for e in &batch.events {
                if e.record.source == "tail" {
                    delivered.push(e.record.body.get("data").unwrap().get("offset").unwrap().as_u64().unwrap());
                }
            }
            sink.acknowledge(&spud_wire::msg::CommitAck {
                stream: batch.stream.clone(),
                epoch: 1,
                committed_through: batch.last_seq(),
                accepted: 0,
                duplicates: 0,
            })
            .unwrap();
        }
    };
    let start = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
    for k in 1..=20 {
        ack_all(&mut delivered);
        s.tick(start + k * 120_000, &spud_agent::supervisor::Cancellation::default()).unwrap();
    }
    ack_all(&mut delivered);
    assert_eq!(offset(s.db()), (N * 8) as i64);
    let unique: BTreeSet<u64> = delivered.iter().copied().collect();
    assert_eq!(delivered.len(), N as usize, "each line delivered exactly once");
    assert_eq!(unique, (0..N).map(|i| i * 8).collect());
}

#[test]
fn busy_database_turn_is_retried_not_fatal() {
    // Classification: only SQLite busy/locked is retryable.
    assert!(spud_agent::service::retryable_busy(&AgentError::Store(spud_store::StoreError::Busy)));
    assert!(!spud_agent::service::retryable_busy(&AgentError::Store(spud_store::StoreError::DiskFull)));
    assert!(!spud_agent::service::retryable_busy(&spud_agent::error::reject("database_busy")));

    // Another connection holds the write lock past the 3 s busy timeout
    // during the first turn (as a stalled uplink commit would).
    const N: usize = 40;
    let input = private();
    let dir = private();
    let p = input.path().join("log");
    file(&p, &lines(N));
    let mut s = Supervisor::open(
        Config {
            state_dir: dir.path().into(),
            device: "01".repeat(32),
            epoch: 1,
            policy_digest: "02".repeat(32),
            sources: vec![SourceConfig {
                argv_mode: Default::default(),
                id: "fixture".into(),
                kind: Kind::Tail,
                path: Some(p.clone()),
                expected_uid: spud_store::fs::current_uid(),
                boot_id: String::new(),
                root: None,
                root_id: String::new(),
                interval_ms: 1000,
                message_text: Vec::new(),
                line_text: false,
                detect: false,
                extra_roots: Vec::new(),
                // These tests write lines before the first poll and expect them read.
                from_start: true,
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
        },
        0,
        Default::default(),
    )
    .unwrap();
    let state_dir = dir.path().to_path_buf();
    let (locked, locked_rx) = std::sync::mpsc::sync_channel(1);
    let holder = std::thread::spawn(move || {
        let db = state::open_state(&state_dir, 1).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        locked.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(3500));
        db.execute_batch("COMMIT").unwrap();
    });
    locked_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let report = rt.block_on(spud_agent::service::run(&mut s, None, std::future::pending(), Some(3))).unwrap();
    holder.join().unwrap();
    assert_eq!(report.turns, 3);
    assert_eq!(state::counter(s.db(), "service_busy_turns").unwrap(), 1);
    // The retried turns collected every line exactly once.
    let offsets = tail_offsets(s.db());
    assert_eq!(offsets.len(), N);
    assert_eq!(offsets.iter().copied().collect::<BTreeSet<_>>().len(), N);
}
