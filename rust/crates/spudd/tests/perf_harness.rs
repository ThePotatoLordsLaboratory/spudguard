//! Repeatable, offline measurement of the main side and of the agents, on one machine.
//!
//! **Off unless asked.** With `SPUD_PERF` unset both tests return at once, so the ordinary test
//! run is unaffected. Run it with (from `rust/`, release so the figures mean something):
//!
//! ```text
//! SPUD_PERF=1 sg-cargo test --release --locked -p spudd --test perf_harness
//! ```
//!
//! **Why a test and not an example.** Cargo builds the real `spudd` binary for an integration
//! test and hands its path over (`CARGO_BIN_EXE_spudd`), so the gateway and the manager here
//! are exactly `spudd gateway` and `spudd follow`. The agents are this test binary started
//! again in an agent role, running the same calls as `spud-agent --supervise --service` (the
//! binary of another crate is not available here); only the enrollment-record check of that
//! binary is skipped. Every program runs in its own process, so its processor time is its own.
//!
//! **What runs.** Against temporary directories on loopback (under `CARGO_TARGET_TMPDIR`, a
//! real disk, unless `SPUD_PERF_TMP` names another): one gateway, one manager with only the
//! agents input fed, two busy agents each tailing a file that receives `SPUD_PERF_RECORDS`
//! lines (default 600) at `SPUD_PERF_RATE` lines a second (default 8), and one idle agent.
//! `SPUD_PERF_TAIL_MS` sets the agents' tail polling interval (default 1000, the default);
//! `SPUD_PERF_BUSY` the number of busy agents (default 2).
//! When every line is stored by the manager (or after a minute more), each program is asked
//! to stop and reports its own counters ([`spud_wire::meter`]): connections, TLS handshakes,
//! sessions, batches, write commits, file rewrites, syncs. Processor time and peak memory
//! come from `/proc`. The table is printed (set `RUST_TEST_NOCAPTURE=1` to see it), and
//! written as JSON to `SPUD_PERF_OUT` if set. `SPUD_PERF_KEEP=1` keeps the directories and
//! each program's standard error.
//!
//! The gateway allows four unauthenticated connections from one address here (the default is
//! one) because every agent on loopback comes from 127.0.0.1; on real machines they do not.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::too_many_lines, clippy::cast_precision_loss)]
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use spud_wire::{meter::Snapshot, tls::SpkiPin};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const ROLE: &str = "SPUD_PERF_ROLE";
const USER_HZ: f64 = 100.0;
const LINE: usize = 64;

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn private_dir(path: &Path) -> PathBuf {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    path.to_path_buf()
}

fn private_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn hex_id(byte: u8) -> String {
    format!("{byte:02x}").repeat(16)
}

/// One synthetic log line of fixed width.
fn line(n: u64) -> String {
    let mut l = format!("synthetic request id={n:012} status=200 bytes=512 ");
    l.truncate(LINE - 1);
    while l.len() < LINE - 1 {
        l.push('.');
    }
    l.push('\n');
    l
}

struct Pki {
    ca_pem: String,
    server_pem: String,
    server_key_pem: String,
    server_pin: String,
    clients: Vec<(String, String, String)>,
}

fn pki(clients: usize) -> Pki {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let mut leaf = CertificateParams::new(vec!["manager.test".into()]).unwrap();
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
    let server_key = KeyPair::generate().unwrap();
    let server = leaf.signed_by(&server_key, &issuer).unwrap();
    let server_pin = SpkiPin::from_cert(server.der()).unwrap().to_hex();
    let clients = (0..clients)
        .map(|_| {
            let key = KeyPair::generate().unwrap();
            let cert = leaf.signed_by(&key, &issuer).unwrap();
            let device = SpkiPin::from_cert(cert.der()).unwrap().device_id().to_string();
            (device, cert.pem(), key.serialize_pem())
        })
        .collect();
    Pki { ca_pem: ca_cert.pem(), server_pem: server.pem(), server_key_pem: server_key.serialize_pem(), server_pin, clients }
}

fn policy() -> String {
    spud_proto::digest::sha256_hex(b"perf-policy").as_str().to_owned()
}

fn enroll(config: &Path, dir: &Path, device: &str, pem: &str, asset: &str, marker: u8) {
    let mut sources = serde_json::Map::new();
    for name in ["journal", "tail", "audit", "fim", "health", "canary", "gap", "quarantine", "policy"] {
        sources.insert(name.to_owned(), serde_json::Value::String("high".into()));
    }
    let request = serde_json::json!({
        "schema": "spudguard.gateway.enroll-request.v1",
        "device": device,
        "certificate_pem": pem,
        "asset": asset,
        "epoch": 1,
        "generation": 1,
        "policy": policy(),
        "detector_device": hex_id(marker),
        "enrollment": hex_id(marker.wrapping_add(1)),
        "boot": hex_id(marker.wrapping_add(2)),
        "target": hex_id(marker.wrapping_add(3)),
        "vantage": hex_id(marker.wrapping_add(4)),
        "sources": serde_json::Value::Object(sources),
    });
    let path = dir.join(format!("request-{asset}.json"));
    private_file(&path, &serde_json::to_vec(&request).unwrap());
    spudd::gateway_listen::gateway_enroll(config, &path, Some(device)).unwrap();
}

/// (utime + stime ticks, peak resident bytes) of a running process.
fn usage(pid: u32) -> (u64, u64) {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let after = stat.rsplit_once(')').map_or("", |(_, rest)| rest);
    let fields: Vec<&str> = after.split_whitespace().collect();
    let tick = |i: usize| fields.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    // Fields after the command: state is index 0, utime 11, stime 12.
    let cpu = tick(11) + tick(12);
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let hwm = status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
        * 1024;
    (cpu, hwm)
}

fn terminate(child: &mut Child) {
    let _ = Command::new("kill").arg("-TERM").arg(child.id().to_string()).status();
    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until {
        if child.try_wait().unwrap().is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn stdout_of(child: &mut Child) -> String {
    let mut out = String::new();
    if let Some(mut s) = child.stdout.take() {
        let _ = s.read_to_string(&mut out);
    }
    out
}

fn work_line(stdout: &str) -> Snapshot {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("spudd: work "))
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default()
}

struct Program {
    name: String,
    child: Child,
    cpu_ticks: u64,
    hwm: u64,
    work: Snapshot,
    work_file: Option<PathBuf>,
}

impl Program {
    fn sample(&mut self) {
        let (cpu, hwm) = usage(self.child.id());
        self.cpu_ticks = cpu;
        self.hwm = hwm;
    }
    fn stop(&mut self) {
        terminate(&mut self.child);
        let out = stdout_of(&mut self.child);
        self.work = match &self.work_file {
            Some(path) => fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default(),
            None => work_line(&out),
        };
    }
}

/// The agent role: what `spud-agent --supervise --service` runs, until SIGTERM.
fn agent_role() {
    let config = std::env::var_os("SPUD_PERF_CONFIG").map(PathBuf::from).unwrap();
    let work = std::env::var_os("SPUD_PERF_WORK").map(PathBuf::from).unwrap();
    let config = spud_agent::supervisor::Config::load(&config).unwrap();
    let now = i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis())
        .unwrap();
    let (readers, packs) = spud_agent::collectors::build(&config).unwrap();
    let mut supervisor = spud_agent::supervisor::Supervisor::open(config, now, readers).unwrap();
    for (id, pack) in packs {
        supervisor = supervisor.with_fim_pack(&id, pack).unwrap();
    }
    let worker = supervisor
        .upload_settings()
        .map(|s| spud_agent::worker::Worker::start(s, supervisor.state_dir().to_path_buf()))
        .transpose()
        .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().max_blocking_threads(2).enable_all().build().unwrap();
    rt.block_on(async {
        let stop = spud_agent::service::termination_handlers().unwrap();
        spud_agent::service::run(&mut supervisor, worker, stop, None).await
    })
    .unwrap();
    drop(supervisor);
    fs::write(&work, serde_json::to_vec(&spud_wire::meter::snapshot()).unwrap()).unwrap();
}

#[test]
fn perf_role() {
    if std::env::var(ROLE).as_deref() == Ok("agent") {
        agent_role();
    }
}

struct Row {
    name: String,
    cpu_ms: f64,
    hwm: u64,
    work: Snapshot,
}

fn table(rows: &[Row], wall: f64, batches: u64) -> String {
    let mut out = String::new();
    out.push_str(&format!("wall {wall:.1} s, batches acknowledged by the gateway {batches}\n\n"));
    out.push_str("| program | cpu ms | % core | conns | handshakes | sessions | batches | syncs | file rewrites | db commits | peak RSS MB |\n");
    out.push_str("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n");
    for r in rows {
        let w = &r.work;
        out.push_str(&format!(
            "| {} | {:.0} | {:.2} | {} | {} | {} | {} | {} | {} | {} | {:.1} |\n",
            r.name,
            r.cpu_ms,
            r.cpu_ms / 10.0 / wall,
            w.connections,
            w.handshakes,
            w.sessions,
            w.batches,
            w.syncs,
            w.file_rewrites,
            w.db_commits,
            r.hwm as f64 / 1e6
        ));
    }
    let per = |label: &str, d: f64, out: &mut String| {
        out.push_str(&format!("\nper {label}\n\n| program | cpu ms | conns | handshakes | syncs | file rewrites |\n|---|---:|---:|---:|---:|---:|\n"));
        for r in rows {
            let w = &r.work;
            out.push_str(&format!(
                "| {} | {:.2} | {:.2} | {:.2} | {:.2} | {:.2} |\n",
                r.name,
                r.cpu_ms / d,
                w.connections as f64 / d,
                w.handshakes as f64 / d,
                w.syncs as f64 / d,
                w.file_rewrites as f64 / d
            ));
        }
    };
    per("second", wall, &mut out);
    per("delivered batch", batches.max(1) as f64, &mut out);
    out
}

#[test]
fn perf_harness() {
    if std::env::var_os("SPUD_PERF").is_none() || std::env::var_os(ROLE).is_some() {
        eprintln!("perf_harness: skipped (set SPUD_PERF=1 to run)");
        return;
    }
    let records = env_u64("SPUD_PERF_RECORDS", 600).clamp(1, 100_000);
    let rate = env_u64("SPUD_PERF_RATE", 8).clamp(1, 1000);
    // How often each agent polls its tailed file: one admission commit per poll with lines.
    let tail_ms = env_u64("SPUD_PERF_TAIL_MS", 1000).clamp(1000, 60_000);
    let base = std::env::var_os("SPUD_PERF_TMP").map_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")), PathBuf::from);
    let root = private_dir(&base.join(format!("perf-{}", std::process::id())));
    // Busy agents (each its own tailed file); one idle agent besides them.
    let busy = usize::try_from(env_u64("SPUD_PERF_BUSY", 2).clamp(1, 60)).unwrap_or(2);
    let pki = pki(busy + 1);
    // Gateway.
    let gw_state = private_dir(&root.join("gateway-state"));
    let certs = private_dir(&root.join("certs"));
    private_file(&certs.join("ca.pem"), pki.ca_pem.as_bytes());
    private_file(&certs.join("server.pem"), pki.server_pem.as_bytes());
    private_file(&certs.join("server.key"), pki.server_key_pem.as_bytes());
    let gw_config = root.join("gateway.toml");
    private_file(
        &gw_config,
        format!(
            "state_dir = {:?}\nlisten = \"127.0.0.1:0\"\nca_file = {:?}\ncertificate_file = {:?}\nprivate_key_file = {:?}\nmax_preauth_per_source = 4\n",
            gw_state,
            certs.join("ca.pem"),
            certs.join("server.pem"),
            certs.join("server.key"),
        )
        .as_bytes(),
    );
    for (n, (device, pem, _)) in pki.clients.iter().enumerate() {
        enroll(&gw_config, &root, device, pem, &format!("host{}", n + 1), 4 * u8::try_from(n + 1).unwrap());
    }
    let spudd = env!("CARGO_BIN_EXE_spudd");
    let gateway = Command::new(spudd)
        .env("RUST_LOG", "info")
        .args(["gateway", "--config"])
        .arg(&gw_config)
        .stdout(Stdio::piped())
        .stderr(fs::File::create(root.join("gateway.err")).unwrap())
        .spawn()
        .unwrap();
    let mut programs = vec![Program { name: "gateway".into(), child: gateway, cpu_ticks: 0, hwm: 0, work: Snapshot::default(), work_file: None }];
    let until = Instant::now() + Duration::from_secs(20);
    let listen = loop {
        if let Ok(h) = spudd::gateway_listen::load_health(&gw_state)
            && !h.listen.ends_with(":0")
        {
            break h.listen;
        }
        assert!(Instant::now() < until, "gateway did not start");
        std::thread::sleep(Duration::from_millis(50));
    };
    // Manager: only the agents input has anything to read.
    let mgr_root = private_dir(&root.join("manager"));
    let mgr_state = private_dir(&mgr_root.join("shadow-manager-perf"));
    let alerts = mgr_root.join("alerts.json");
    private_file(&alerts, b"");
    let site = mgr_root.join("site.toml");
    private_file(
        &site,
        format!(
            "{}\n[feeds.agents]\npath={:?}\nack={:?}\n",
            spudd::site::testing::EXAMPLE_TOML,
            gw_state.join("export.jsonl"),
            gw_state.join("consumer-ack.json"),
        )
        .as_bytes(),
    );
    let manager = Command::new(spudd)
        .arg("--site")
        .arg(&site)
        .args(["follow", "--source"])
        .arg(&alerts)
        .arg("--state")
        .arg(&mgr_state)
        .stdout(Stdio::piped())
        .stderr(fs::File::create(root.join("manager.err")).unwrap())
        .spawn()
        .unwrap();
    programs.push(Program { name: "manager".into(), child: manager, cpu_ticks: 0, hwm: 0, work: Snapshot::default(), work_file: None });
    // Agents: two busy, one idle.
    let me = std::env::current_exe().unwrap();
    let uid = spud_store::fs::current_uid();
    let mut logs = Vec::new();
    for (n, (device, pem, key)) in pki.clients.iter().enumerate() {
        let name = if n < busy { format!("agent-busy-{}", n + 1) } else { "agent-idle".to_owned() };
        let dir = private_dir(&root.join(&name));
        let state = private_dir(&dir.join("state"));
        let keys = private_dir(&dir.join("keys"));
        let logdir = private_dir(&dir.join("logs"));
        let log = logdir.join("app.log");
        private_file(&log, b"");
        private_file(&keys.join("ca.pem"), pki.ca_pem.as_bytes());
        private_file(&keys.join("agent.pem"), pem.as_bytes());
        private_file(&keys.join("agent.key"), key.as_bytes());
        let config = dir.join("agent.toml");
        private_file(
            &config,
            format!(
                "state_dir={state:?}\ndevice='{device}'\nepoch=1\npolicy_digest='{}'\n[[sources]]\nid='app'\nkind='tail'\npath={log:?}\nexpected_uid={uid}\ninterval_ms={tail_ms}\n[uplink]\naddress='{listen}'\nserver_name='manager.test'\nca_file={:?}\ncertificate_file={:?}\nprivate_key_file={:?}\nmanager_spki_pin='{}'\npin_generation=1\nboot_id='perf'\n",
                policy(),
                keys.join("ca.pem"),
                keys.join("agent.pem"),
                keys.join("agent.key"),
                pki.server_pin,
            )
            .as_bytes(),
        );
        let work = dir.join("work.json");
        let child = Command::new(&me)
            .args(["perf_role", "--exact", "--nocapture", "--test-threads=1"])
            .env(ROLE, "agent")
            .env("SPUD_PERF_CONFIG", &config)
            .env("SPUD_PERF_WORK", &work)
            .stdout(Stdio::null())
            .stderr(fs::File::create(root.join(format!("{name}.err"))).unwrap())
            .env("RUST_LOG", "info")
            .spawn()
            .unwrap();
        programs.push(Program { name, child, cpu_ticks: 0, hwm: 0, work: Snapshot::default(), work_file: Some(work) });
        if n < busy {
            logs.push((device.clone(), log));
        }
    }
    let started = Instant::now();
    // Workload: `rate` lines a second into each busy agent's file.
    let period = Duration::from_secs_f64(1.0 / rate as f64);
    for i in 0..records {
        for (_, log) in &logs {
            let mut f = fs::OpenOptions::new().append(true).open(log).unwrap();
            f.write_all(line(i).as_bytes()).unwrap();
        }
        let due = started + period.mul_f64((i + 1) as f64);
        if let Some(wait) = due.checked_duration_since(Instant::now()) {
            std::thread::sleep(wait);
        }
    }
    // Wait until the manager has stored every line (each line is one `tail` record).
    let until = Instant::now() + Duration::from_secs(60);
    let mut stored = vec![0usize; logs.len()];
    loop {
        for (i, (device, _)) in logs.iter().enumerate() {
            stored[i] = spudd::agent_feed::records_of(&mgr_state, device)
                .map(|r| r.iter().filter(|(_, source, _)| source == "tail").count())
                .unwrap_or(0);
        }
        if stored.iter().all(|n| *n as u64 >= records) || Instant::now() > until {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let wall = started.elapsed().as_secs_f64();
    for p in &mut programs {
        p.sample();
    }
    // Agents first, then the manager, then the gateway, so nothing is refused for a missing peer.
    for p in programs.iter_mut().rev() {
        p.stop();
    }
    let batches = programs.first().map_or(0, |g| g.work.batches);
    let refused: std::collections::BTreeMap<String, u64> = spudd::gateway_listen::load_health(&gw_state)
        .map(|h| h.enrolled_refused.into_iter().filter(|(_, n)| *n > 0).collect())
        .unwrap_or_default();
    let rows: Vec<Row> = programs
        .iter()
        .map(|p| Row { name: p.name.clone(), cpu_ms: p.cpu_ticks as f64 * 1000.0 / USER_HZ, hwm: p.hwm, work: p.work })
        .collect();
    let report = table(&rows, wall, batches);
    println!("perf_harness: tail polled every {tail_ms} ms; {records} records at {rate}/s into each of {busy} busy agents, 1 idle agent; stored {stored:?}; enrolled sessions refused {refused:?}\n\n{report}");
    if let Some(out) = std::env::var_os("SPUD_PERF_OUT") {
        let json = serde_json::json!({
            "records": records,
            "rate": rate,
            "busy": busy,
            "wall_seconds": wall,
            "stored": stored,
            "refused": refused,
            "programs": rows.iter().map(|r| serde_json::json!({"name": r.name, "cpu_ms": r.cpu_ms, "peak_rss": r.hwm, "work": r.work})).collect::<Vec<_>>(),
        });
        fs::write(out, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
    }
    // Kept for inspection when something did not arrive.
    assert!(stored.iter().all(|n| *n as u64 >= records), "not every line reached the manager: {stored:?} (see {})", root.display());
    if std::env::var_os("SPUD_PERF_KEEP").is_none() {
        let _ = fs::remove_dir_all(&root);
    }
}
