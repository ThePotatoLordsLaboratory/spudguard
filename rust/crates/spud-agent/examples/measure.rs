//! Local resource measurement harness for the endpoint agent service mode.
//!
//! Runs the built `spud-agent --supervise --service` for a bounded time in a
//! fresh private temporary directory against synthetic input only, then
//! reports CPU time and peak resident memory of the agent and of every
//! descendant process it spawned (sampled from /proc), split into anonymous
//! and file-backed resident pages plus proportional set size
//! (`smaps_rollup`), and how well collection kept up. It is a local synthetic
//! measurement on the build machine, not a qualification on a real endpoint.
//!
//! Workload (all synthetic, all inside the temp dir unless stated):
//! - a tailed log of fixed-width 64-byte lines: `SPUD_MEASURE_STORM_RATE`
//!   lines/s for the first `SPUD_MEASURE_STORM_SECS` seconds (default none),
//!   then `SPUD_MEASURE_TAIL_RATE` lines/s (default 5; 0 = quiet), written in
//!   ten chunks per second;
//! - an audit log receiving `SPUD_MEASURE_EXEC_RATE` execve groups/s (default 1);
//! - one metadata FIM file (60 s interval);
//! - a 2,000-row package export and a 50-row listener export (5 min census);
//! - delivery, one of `SPUD_MEASURE_UPLINK`:
//!   `unreachable` (default): uplink to a closed loopback port, the spool grows;
//!   `none`: no uplink;
//!   `drain`: no uplink; this harness acknowledges spooled records itself once
//!   a second through the agent's own spool API (a local stand-in for a
//!   reachable manager; no network). Lines are then checked for exactly-once.
//! - `SPUD_MEASURE_JOURNAL=1` adds a `native_journal` source: the journal
//!   helper reads THIS machine's journal read-only, from "now", writing its
//!   cursor files only into the temp dir. Only counts are printed; the temp
//!   dir (and the agent's spool of normalized journal records) is deleted at
//!   exit.
//!
//! - `SPUD_MEASURE_SECRET_RATE` keyed secret-path read groups/s (default 0) on the
//!   same audit log, with `[sources.secret_watch]` on the `audit_exec` source: of
//!   every ten, seven by a declared reader (counted), two by undeclared programs
//!   (sent, then rate limited) and one of the decoy (sent, then rate limited).
//! - `SPUD_MEASURE_LOGINS=1` (with `SPUD_MEASURE_JOURNAL=1`): the journal source also
//!   gets the four built-in product sign-in selectors and one broad selector
//!   (`units = ["user@"]`, a pattern matching any line with a first word) so the
//!   match-and-extract path runs on this machine's real record rate. journalctl is
//!   then asked for `MESSAGE` on every record. Only counts are printed.
//! - `SPUD_MEASURE_JOURNAL_CURSOR=<journald cursor>` (with `SPUD_MEASURE_JOURNAL=1`):
//!   the journal source starts as a restarted sensor would, from that durable
//!   cursor (continuity probe, then catch-up and follow), instead of from now.
//!   The harness then prints the sequence number (`i=`) of the last durable
//!   cursor so the delivered count can be checked against journalctl's own.
//! - `SPUD_MEASURE_JOURNAL_READER=native` (with `SPUD_MEASURE_JOURNAL=1`): the source
//!   reads the journal files itself (`journal_reader = "native"`); no helper runs.
//!
//! Not covered: the extended FIM pack (it would watch this machine's roots).
//!
//! Writing stops after `SPUD_MEASURE_SECS`; the agent then runs three more
//! seconds before SIGTERM so written and collected lines compare like for like.
//!
//! Usage (build the binary and this example in release mode first):
//!   SPUD_MEASURE_SECS=60 target/<dir>/release/examples/measure
//! `SPUD_AGENT_BIN` overrides the agent path (default: ../spud-agent next to
//! this example's directory). `TMPDIR` chooses where the temp dir lives (use a
//! real disk: SQLite fsync cost on tmpfs is not representative).
#![forbid(unsafe_code)]
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const USER_HZ: f64 = 100.0;
const BUDGET_CORES: f64 = 0.5;
const BUDGET_BYTES: u64 = 32_000_000;
const LINE: usize = 64;

fn env_u64(name: &str, default: u64, min: u64, max: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default).clamp(min, max)
}
fn private_dir(p: &Path) {
    std::fs::create_dir_all(p).expect("mkdir");
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).expect("chmod");
}
fn private_file(p: &Path, b: &[u8]) {
    std::fs::write(p, b).expect("write");
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}
fn append(p: &Path, b: &[u8]) {
    let mut f = std::fs::OpenOptions::new().append(true).open(p).expect("append");
    f.write_all(b).expect("append");
}
fn line(n: u64) -> String {
    let mut l = format!("synthetic request id={n:012} status=200 bytes=512 ");
    l.truncate(LINE - 1);
    while l.len() < LINE - 1 {
        l.push('.');
    }
    l.push('\n');
    l
}

/// (ppid, utime+stime ticks, cutime+cstime ticks) from /proc/<pid>/stat.
fn stat(pid: u32) -> Option<(u32, u64, u64)> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = s.get(s.rfind(')')? + 2..)?;
    let f: Vec<&str> = rest.split(' ').collect();
    let n = |i: usize| f.get(i).and_then(|v| v.parse::<u64>().ok());
    Some((u32::try_from(n(1)?).ok()?, n(11)? + n(12)?, n(13)? + n(14)?))
}
/// Resident split from `smaps_rollup`, with VmHWM from `status`.
/// File-backed is `Rss - Anonymous` (journal mappings and executable pages).
struct ProcMem {
    rss: u64,
    anon: u64,
    file: u64,
    pss: u64,
    hwm: u64,
}
fn kb_field(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find(|l| l.starts_with(key))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u64>().ok())
        .map(|k| k.saturating_mul(1024))
}
fn proc_mem(pid: u32) -> Option<ProcMem> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let hwm = kb_field(&status, "VmHWM:")?;
    let Some(roll) = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).ok() else {
        let rss = kb_field(&status, "VmRSS:")?;
        return Some(ProcMem { rss, anon: 0, file: rss, pss: rss, hwm });
    };
    let rss = kb_field(&roll, "Rss:")?;
    let anon = kb_field(&roll, "Anonymous:")?;
    let pss = kb_field(&roll, "Pss:")?;
    Some(ProcMem { rss, anon, file: rss.saturating_sub(anon), pss, hwm })
}
#[derive(Clone, Copy, Default)]
struct Peak {
    rss: u64,
    anon: u64,
    file: u64,
    pss: u64,
    hwm: u64,
}
impl Peak {
    fn observe(&mut self, m: &ProcMem) {
        self.rss = self.rss.max(m.rss);
        self.anon = self.anon.max(m.anon);
        self.file = self.file.max(m.file);
        self.pss = self.pss.max(m.pss);
        self.hwm = self.hwm.max(m.hwm);
    }
}
fn comm(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm")).map(|s| s.trim().to_owned()).unwrap_or_default()
}
/// The agent and all of its live descendants.
fn tree(root: u32) -> Vec<u32> {
    let mut parents: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    if let Ok(dir) = std::fs::read_dir("/proc") {
        for e in dir.flatten() {
            if let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok())
                && let Some((ppid, _, _)) = stat(pid)
            {
                parents.entry(ppid).or_default().push(pid);
            }
        }
    }
    let mut out = vec![root];
    let mut i = 0;
    while let Some(&p) = out.get(i) {
        out.extend(parents.get(&p).cloned().unwrap_or_default());
        i += 1;
    }
    out
}

/// Acknowledge everything spooled (local stand-in for a reachable manager).
/// Returns tail offsets delivered from the `app` collector.
fn drain(db: &spud_store::rusqlite::Connection, out: &mut Vec<u64>, other: &mut u64) {
    let Ok(sink) = spud_agent::spool::SpoolSink::new(
        db,
        spud_wire::ids::DeviceId::parse(&"01".repeat(32)).expect("device"),
        1,
        spud_proto::Sha256Hex::parse(&"02".repeat(32)).expect("policy"),
        Default::default(),
    ) else {
        return;
    };
    for _ in 0..1000 {
        let Ok(Some(batch)) = sink.offer(Default::default()) else { return };
        for e in &batch.events {
            let data = e.record.body.get("data");
            if e.record.source == "tail"
                && data.and_then(|d| d.get("collector_id")).and_then(spud_proto::Value::as_str) == Some("app")
            {
                out.push(data.and_then(|d| d.get("offset")).and_then(spud_proto::Value::as_u64).expect("offset"));
            } else {
                *other += 1;
            }
        }
        let ack = spud_wire::msg::CommitAck {
            stream: batch.stream.clone(),
            epoch: 1,
            committed_through: batch.last_seq(),
            accepted: 0,
            duplicates: 0,
        };
        if sink.acknowledge(&ack).is_err() {
            return;
        }
    }
}

fn main() {
    let secs = env_u64("SPUD_MEASURE_SECS", 60, 1, 3600);
    let tail_rate = env_u64("SPUD_MEASURE_TAIL_RATE", 5, 0, 5000);
    let storm_rate = env_u64("SPUD_MEASURE_STORM_RATE", 0, 0, 20000);
    let storm_secs = env_u64("SPUD_MEASURE_STORM_SECS", 0, 0, 3600);
    let exec_rate = env_u64("SPUD_MEASURE_EXEC_RATE", 1, 0, 100);
    let mode = std::env::var("SPUD_MEASURE_UPLINK").unwrap_or_else(|_| {
        if std::env::var_os("SPUD_MEASURE_NO_UPLINK").is_some() { "none".into() } else { "unreachable".into() }
    });
    assert!(["unreachable", "none", "drain"].contains(&mode.as_str()), "SPUD_MEASURE_UPLINK");
    let journal = std::env::var_os("SPUD_MEASURE_JOURNAL").is_some();
    let secret_rate = env_u64("SPUD_MEASURE_SECRET_RATE", 0, 0, 1000);
    let logins = journal && std::env::var_os("SPUD_MEASURE_LOGINS").is_some();
    let agent = std::env::var_os("SPUD_AGENT_BIN").map(PathBuf::from).unwrap_or_else(|| {
        let me = std::env::current_exe().expect("current_exe");
        me.parent().and_then(Path::parent).expect("layout").join("spud-agent")
    });
    assert!(agent.is_file(), "agent binary not found: {}", agent.display());

    let tmp = tempfile::Builder::new()
        .prefix("spud-measure-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .expect("tempdir");
    let d = tmp.path();
    let (input, state) = (d.join("input"), d.join("state"));
    private_dir(&input);
    private_dir(&state);
    let (log, audit, fim) = (input.join("app.log"), input.join("audit.log"), input.join("watched.conf"));
    private_file(&log, b"");
    private_file(&audit, b"");
    private_file(&fim, b"setting=1\n");
    let packages: String = (0..2000).map(|i| format!("pkg{i}\t1.{i}-1\tamd64\tsrc{}\t1.{i}\n", i % 300)).collect();
    private_file(&input.join("packages.tsv"), packages.as_bytes());
    let listeners: String = (1..=50).map(|i| format!("tcp\t{}\tprivate\t-\n", 8000 + i)).collect();
    private_file(&input.join("listeners.tsv"), listeners.as_bytes());
    let uid = spud_store::fs::current_uid();

    let mut uplink_toml = String::new();
    if mode == "unreachable" {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        let mut ca = CertificateParams::new(Vec::<String>::new()).expect("ca");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().expect("key");
        let ca_cert = ca.self_signed(&ca_key).expect("ca");
        let issuer = Issuer::new(ca, ca_key);
        let key = KeyPair::generate().expect("key");
        let cert = CertificateParams::new(vec!["agent.example.test".into()])
            .expect("leaf")
            .signed_by(&key, &issuer)
            .expect("leaf");
        let pki = d.join("pki");
        private_dir(&pki);
        private_file(&pki.join("ca.pem"), ca_cert.pem().as_bytes());
        private_file(&pki.join("cert.pem"), cert.pem().as_bytes());
        private_file(&pki.join("key.pem"), key.serialize_pem().as_bytes());
        // Bind then drop: nothing listens on this loopback port afterwards.
        let port = std::net::TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().expect("addr").port();
        uplink_toml = format!(
            "[uplink]\naddress='127.0.0.1:{port}'\nserver_name='manager.example.test'\nca_file={:?}\ncertificate_file={:?}\nprivate_key_file={:?}\nmanager_spki_pin='{}'\npin_generation=1\nboot_id='boot1'\n",
            pki.join("ca.pem"),
            pki.join("cert.pem"),
            pki.join("key.pem"),
            "aa".repeat(32)
        );
    }
    let src = |id: &str, kind: &str, path: &Path, extra: &str| {
        format!("[[sources]]\nid='{id}'\nkind='{kind}'\npath={path:?}\nexpected_uid={uid}\n{extra}\n")
    };
    let mut journal_toml =
        if journal { "[[sources]]\nid='journal'\nkind='native_journal'\n".to_owned() } else { String::new() };
    // `SPUD_MEASURE_JOURNAL_READER=native`: the sensor's own reader instead of the journalctl helper.
    let native_reader = std::env::var("SPUD_MEASURE_JOURNAL_READER").is_ok_and(|v| v == "native");
    if journal && native_reader {
        journal_toml.push_str("journal_reader='native'\n");
    }
    if logins {
        for product in ["proxmox_ve", "proxmox_backup", "vaultwarden", "home_assistant"] {
            journal_toml.push_str(&format!("[[sources.product_logins]]\nproduct='{product}'\n"));
        }
        journal_toml.push_str(
            "[[sources.product_logins]]\nproduct='measure_broad'\nunits=['user@']\npatterns=[{ name='first_word', outcome='success', regex='^(?P<account>[^ ]+) ' }]\n",
        );
    }
    let secret_toml = if secret_rate > 0 {
        "detect=true\n[sources.secret_watch]\nsummary_seconds=60\n\
         [[sources.secret_watch.paths]]\nlabel='admin_key'\npath='/home/example/.ssh/id_ed25519'\n\
         readers=[{ exe='/usr/bin/ssh', uid=1000 }, { exe='/usr/bin/ssh-add' }]\n\
         [[sources.secret_watch.paths]]\nlabel='decoy_key'\npath='/home/example/.ssh/id_rsa_old'\ndecoy=true\n\
         [[sources.secret_watch.paths]]\nlabel='tokens'\npath='/srv/example/tokens'\nfolder=true\n\
         readers=[{ exe='/usr/local/bin/example-app' }]\n"
    } else {
        ""
    };
    let config = format!(
        "state_dir={state:?}\ndevice='{}'\nepoch=1\npolicy_digest='{}'\n{uplink_toml}\n{}{}{}{}{}{journal_toml}",
        "01".repeat(32),
        "02".repeat(32),
        src("app", "tail", &log, ""),
        src("exec", "audit_exec", &audit, &format!("boot_id='boot1'\n{secret_toml}")),
        src("conf", "fim", &fim, &format!("root={input:?}\nroot_id='input'\ninterval_ms=60000")),
        src("pkgs", "inventory_deb", &input.join("packages.tsv"), "interval_ms=300000"),
        src("ports", "listeners", &input.join("listeners.tsv"), "interval_ms=300000\nroot_id='ns-host'"),
    );
    let cfg = d.join("agent.toml");
    private_file(&cfg, config.as_bytes());
    if let Some(c) = std::env::var("SPUD_MEASURE_JOURNAL_CURSOR").ok().filter(|_| journal) {
        let field = |k: &str| c.split(';').find_map(|p| p.strip_prefix(k)).unwrap_or("").to_owned();
        let realtime = i64::from_str_radix(&field("t="), 16).expect("cursor t=");
        let now_ms = i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis())
            .expect("ms");
        let db = spud_agent::state::open_state(&state, now_ms).expect("state");
        db.execute(
            "INSERT INTO journal_state(stream,cursor,boot_id,realtime_us,updated_ms) VALUES('journal',?1,?2,?3,?4)",
            rusqlite::params![c, field("b="), realtime, now_ms],
        )
        .expect("seed cursor");
    }

    let mut child = std::process::Command::new(&agent)
        .arg("--config")
        .arg(&cfg)
        .args(["--supervise", "--service"])
        .env_remove("NOTIFY_SOCKET")
        .stdout(std::process::Stdio::null())
        // `SPUD_MEASURE_AGENT_LOG=<file>`: keep the agent's JSON log (codes and
        // counts only) for diagnosis; RUST_LOG passes through.
        .stderr(match std::env::var_os("SPUD_MEASURE_AGENT_LOG") {
            Some(p) => std::process::Stdio::from(std::fs::File::create(p).expect("agent log")),
            None => std::process::Stdio::null(),
        })
        .spawn()
        .expect("spawn agent");
    let root = child.id();
    let started = Instant::now();
    let deadline = started + Duration::from_secs(secs);
    // After writing stops, three more turns so every written line can be read.
    let settle = deadline + Duration::from_secs(3);
    let storm_end = started + Duration::from_secs(storm_secs);
    let mut peak_tree = Peak::default();
    let mut agent_peak = Peak::default();
    let mut cpu_by_pid: BTreeMap<u32, u64> = BTreeMap::new();
    let mut helpers: BTreeMap<u32, String> = BTreeMap::new();
    let mut helper_peak: BTreeMap<u32, Peak> = BTreeMap::new();
    let mut reaped_child_ticks = 0u64;
    let (mut written, mut execs, mut serial) = (0u64, 0u64, 1000u64);
    let mut secret_reads = 0u64;
    // (lines written so far, when): oldest first; for exact unread age.
    let mut chunks: VecDeque<(u64, Instant)> = VecDeque::new();
    let mut carry = 0u64;
    let mut iteration = 0u64;
    let (mut last_cpu, mut last_cpu_at, mut peak_cpu) = (0u64, started, 0f64);
    let (mut worst_backlog, mut worst_age, mut worst_agent_age) = (0u64, Duration::ZERO, 0i64);
    let mut catch_up: Option<Duration> = None;
    let mut drained: Vec<u64> = Vec::new();
    let mut drained_other = 0u64;
    let mut db: Option<spud_store::Db> = None;
    let mut samples = 0u64;
    // Simultaneous samples above 30,000,000 and above 32,000,000 bytes.
    let (mut over_30, mut over_32) = (0u64, 0u64);
    while Instant::now() < settle {
        let now = Instant::now();
        // Ten write chunks per second at the current rate.
        let rate = if now >= deadline {
            0
        } else if now < storm_end {
            storm_rate
        } else {
            tail_rate
        };
        carry += rate;
        let n = carry / 10;
        carry %= 10;
        if n > 0 {
            let buf: String = (0..n).map(|i| line(written + i)).collect();
            append(&log, buf.as_bytes());
            written += n;
            chunks.push_back((written, now));
        }
        if iteration.is_multiple_of(10) && exec_rate > 0 && now < deadline {
            let mut buf = String::new();
            for _ in 0..exec_rate {
                serial += 1;
                execs += 1;
                let t = format!("1700000000.{:03}:{serial}", serial % 1000);
                buf.push_str(&format!("type=SYSCALL msg=audit({t}): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 a2=3 a3=0 items=2 ppid=500 pid={serial} auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=3 comm=\"ls\" exe=\"/usr/bin/ls\" key=\"exec\"\n"));
                buf.push_str(&format!("type=EXECVE msg=audit({t}): argc=2 a0=\"ls\" a1=\"-l\"\n"));
                buf.push_str(&format!("type=CWD msg=audit({t}): cwd=\"/tmp\"\n"));
                buf.push_str(&format!("type=EOE msg=audit({t}): \n"));
            }
            append(&audit, buf.as_bytes());
        }
        if iteration.is_multiple_of(10) && secret_rate > 0 && now < deadline {
            let mut buf = String::new();
            for _ in 0..secret_rate {
                serial += 1;
                secret_reads += 1;
                let t = format!("1700000000.{:03}:{serial}", serial % 1000);
                let (exe, name) = match secret_reads % 10 {
                    0 => ("/usr/bin/ssh", "/home/example/.ssh/id_rsa_old"),
                    1 => ("/usr/bin/cat", "/home/example/.ssh/id_ed25519"),
                    2 => ("/usr/bin/python3", "/srv/example/tokens/a"),
                    _ => ("/usr/bin/ssh", ".ssh/id_ed25519"),
                };
                buf.push_str(&format!("type=SYSCALL msg=audit({t}): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=2 a2=0 a3=0 items=1 ppid=500 pid={serial} auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=3 comm=\"x\" exe=\"{exe}\" key=\"spud_secret\"\n"));
                buf.push_str(&format!("type=CWD msg=audit({t}): cwd=\"/home/example\"\n"));
                buf.push_str(&format!("type=PATH msg=audit({t}): item=0 name=\"{name}\" inode=77 dev=fd:01 mode=0100600 ouid=1000 ogid=1000 rdev=00:00 nametype=NORMAL\n"));
                buf.push_str(&format!("type=PROCTITLE msg=audit({t}): proctitle=78\n"));
            }
            append(&audit, buf.as_bytes());
        }
        if iteration.is_multiple_of(2) {
            let (mut rss, mut anon, mut file, mut pss) = (0u64, 0u64, 0u64, 0u64);
            for pid in tree(root) {
                if let Some((_, ticks, child_ticks)) = stat(pid) {
                    cpu_by_pid.insert(pid, ticks);
                    if pid == root {
                        reaped_child_ticks = child_ticks;
                    } else {
                        helpers.entry(pid).or_insert_with(|| comm(pid));
                    }
                }
                if let Some(m) = proc_mem(pid) {
                    rss += m.rss;
                    anon += m.anon;
                    file += m.file;
                    pss += m.pss;
                    if pid == root {
                        agent_peak.observe(&m);
                    } else {
                        helper_peak.entry(pid).or_default().observe(&m);
                    }
                }
            }
            peak_tree.observe(&ProcMem { rss, anon, file, pss, hwm: 0 });
            samples += 1;
            over_30 += u64::from(rss > 30_000_000);
            over_32 += u64::from(rss > BUDGET_BYTES);
        }
        if iteration.is_multiple_of(10) && iteration > 0 {
            // Peak CPU over one-second windows (agent + live and reaped helpers).
            let own = cpu_by_pid.get(&root).copied().unwrap_or(0);
            let helpers_ticks: u64 = cpu_by_pid.iter().filter(|(p, _)| **p != root).map(|(_, t)| *t).sum();
            let total = own + helpers_ticks.max(reaped_child_ticks);
            let dt = now.duration_since(last_cpu_at).as_secs_f64();
            if dt > 0.5 {
                peak_cpu = peak_cpu.max(total.saturating_sub(last_cpu) as f64 / USER_HZ / dt);
            }
            (last_cpu, last_cpu_at) = (total, now);
            if db.is_none() && state.join(spud_agent::state::STATE_DB_NAME).exists() {
                db = spud_agent::state::open_state(&state, 0).ok();
            }
            if let Some(db) = &db {
                let offset: i64 = db
                    .query_row("SELECT coalesce(max(offset),0) FROM tail_cursors WHERE collector_id='app'", [], |r| {
                        r.get(0)
                    })
                    .unwrap_or(0);
                let collected = u64::try_from(offset).unwrap_or(0) / LINE as u64;
                let backlog = written.saturating_sub(collected);
                worst_backlog = worst_backlog.max(backlog);
                while chunks.front().is_some_and(|c| c.0 <= collected) {
                    chunks.pop_front();
                }
                if let Some((_, at)) = chunks.front() {
                    worst_age = worst_age.max(now.duration_since(*at));
                }
                if backlog == 0 && now >= storm_end && storm_secs > 0 && catch_up.is_none() {
                    catch_up = Some(now.duration_since(storm_end));
                }
                let agent_age: Option<i64> = db
                    .query_row("SELECT oldest_age_ms FROM endpoint_backlog WHERE source='app'", [], |r| r.get(0))
                    .unwrap_or(None);
                worst_agent_age = worst_agent_age.max(agent_age.unwrap_or(0));
                if mode == "drain" {
                    drain(db, &mut drained, &mut drained_other);
                }
            }
        }
        iteration += 1;
        let next = started + Duration::from_millis(100 * iteration);
        if let Some(wait) = next.checked_duration_since(Instant::now()) {
            std::thread::sleep(wait);
        }
    }
    drop(db);
    // Final readings just before stopping.
    if let Some(m) = proc_mem(root) {
        agent_peak.observe(&m);
    }
    let agent_hwm = agent_peak.hwm;
    if let Some((_, ticks, child_ticks)) = stat(root) {
        cpu_by_pid.insert(root, ticks);
        reaped_child_ticks = child_ticks;
    }
    let wall = started.elapsed().as_secs_f64();
    let stop = Instant::now();
    let _ = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(i32::try_from(root).expect("pid")),
        nix::sys::signal::Signal::SIGTERM,
    );
    let status = child.wait().expect("wait");
    let stop_ms = stop.elapsed().as_millis();

    let agent_cpu = *cpu_by_pid.get(&root).unwrap_or(&0) as f64 / USER_HZ;
    let helper_cpu = cpu_by_pid.iter().filter(|(p, _)| **p != root).map(|(_, t)| *t).sum::<u64>() as f64 / USER_HZ;
    let total_cpu = agent_cpu + helper_cpu.max(reaped_child_ticks as f64 / USER_HZ);
    let helper_peak_sum: u64 = helper_peak.values().map(|p| p.hwm).sum();
    let helper_peak_max: u64 = helper_peak.values().map(|p| p.hwm).max().unwrap_or(0);
    let helper_rss_max: u64 = helper_peak.values().map(|p| p.rss).max().unwrap_or(0);
    let helper_anon_max: u64 = helper_peak.values().map(|p| p.anon).max().unwrap_or(0);
    let helper_file_max: u64 = helper_peak.values().map(|p| p.file).max().unwrap_or(0);
    let helper_pss_max: u64 = helper_peak.values().map(|p| p.pss).max().unwrap_or(0);
    let db = spud_agent::state::open_state(&state, 0).expect("state");
    if mode == "drain" {
        drain(&db, &mut drained, &mut drained_other);
    }
    let spool: i64 = db.query_row("SELECT count(*) FROM spool", [], |r| r.get(0)).expect("spool");
    let by_source: Vec<(String, i64)> = {
        let mut st = db.prepare("SELECT source,count(*) FROM spool GROUP BY source ORDER BY source").expect("q");
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).expect("q").map(|r| r.expect("row")).collect()
    };
    let offset: i64 = db
        .query_row("SELECT coalesce(max(offset),0) FROM tail_cursors WHERE collector_id='app'", [], |r| r.get(0))
        .expect("offset");
    let collected = u64::try_from(offset).unwrap_or(0) / LINE as u64;
    let counter = |n: &str| spud_agent::state::counter(&db, n).unwrap_or(0);
    let db_bytes: u64 = std::fs::read_dir(&state)
        .map(|it| it.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum())
        .unwrap_or(0);
    let max_heartbeat: i64 = db
        .query_row("SELECT coalesce(max(bytes),0) FROM spool WHERE source='health'", [], |r| r.get(0))
        .unwrap_or(0);

    println!("spud-agent local synthetic measurement (NOT an endpoint qualification)");
    println!("agent binary: {}", agent.display());
    println!(
        "wall_seconds: {wall:.1}  samples: {samples} (every 200 ms)  over_30000000: {over_30}  over_32000000: {over_32}"
    );
    println!(
        "workload: storm {storm_rate} lines/s for {storm_secs} s, then {tail_rate} lines/s; {written} lines written; audit {exec_rate} execve/s ({execs}); fim 1 file; packages 2000 rows; listeners 50 rows; delivery {mode}; journal helper {}",
        if journal { "ON (this machine's journal, read-only)" } else { "off" }
    );
    println!("agent_cpu_seconds: {agent_cpu:.2}");
    println!(
        "helper_processes_seen: {} {:?}  helper_cpu_seconds: {helper_cpu:.2}  reaped_children_cpu_seconds: {:.2}",
        helpers.len(),
        helpers.values().collect::<BTreeSet<_>>(),
        reaped_child_ticks as f64 / USER_HZ
    );
    println!("average_cpu_cores: {:.4}  peak_1s_cpu_cores: {peak_cpu:.3}  (budget {BUDGET_CORES} average)", total_cpu / wall);
    println!("agent_peak_rss_bytes (VmHWM): {agent_hwm}");
    println!(
        "agent_smaps_peak_bytes: rss {} anon {} file {} pss {}",
        agent_peak.rss, agent_peak.anon, agent_peak.file, agent_peak.pss
    );
    println!("helper_peak_rss_bytes: max {helper_peak_max}, sum of VmHWM {helper_peak_sum}");
    println!(
        "helper_smaps_peak_bytes: rss {helper_rss_max} anon {helper_anon_max} file {helper_file_max} pss {helper_pss_max}"
    );
    println!(
        "peak_sampled_tree_bytes: rss {} anon {} file {} pss {} (simultaneous sums)",
        peak_tree.rss, peak_tree.anon, peak_tree.file, peak_tree.pss
    );
    println!("combined_peak_upper_bound_bytes: {}  (budget {BUDGET_BYTES})", agent_hwm + helper_peak_sum);
    println!("stop: {status} in {stop_ms} ms");
    println!(
        "lines: written {written}, collected (cursor) {collected}, worst_backlog_lines {worst_backlog}, worst_unread_age_s {:.1} (harness), worst_agent_reported_age_s {:.1}",
        worst_age.as_secs_f64(),
        worst_agent_age as f64 / 1000.0
    );
    if storm_secs > 0 {
        match catch_up {
            Some(t) => println!("catch_up_after_storm_s: {:.1}", t.as_secs_f64()),
            None => println!("catch_up_after_storm_s: not caught up within the run"),
        }
    }
    if mode == "drain" {
        let unique: BTreeSet<u64> = drained.iter().copied().collect();
        let exact = drained.len() as u64 == collected
            && unique.len() == drained.len()
            && unique.iter().copied().eq((0..collected).map(|i| i * LINE as u64));
        println!(
            "drained: app lines {} (unique {}), other records {drained_other}; exactly_once_for_collected_lines: {exact}",
            drained.len(),
            unique.len()
        );
    }
    if secret_rate > 0 || logins {
        let mut st = db
            .prepare("SELECT body FROM spool WHERE source IN ('audit','journal')")
            .expect("q");
        let mut kinds: BTreeMap<String, u64> = BTreeMap::new();
        for body in st.query_map([], |r| r.get::<_, Vec<u8>>(0)).expect("q").flatten() {
            let v = spud_proto::strict::parse(&body, &spud_proto::strict::Limits::EVENT).ok();
            let kind = v
                .as_ref()
                .and_then(|v| v.get("body"))
                .and_then(|b| b.get("data"))
                .and_then(|d| d.get("kind"))
                .and_then(spud_proto::Value::as_str)
                .unwrap_or("other")
                .to_owned();
            *kinds.entry(kind).or_default() += 1;
        }
        println!(
            "secret_reads_written: {secret_reads} ({secret_rate}/s)  product_logins: {}  spooled_by_kind: {kinds:?}  audit_secret_declared: {}  audit_secret_reported: {}  audit_secret_suppressed: {}",
            if logins { "ON (4 built-in + 1 broad selector)" } else { "off" },
            counter("audit_secret_declared"),
            counter("audit_secret_reported"),
            counter("audit_secret_suppressed"),
        );
    }
    println!("spool_records: {spool}  by_source: {by_source:?}  state_dir_bytes: {db_bytes}  max_health_record_bytes: {max_heartbeat}");
    println!(
        "uplink_attempts: {}  uplink_failures: {}  spool_full_refusals: {}  turn_budget_exhausted: {}  turn_sources_behind: {}  turn_sources_deferred: {}  source_failures: {}  service_stops: {}  native_journal_accepted: {}  journal_helper_exits: {}",
        counter("uplink_attempts"),
        counter("uplink_attempt_failures"),
        counter("spool_full_refusals"),
        counter("turn_budget_exhausted"),
        counter("turn_sources_behind"),
        counter("turn_sources_deferred"),
        counter("source_failures"),
        counter("service_stops"),
        counter("native_journal_accepted"),
        counter("journal_helper_exits"),
    );
    if journal {
        println!(
            "journal: skipped {}  files_narrowed {}  files_wide {}  files_changed {}  probe_widened {}  files_fallback {}  helper_recycles {}  rss_recycles {}  combined_recycles {}  window_ends {}  vacuum {}  cursor_missing {}",
            counter("native_journal_skipped"),
            counter("journal_files_narrowed"),
            counter("journal_files_wide"),
            counter("journal_files_changed"),
            counter("journal_probe_widened"),
            counter("journal_files_fallback"),
            counter("journal_helper_recycles"),
            counter("journal_helper_rss_recycles"),
            counter("journal_helper_combined_recycles"),
            counter("journal_window_ends"),
            counter("journal_vacuum"),
            counter("journal_cursor_missing"),
        );
        println!(
            "journal native: starts {}  fallback {}  files_opened {}  files_skipped {}  files_broken {}  bad_fields {}  resyncs {}",
            counter("journal_native_starts"),
            counter("journal_native_fallback"),
            counter("journal_native_files_opened"),
            counter("journal_native_files_skipped"),
            counter("journal_native_files_broken"),
            counter("journal_native_bad_fields"),
            counter("journal_native_resyncs"),
        );
        let last: Option<String> =
            db.query_row("SELECT cursor FROM journal_state WHERE stream='journal'", [], |r| r.get(0)).ok();
        let seq = last.as_deref().and_then(|c| c.split(';').find_map(|p| p.strip_prefix("i="))).unwrap_or("-");
        println!("journal_last_durable_seqnum_hex: {seq}");
    }
    let fits = total_cpu / wall <= BUDGET_CORES && peak_tree.rss <= BUDGET_BYTES && agent_hwm + helper_peak_sum <= BUDGET_BYTES;
    println!("within_budget_in_this_run: {fits}");
}
