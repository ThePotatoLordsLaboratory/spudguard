//! Workload driver for the box's budget. Runs only with
//! `SPUD_BOX_WORKLOAD=<scenario>[,<scenario>...]` in the environment (otherwise it returns at
//! once, like `SPUD_SAMPLE` in `tests/synthetic_sample.rs`), and
//! `SPUD_BOX_WORKLOAD_SECONDS=<n>` (default 60): one supervisor turn per real second.
//!
//! Scenarios (`all` runs every one):
//! - `quiet`: a box with one listening socket and nothing else happening;
//! - `burst`: 200 new connections every second (and the last second's 200 gone);
//! - `sockets`: 10,000 established connections, unchanged after the first turn;
//! - `pull`: a burst for the first half, then one pull over everything, to its end;
//! - `manifest`: a box at its largest manifest (4,095 sealed segments), opened, then
//!   recording one record a second;
//! - `manifest_loss`: the same box with its manifest removed, rebuilt from the files at open
//!   (`open_ms` says how long the open took).
//!
//! Prints one `BOX_WORKLOAD` line per scenario: wall time, this process's CPU clock ticks
//! (user+system, from `/proc/self/stat`), `VmRSS` before and after and `VmHWM` (kB), the box's
//! records, segments and bytes, the spool's rows, and for `pull` the turns it took. It asserts
//! only that the box keeps working. The numbers describe THIS test process (the harness and
//! cargo's profile included), not a sensor in production, so they do not say
//! by themselves whether a sensor meets the budget.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::print_stderr)]
use super::*;
use crate::supervisor::{Cancellation, Config, DeliveryMode, Kind, SourceConfig, Supervisor};
use std::{
    fmt::Write as _,
    net::Ipv4Addr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn status_kb(field: &str) -> u64 {
    fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix(field))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap_or(0)
}

fn cpu_ticks() -> u64 {
    let stat = fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let after = stat.rsplit_once(')').map(|x| x.1).unwrap_or_default();
    after.split_whitespace().skip(11).take(2).filter_map(|v| v.parse::<u64>().ok()).sum()
}

fn wall_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

const HDR: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

fn tcp_line(i: usize, l: Ipv4Addr, lp: u16, r: Ipv4Addr, rp: u16, st: u8) -> String {
    let hex = |ip: Ipv4Addr| format!("{:08X}", u32::from_ne_bytes(ip.octets()));
    format!(
        "{i:4}: {}:{lp:04X} {}:{rp:04X} {st:02X} 00000000:00000000 00:00000000 00000000  1000        0 {}\n",
        hex(l),
        hex(r),
        10_000 + i
    )
}

/// The listening socket, then `n` established connections numbered from `from`.
fn table(from: usize, n: usize) -> String {
    let mut t = String::with_capacity(160 * (n + 2));
    t.push_str(HDR);
    t.push_str(&tcp_line(0, Ipv4Addr::UNSPECIFIED, 22, Ipv4Addr::UNSPECIFIED, 0, 0x0A));
    for k in 0..n {
        let i = from + k;
        let peer = Ipv4Addr::new(198, 51, 100, (i % 250) as u8 + 1);
        let port = 20_000 + (i % 40_000) as u16;
        t.push_str(&tcp_line(k + 1, Ipv4Addr::new(192, 0, 2, 10), port, peer, 443, 0x01));
    }
    t
}

struct Line {
    scenario: &'static str,
    started: Instant,
    cpu: u64,
    rss: u64,
}

impl Line {
    fn start(scenario: &'static str) -> Self {
        Self { scenario, started: Instant::now(), cpu: cpu_ticks(), rss: status_kb("VmRSS:") }
    }
    fn finish(self, summary: &BlackboxSummary, spool_rows: i64, extra: &str) {
        let mut out = String::new();
        let _ = write!(
            out,
            "BOX_WORKLOAD scenario={} wall_ms={} cpu_ticks={} rss_kb_before={} rss_kb_after={} hwm_kb={} \
             box_records={} box_segments={} box_bytes={} spool_rows={}",
            self.scenario,
            self.started.elapsed().as_millis(),
            cpu_ticks().saturating_sub(self.cpu),
            self.rss,
            status_kb("VmRSS:"),
            status_kb("VmHWM:"),
            summary.records + summary.buffered_records,
            summary.segments,
            summary.bytes,
            spool_rows,
        );
        if !extra.is_empty() {
            let _ = write!(out, " {extra}");
        }
        eprintln!("{out}");
    }
}

fn sensor(state: &Path, proc_net: &Path) -> Supervisor {
    let source = SourceConfig {
        id: "net".into(),
        kind: Kind::NetConn,
        path: None,
        expected_uid: 0,
        boot_id: String::new(),
        root: None,
        root_id: String::new(),
        interval_ms: 1000,
        hash_content: false,
        argv_mode: Default::default(),
        message_text: Vec::new(),
        line_text: false,
        detect: true,
        extra_roots: Vec::new(),
        from_start: false,
        coalesce_seconds: 0,
        box_exec: false,
        secret_watch: None,
        product_logins: Vec::new(),
        journal_reader: Default::default(),
        delivery: DeliveryMode::Blackbox,
        watch_ports: vec![4444],
        idle_look_ms: None,
        fanout_hosts: 0,
        fanout_ports: 0,
        record_baseline_and_closing: false,
    };
    let cfg = Config {
        state_dir: state.into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources: vec![source],
        uplink: None,
        tick_ms: 1000,
        max_records: 16,
        max_bytes: 256 * 1024,
        turn: Default::default(),
        spool: Default::default(),
        blackbox: Some(BlackboxConfig { allow_pull: true, min_free_bytes: MIN_MIN_FREE_BYTES, ..Default::default() }),
        keep_local: Vec::new(),
        config_sha256: "03".repeat(32),
    };
    let mut s = Supervisor::open(cfg, wall_ms(), Default::default()).unwrap();
    // As a session with a manager that stores box records would leave it (B-4).
    set_peer_supported(s.db(), true).unwrap();
    s.set_net_conn_proc_dir("net", proc_net.to_path_buf()).unwrap();
    s
}

fn spool_rows(s: &Supervisor) -> i64 {
    s.db().query_row("SELECT count(*) FROM spool", [], |r| r.get(0)).unwrap()
}

/// One turn a second for `seconds`; `each(turn)` writes the socket table first, `seen` reads
/// what the turn queued. Returns turns.
fn run(
    s: &mut Supervisor,
    seconds: u64,
    mut each: impl FnMut(&mut Supervisor, u64),
    mut seen: impl FnMut(&Supervisor),
) -> u64 {
    let mut turns = 0;
    let end = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < end {
        let t0 = Instant::now();
        each(s, turns);
        s.tick(wall_ms(), &Cancellation::default()).unwrap();
        seen(s);
        // The test stands in for the uplink: what the sensor queued has left.
        s.db().execute("DELETE FROM spool", []).unwrap();
        turns += 1;
        std::thread::sleep(Duration::from_secs(1).saturating_sub(t0.elapsed()));
    }
    turns
}

fn net_scenario(name: &'static str, seconds: u64) {
    let state = crate::state::testutil::tmpdir();
    let proc_net = crate::state::testutil::tmpdir();
    let tcp = proc_net.path().join("tcp");
    fs::write(&tcp, table(0, if name == "sockets" { 10_000 } else { 0 })).unwrap();
    let mut s = sensor(state.path(), proc_net.path());
    let line = Line::start(name);
    let mut extra = String::new();
    match name {
        "quiet" | "sockets" => {
            run(&mut s, seconds, |_, _| {}, |_| {});
        }
        "burst" => {
            run(&mut s, seconds, |_, turn| fs::write(&tcp, table(turn as usize * 200, 200)).unwrap(), |_| {});
        }
        _ => {
            let half = (seconds / 2).max(1);
            let from_ms = wall_ms();
            run(&mut s, half, |_, turn| fs::write(&tcp, table(turn as usize * 200, 200)).unwrap(), |_| {});
            let req = BlackboxPullRequest {
                pull_id: "workload-pull".into(),
                case_id: "workload".into(),
                from_ms,
                to_ms: wall_ms(),
                sources: vec!["net".into()],
                max_records: i64::from(BlackboxConfig::default().max_pull_records),
                max_bytes: 4 * 1024 * 1024,
                expires_ms: 0,
            };
            stage_inbox_request(state.path(), &req).unwrap();
            let (mut pull_turns, mut copies, mut result) = (0u64, 0i64, String::from("none"));
            run(
                &mut s,
                seconds - half,
                |s, _| {
                    if s.blackbox_mut().is_some_and(|b| b.summary().pull_active) {
                        pull_turns += 1;
                    }
                },
                |s| {
                    copies += s.db().query_row("SELECT count(*) FROM spool WHERE source='pull'", [], |r| r.get::<_, i64>(0)).unwrap();
                    let mut st = s.db().prepare("SELECT body FROM spool WHERE source='blackbox'").unwrap();
                    for body in st.query_map([], |r| r.get::<_, Vec<u8>>(0)).unwrap() {
                        let v = spud_proto::strict::parse(&body.unwrap(), &Limits::EVENT).unwrap();
                        let d = v.get("body").and_then(|b| b.get("data")).cloned().unwrap_or(Value::Null);
                        if d.get("kind").and_then(Value::as_str) == Some(PULL_RESULT_KIND) {
                            result = format!(
                                "{}/{}",
                                d.get("status").and_then(Value::as_str).unwrap_or(""),
                                d.get("reason").and_then(Value::as_str).unwrap_or("")
                            );
                        }
                    }
                },
            );
            let _ = write!(extra, "pull_active_turns={pull_turns} pull_copies={copies} pull_result={result}");
        }
    }
    let summary = s.blackbox_mut().unwrap().summary();
    assert_eq!(summary.state, STATE_RECORDING, "{name}: the box keeps recording");
    line.finish(&summary, spool_rows(&s), &extra);
}

/// The largest manifest a box holds: 4,095 sealed segments, each a copy of one real sealed
/// one-record segment (so a rebuild finds real members), then one record a second.
fn manifest_scenario(name: &'static str, seconds: u64) {
    let state = crate::state::testutil::tmpdir();
    let db = crate::state::open_state(state.path(), 0).unwrap();
    set_peer_supported(&db, true).unwrap();
    {
        let mut bb = Blackbox::open(state.path(), BlackboxConfig::default(), &db).unwrap();
        bb.set_free_space_probe(Box::new(|_| Ok(FreeSpace { avail: 1 << 40, total: 1 << 41 })));
        bb.set_test_caps(None, Some(1), Some(0));
        for i in 0..17i64 {
            let data = Map::from([("n".into(), Value::from(i)), ("collector_id".into(), Value::from("workload"))]);
            let at = 1_000 + i;
            bb.append(&[AgentEvent::build_at(Source::Net, Route::RetainOnly, Some(at), at, data).unwrap()], at).unwrap();
            bb.flush(at).unwrap();
        }
        let model = bb.manifest.segments.iter().find(|s| s.closed).cloned().unwrap();
        let bytes = fs::read(bb.dir.join(&model.file)).unwrap();
        for s in std::mem::take(&mut bb.manifest.segments) {
            fs::remove_file(bb.dir.join(&s.file)).unwrap();
        }
        let first = bb.manifest.next_segment_id;
        for k in 0..(MAX_SEGMENTS as u64 - 1) {
            let id = first + k;
            write_private_file_atomic(&bb.dir.join(segment_file_name(id)), &bytes).unwrap();
            bb.manifest.segments.push(SegmentMeta { id, file: segment_file_name(id), ..model.clone() });
        }
        bb.manifest.next_segment_id = first + MAX_SEGMENTS as u64 - 1;
        bb.save_manifest().unwrap();
        super::crash(bb);
    }
    if name == "manifest_loss" {
        fs::remove_file(state.path().join(BLACKBOX_DIR).join(MANIFEST_FILE)).unwrap();
    }
    let line = Line::start(name);
    let opened = Instant::now();
    let mut bb = Blackbox::open(state.path(), BlackboxConfig::default(), &db).unwrap();
    let open_ms = opened.elapsed().as_millis();
    let end = Instant::now() + Duration::from_secs(seconds);
    let mut n = 0i64;
    while Instant::now() < end {
        let t0 = Instant::now();
        let now = wall_ms();
        let data = Map::from([("n".into(), Value::from(n)), ("collector_id".into(), Value::from("workload"))]);
        bb.append(&[AgentEvent::build_at(Source::Net, Route::RetainOnly, Some(now), now, data).unwrap()], now).unwrap();
        bb.tick(now).unwrap();
        n += 1;
        std::thread::sleep(Duration::from_secs(1).saturating_sub(t0.elapsed()));
    }
    let summary = bb.summary();
    let extra = format!("open_ms={open_ms} rebuilt={}", summary.stats.manifest_rebuilt);
    line.finish(&summary, 0, &extra);
}

#[test]
fn box_workload() {
    let Ok(list) = std::env::var("SPUD_BOX_WORKLOAD") else { return };
    let seconds = std::env::var("SPUD_BOX_WORKLOAD_SECONDS").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(60);
    let all = ["quiet", "burst", "sockets", "pull", "manifest", "manifest_loss"];
    let chosen: Vec<&'static str> = if list == "all" {
        all.to_vec()
    } else {
        all.iter().copied().filter(|s| list.split(',').any(|w| w.trim() == *s)).collect()
    };
    assert!(!chosen.is_empty(), "SPUD_BOX_WORKLOAD names none of {all:?}");
    for name in chosen {
        match name {
            "manifest" | "manifest_loss" => manifest_scenario(name, seconds),
            _ => net_scenario(name, seconds),
        }
    }
}
