//! Lightweight, zero-privilege host socket/connection collector (`/proc/net/*`).
//!
//! Closes same-LAN (east-west) network visibility gaps without requiring `CAP_NET_RAW`,
//! helper daemons, or noticeable RSS/CPU overhead: reads bounded `/proc/net/{tcp,tcp6,udp,udp6}`
//! snapshots on a periodic interval, normalizes host-endian hex IPv4/IPv6 addresses
//! (unwrapping `::ffff:0:0/96` IPv4-mapped IPv6 addresses to canonical IPv4), and tracks
//! socket/listener diffs inside fixed memory caps.
//!
//! - Routine connection tuples (`net_conn_new`) are emitted with `Route::RetainOnly` so they
//!   stay inside the sensor's local black box when `delivery = "alert_only"` or `"blackbox"`.
//!   Explicit box delivery also records TCP tuples first seen in a closing state.
//! - When `detect = true`, new listening sockets (`net_listener_new`), configured watched ports
//!   (`net_watch_port`), and 60-second host/port fan-out bursts (`net_scan_burst`) are emitted
//!   with `Route::Alert`.
//! - A connection to a port this host listens on is `inbound`: a watched port then means its
//!   local port, and its remote (ephemeral) port never counts toward a fan-out burst (S12).
//! - Each table is judged on its own: one that was cut short or could not be read keeps what
//!   is known of it, and what the caps cost is reported in a `net_coverage` record (S12).
//! - A step honours the turn's record and byte allowances; records that do not fit wait,
//!   bounded, for the next turn (H4).

use crate::{
    error::{AgentError, reject},
    event::{AgentEvent, EventSink, Route, SinkError, Source, int, uint},
};
use spud_proto::{Map, Value, types::EventId};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::OpenOptions,
    io::{ErrorKind, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub const DEFAULT_PROC_NET_DIR: &str = "/proc/net";
pub const DEFAULT_FANOUT_HOSTS: u16 = 20;
pub const DEFAULT_FANOUT_PORTS: u16 = 20;
const MAX_TABLE_BYTES: u64 = 256 * 1024;
const MAX_TABLE_ROWS: usize = 4_096;
const MAX_TRACKED_LISTENERS: usize = 4_096;
const MAX_TRACKED_CONNS: usize = 4_096;
const MAX_FANOUT_REMOTES: usize = 256;
const MAX_FANOUT_PORTS_PER_REMOTE: usize = 128;
const FANOUT_WINDOW_MS: i64 = 60_000;
const CONN_STALE_MS: i64 = 120_000;
pub const DEFAULT_PROC_ROOT: &str = "/proc";
/// Owner lookup (`inode` -> process): at most this many numeric `/proc` entries
/// are looked at in one snapshot.
pub const MAX_PROC_SCAN_PIDS: usize = 512;
/// Owner lookup: at most this many descriptors of one process are read.
pub const MAX_FDS_PER_PID: usize = 128;
/// Owner lookup: at most this many descriptor links are read in one snapshot.
const MAX_PROC_SCAN_LINKS: usize = 16_384;
const MAX_COMM_BYTES: u64 = 64;
const MAX_EXE_CHARS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ListenerKey {
    proto: &'static str,
    local_ip: String,
    local_port: u16,
    uid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ConnKey {
    proto: &'static str,
    local_ip: String,
    local_port: u16,
    remote_ip: String,
    remote_port: u16,
    uid: u32,
}

impl ConnKey {
    fn from_socket(socket: &ParsedSocket) -> Self {
        Self {
            proto: socket.proto,
            local_ip: socket.local_ip.to_string(),
            local_port: socket.local_port,
            remote_ip: socket.remote_ip.to_string(),
            remote_port: socket.remote_port,
            uid: socket.uid,
        }
    }

    // A TIME_WAIT row can lose its owner in procfs. Use the address/port
    // tuple for recorder deduplication and keep the UID in open detector keys.
    fn tuple_start(&self) -> Self {
        Self { uid: 0, ..self.clone() }
    }

    fn same_tuple(&self, other: &Self) -> bool {
        self.proto == other.proto
            && self.local_ip == other.local_ip
            && self.local_port == other.local_port
            && self.remote_ip == other.remote_ip
            && self.remote_port == other.remote_port
    }
}

#[derive(Clone, Copy, Default)]
struct ConnSeen {
    open_ms: Option<i64>,
    closing_ms: Option<i64>,
}

#[derive(Debug, Clone)]
struct ParsedSocket {
    proto: &'static str,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    state: u8,
    uid: u32,
    meta: SockMeta,
}

/// What a row says besides its identity: kernel state, socket inode (0 when the
/// row has none, such as `TIME_WAIT`) and queued bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct SockMeta {
    state: u8,
    inode: u64,
    tx_queue: u64,
    rx_queue: u64,
}

/// The process found holding a socket inode.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Owner {
    pid: u32,
    comm: Option<String>,
    exe: Option<String>,
}

/// One record of a snapshot before it is built: the owner lookup runs once for
/// every record of the snapshot that names a socket inode.
struct Staged {
    route: Route,
    data: Map,
    watch: Option<ConnKey>,
    inode: u64,
}

/// The kernel's name for a socket state (`include/net/tcp_states.h`; UDP rows use
/// the same numbers: `ESTABLISHED` when connected, `CLOSE` otherwise).
fn state_name(state: u8) -> &'static str {
    match state {
        0x01 => "ESTABLISHED",
        0x02 => "SYN_SENT",
        0x03 => "SYN_RECV",
        0x04 => "FIN_WAIT1",
        0x05 => "FIN_WAIT2",
        0x06 => "TIME_WAIT",
        0x07 => "CLOSE",
        0x08 => "CLOSE_WAIT",
        0x09 => "LAST_ACK",
        0x0A => "LISTEN",
        0x0B => "CLOSING",
        _ => "UNKNOWN",
    }
}

#[derive(Debug, Clone)]
pub struct NetConnConfig {
    pub id: String,
    pub proc_net_dir: PathBuf,
    pub detect: bool,
    pub watch_ports: BTreeSet<u16>,
    pub fanout_hosts: u16,
    pub fanout_ports: u16,
}

impl NetConnConfig {
    pub fn production(
        id: impl Into<String>,
        detect: bool,
        watch_ports: &[u16],
        fanout_hosts: u16,
        fanout_ports: u16,
    ) -> Self {
        Self {
            id: id.into(),
            proc_net_dir: PathBuf::from(DEFAULT_PROC_NET_DIR),
            detect,
            watch_ports: watch_ports.iter().copied().collect(),
            fanout_hosts: if fanout_hosts == 0 { DEFAULT_FANOUT_HOSTS } else { fanout_hosts },
            fanout_ports: if fanout_ports == 0 { DEFAULT_FANOUT_PORTS } else { fanout_ports },
        }
    }
}

/// One table's read this turn (S12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TableRead {
    /// Read whole.
    Whole,
    /// Not present (an IPv6-less kernel, a test directory).
    Missing,
    /// Cut short by the byte or row cap: what it holds is seen, what it lacks is unknown.
    Cut,
    /// Could not be read: nothing is known.
    Failed,
}

impl TableRead {
    fn as_str(self) -> &'static str {
        match self {
            TableRead::Whole => "whole",
            TableRead::Missing => "missing",
            TableRead::Cut => "cut",
            TableRead::Failed => "failed",
        }
    }
}

const TABLES: [(&str, bool); 4] = [("tcp", false), ("tcp6", true), ("udp", false), ("udp6", true)];
/// Events waiting for a later turn when a snapshot made more than one turn may admit (H4).
const MAX_PENDING_EVENTS: usize = 1_024;
const MAX_DETECTOR_RETRIES: usize = 64;
const MAX_OVERFLOW_WATCHES: usize = 64;

/// What the caps cost, cumulative (S12).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetConnLosses {
    pub listeners_untracked: u64,
    pub conns_untracked: u64,
    pub fanout_remotes_untracked: u64,
    pub pending_dropped: u64,
    pub tables_cut: u64,
    pub tables_failed: u64,
    pub look_backoffs: u64,
    pub detector_retry_dropped: u64,
    pub watch_history_untracked: u64,
}

/// What one bounded step did (H4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetConnStep {
    pub admitted: usize,
    /// Bytes read from the tables plus bytes of the records admitted.
    pub bytes: u64,
    /// Records of the last snapshot are still waiting for a later turn.
    pub more: bool,
}

/// Recorder cadence in supervisor turns. Charge the wall time of a look at
/// 1% of one core per recorder, with a longer delay after an expensive look.
struct RecordingPace {
    tick_ms: i64,
    idle_ms: i64,
    base_ms: i64,
    last_start: Option<Duration>,
    min_delay_ms: i64,
}

#[derive(Default)]
struct RecordingDetector {
    retry: VecDeque<AgentEvent>,
    // Watches can outlive the ordinary history cap, and a queued watch pins
    // its history until the sink has accepted it.
    overflow_watches: BTreeMap<ConnKey, ConnSeen>,
    queued_watches: BTreeMap<ConnKey, EventId>,
}

impl RecordingPace {
    fn can_look(&self, now: Duration, ordinary_ms: i64, slack_ms: i64) -> bool {
        self.last_start.is_none_or(|last| {
            let since = now.saturating_sub(last);
            since >= Duration::from_millis(self.min_delay_ms as u64)
                && since >= Duration::from_millis(ordinary_ms.saturating_sub(slack_ms).max(0) as u64)
        })
    }

    fn finished_look(&mut self, start: Duration, cost: Duration) -> bool {
        self.last_start = Some(start);
        // One millisecond of delay per 10 microseconds of wall time.
        let delay = cost.as_nanos().div_ceil(10_000).min(86_400_000) as i64;
        let backed_off = delay > self.base_ms;
        self.min_delay_ms = if backed_off { self.tick_ms * ((delay + self.tick_ms - 1) / self.tick_ms) } else { delay };
        backed_off
    }
}

/// Safe bounded `/proc/net/{tcp,tcp6,udp,udp6}` socket-diff collector.
pub struct NetConnCollector {
    cfg: NetConnConfig,
    baselined: bool,
    epoch: u64,
    listeners: BTreeSet<ListenerKey>,
    conns: BTreeMap<ConnKey, ConnSeen>,
    recording: Option<RecordingPace>,
    recording_detector: Option<RecordingDetector>,
    window_start_ms: i64,
    window_remotes: BTreeMap<String, BTreeSet<u16>>,
    alerted_host_fanout: bool,
    alerted_port_fanout: BTreeSet<String>,
    pending: VecDeque<AgentEvent>,
    evidence: VecDeque<AgentEvent>,
    losses: NetConnLosses,
    reported_losses: NetConnLosses,
    last_tables: [TableRead; 4],
    /// Where process owners of new sockets are looked up (`/proc`).
    proc_root: PathBuf,
    /// Also record pre-existing connections at the first look and TCP connections
    /// first seen closing, whatever the delivery (off by default).
    record_baseline_and_closing: bool,
}

impl NetConnCollector {
    pub fn new(cfg: NetConnConfig) -> Self {
        Self {
            cfg,
            baselined: false,
            epoch: 0,
            listeners: BTreeSet::new(),
            conns: BTreeMap::new(),
            recording: None,
            recording_detector: None,
            window_start_ms: 0,
            window_remotes: BTreeMap::new(),
            alerted_host_fanout: false,
            alerted_port_fanout: BTreeSet::new(),
            pending: VecDeque::new(),
            evidence: VecDeque::new(),
            losses: NetConnLosses::default(),
            reported_losses: NetConnLosses::default(),
            last_tables: [TableRead::Whole; 4],
            proc_root: PathBuf::from(DEFAULT_PROC_ROOT),
            record_baseline_and_closing: false,
        }
    }

    /// Where the owner lookup reads processes (`/proc` by default; hermetic tests).
    pub fn set_proc_root(&mut self, dir: impl Into<PathBuf>) {
        self.proc_root = dir.into();
    }

    /// Record pre-existing connections at the first look and TCP connections first
    /// seen in a closing state, in every delivery mode (not only the black box).
    pub fn set_record_baseline_and_closing(&mut self, on: bool) {
        self.record_baseline_and_closing = on;
    }

    pub(crate) fn enable_recording(&mut self, idle_ms: i64, base_ms: i64, tick_ms: i64) {
        let idle_ms = idle_ms / tick_ms * tick_ms;
        let base_ms = (base_ms.min(idle_ms) / tick_ms * tick_ms).max(tick_ms);
        self.recording = Some(RecordingPace { tick_ms, idle_ms, base_ms, last_start: None, min_delay_ms: 0 });
        if self.cfg.detect {
            self.recording_detector.get_or_insert_with(RecordingDetector::default);
        }
    }

    pub(crate) fn recording_due(&self, now: Duration) -> bool {
        self.recording.as_ref().is_some_and(|pace| pace.can_look(now, pace.idle_ms, pace.tick_ms / 2))
    }

    pub(crate) fn recording_wait(&self, now: Duration, nominal_ms: i64) -> i64 {
        let Some(pace) = &self.recording else {
            return nominal_ms;
        };
        if self.has_backlog() {
            // Drain every turn. An outstanding queue cannot postpone a due look.
            return pace.tick_ms;
        }
        let last = pace.last_start.unwrap_or(now);
        let remaining_until = |delay| last.saturating_add(Duration::from_millis(delay as u64)).saturating_sub(now);
        // A look can start late in the turn. Round its cost deadline up when
        // converting back to the millisecond schedule.
        let floor = remaining_until(pace.min_delay_ms).as_nanos().div_ceil(1_000_000) as i64;
        let remaining = remaining_until(pace.idle_ms).as_nanos().div_ceil(1_000_000) as i64;
        let ordinary = nominal_ms.min(remaining) / pace.tick_ms * pace.tick_ms;
        ordinary.max(pace.tick_ms).max(floor)
    }

    pub fn set_proc_net_dir(&mut self, dir: impl Into<PathBuf>) {
        self.cfg.proc_net_dir = dir.into();
    }

    /// What the caps have cost so far.
    pub fn losses(&self) -> NetConnLosses {
        self.losses
    }

    /// Export current `/proc/net/{tcp,tcp6,udp,udp6}` listening sockets directly into a
    /// `spudguard.posture-pack.snapshot.v1` JSON document ready for `spud-intel::posture_pack`.
    ///
    /// Sets `listeners_complete = true` only when every present procfs table was read whole
    /// without truncation or I/O error and the unique listener count stays within the 512-row cap.
    pub fn export_posture_snapshot(
        &self,
        host_id: &str,
        retrieved_at: i64,
        ttl_secs: u64,
    ) -> Result<Value, AgentError> {
        // Match `spud_intel::limits::MAX_SNAPSHOT_LISTENERS` (256) so exported snapshots never
        // claim completeness while exceeding the posture evaluator's listener bound.
        const MAX_POSTURE_LISTENERS: usize = 256;
        if host_id.is_empty()
            || host_id.len() > 64
            || !host_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(reject("posture_bad_host_id"));
        }
        if retrieved_at < 0 || ttl_secs == 0 || ttl_secs > 31_536_000 {
            return Err(reject("posture_bad_window"));
        }
        let expires_at = retrieved_at.saturating_add(i64::try_from(ttl_secs).unwrap_or(86_400));
        let (sockets, reads, _) = read_all_tables(&self.cfg.proc_net_dir)?;
        let tables_ok = reads.iter().all(|r| matches!(r, TableRead::Whole | TableRead::Missing));
        let mut unique: BTreeSet<(&'static str, u16, String)> = BTreeSet::new();
        let mut truncated = false;
        for s in sockets {
            if !is_listener(s.proto, s.state, s.local_port) {
                continue;
            }
            let proto = match s.proto {
                "tcp" | "tcp6" => "tcp",
                "udp" | "udp6" => "udp",
                _ => continue,
            };
            let entry = (proto, s.local_port, s.local_ip.to_string());
            if !unique.contains(&entry) {
                if unique.len() >= MAX_POSTURE_LISTENERS {
                    truncated = true;
                    break;
                }
                unique.insert(entry);
            }
        }
        let rows: Vec<Value> = unique
            .into_iter()
            .map(|(proto, port, address)| {
                Value::Object(Map::from([
                    ("proto".into(), Value::from(proto)),
                    ("port".into(), int(i64::from(port))),
                    ("address".into(), Value::from(address)),
                ]))
            })
            .collect();
        Ok(Value::Object(Map::from([
            ("schema".into(), Value::from("spudguard.posture-pack.snapshot.v1")),
            ("host_id".into(), Value::from(host_id)),
            ("retrieved_at".into(), int(retrieved_at)),
            ("expires_at".into(), int(expires_at)),
            ("listeners_complete".into(), Value::Bool(tables_ok && !truncated)),
            ("listeners".into(), Value::Array(rows)),
        ])))
    }

    fn has_backlog(&self) -> bool {
        !self.pending.is_empty()
            || !self.evidence.is_empty()
            || self.recording_detector.as_ref().is_some_and(|detector| !detector.retry.is_empty())
    }

    fn promote_detector_retries(&mut self) -> bool {
        let Some(detector) = &mut self.recording_detector else {
            return false;
        };
        let count = detector.retry.len().min(MAX_PENDING_EVENTS.saturating_sub(self.pending.len()));
        if count != 0 {
            self.pending.extend(detector.retry.drain(..count));
        }
        count != 0
    }

    /// [`NetConnCollector::step_bounded`] without allowances (tests and tools).
    pub fn step(&mut self, sink: &mut dyn EventSink, now_ms: i64) -> Result<usize, AgentError> {
        Ok(self.step_bounded(sink, now_ms, usize::MAX, u64::MAX)?.admitted)
    }

    /// One bounded step (H4): admit at most `max_records` records and about `max_bytes` bytes
    /// (always at least one record). Records of a snapshot that do not fit wait, bounded, for
    /// the next turn. Only an explicit recorder can take another look while
    /// records wait, once the current look interval expires.
    pub fn step_bounded(
        &mut self,
        sink: &mut dyn EventSink,
        now_ms: i64,
        max_records: usize,
        max_bytes: u64,
    ) -> Result<NetConnStep, AgentError> {
        let began = Instant::now();
        let clock = || Duration::from_millis(now_ms.max(0) as u64).saturating_add(began.elapsed());
        self.step_with_clock(sink, now_ms, max_records, max_bytes, &clock)
    }

    pub(crate) fn step_with_clock(
        &mut self,
        sink: &mut dyn EventSink,
        now_ms: i64,
        max_records: usize,
        max_bytes: u64,
        clock: &dyn Fn() -> Duration,
    ) -> Result<NetConnStep, AgentError> {
        self.promote_detector_retries();
        let mut read_bytes = 0;
        let start = self.recording.as_ref().map(|_| clock());
        let look = match (&self.recording, start) {
            (Some(pace), Some(start)) => {
                if self.cfg.detect {
                    // Recording backlog cannot change the detector's cadence.
                    pace.can_look(start, pace.base_ms, pace.tick_ms / 10)
                        || pace.can_look(start, pace.idle_ms, pace.tick_ms / 2)
                } else if self.evidence.is_empty() {
                    pace.can_look(start, 0, 0)
                } else {
                    pace.can_look(start, pace.idle_ms, pace.tick_ms / 2)
                }
            }
            _ => self.pending.is_empty(),
        };
        if look {
            let snapshot = self.snapshot(now_ms);
            if let Some(start) = start {
                self.note_look(start, clock().saturating_sub(start));
            }
            let (events, evidence, bytes) = snapshot?;
            read_bytes = bytes;
            for ev in events {
                if self.pending.len() >= MAX_PENDING_EVENTS {
                    self.losses.pending_dropped = self.losses.pending_dropped.saturating_add(1);
                } else {
                    self.pending.push_back(ev);
                }
            }
            self.evidence.extend(evidence);
            let coverage_lane = if self.recording.is_some() { &self.evidence } else { &self.pending };
            if self.losses != self.reported_losses && coverage_lane.len() <= MAX_PENDING_EVENTS {
                let ev = self.coverage_event(now_ms)?;
                self.reported_losses = self.losses;
                if self.recording.is_some() {
                    self.evidence.push_back(ev);
                } else {
                    self.pending.push_back(ev);
                }
            }
        }
        let mut taken = 0;
        let mut take_bytes = 0u64;
        let mut admitted =
            Self::admit_pending(&mut self.pending, sink, max_records, max_bytes, &mut taken, &mut take_bytes)?;
        let detector_drained = self.pending.is_empty();
        if self.promote_detector_retries() && detector_drained {
            admitted +=
                Self::admit_pending(&mut self.pending, sink, max_records, max_bytes, &mut taken, &mut take_bytes)?;
        }
        if self.pending.is_empty() {
            admitted +=
                Self::admit_pending(&mut self.evidence, sink, max_records, max_bytes, &mut taken, &mut take_bytes)?;
        }
        Ok(NetConnStep { admitted, bytes: read_bytes.saturating_add(take_bytes), more: self.has_backlog() })
    }

    fn admit_pending(
        queue: &mut VecDeque<AgentEvent>,
        sink: &mut dyn EventSink,
        max_records: usize,
        max_bytes: u64,
        taken: &mut usize,
        take_bytes: &mut u64,
    ) -> Result<usize, AgentError> {
        let mut take = Vec::new();
        while let Some(ev) = queue.front() {
            let len = ev.encoded().len() as u64;
            if *taken != 0 && (*taken >= max_records.max(1) || take_bytes.saturating_add(len) > max_bytes) {
                break;
            }
            *taken += 1;
            *take_bytes = take_bytes.saturating_add(len);
            if let Some(ev) = queue.pop_front() {
                take.push(ev);
            }
        }
        let mut admitted = 0usize;
        for (i, chunk) in take.chunks(64).enumerate() {
            match sink.admit(chunk) {
                Ok(a) => admitted = admitted.saturating_add(a.accepted),
                Err(e) => {
                    // What was not admitted waits, in order, for the next turn.
                    let rest: Vec<AgentEvent> = take.iter().skip(i * 64).cloned().collect();
                    for ev in rest.into_iter().rev() {
                        queue.push_front(ev);
                    }
                    return match e {
                        SinkError::Full => Err(reject("spool_full")),
                        e => Err(e.into()),
                    };
                }
            }
        }
        Ok(admitted)
    }

    fn note_look(&mut self, start: Duration, cost: Duration) {
        if self.recording.as_mut().is_some_and(|pace| pace.finished_look(start, cost)) {
            self.losses.look_backoffs = self.losses.look_backoffs.saturating_add(1);
        }
    }

    /// A `net_coverage` record: per-table reads and what the caps cost (S12).
    fn coverage_event(&self, now_ms: i64) -> Result<AgentEvent, AgentError> {
        let tables: Map = TABLES
            .iter()
            .zip(self.last_tables.iter())
            .map(|((name, _), t)| ((*name).to_owned(), Value::from(t.as_str())))
            .collect();
        let l = self.losses;
        let mut data = Map::from([
            ("collector_id".into(), Value::from(self.cfg.id.as_str())),
            ("kind".into(), Value::from("net_coverage")),
            ("tables".into(), Value::Object(tables)),
            ("listeners_untracked".into(), uint(l.listeners_untracked)),
            ("conns_untracked".into(), uint(l.conns_untracked)),
            ("fanout_remotes_untracked".into(), uint(l.fanout_remotes_untracked)),
            ("pending_dropped".into(), uint(l.pending_dropped)),
            ("tables_cut".into(), uint(l.tables_cut)),
            ("tables_failed".into(), uint(l.tables_failed)),
        ]);
        if l.look_backoffs != 0 {
            data.insert("look_backoffs".into(), uint(l.look_backoffs));
        }
        if l.detector_retry_dropped != 0 {
            data.insert("detector_retry_dropped".into(), uint(l.detector_retry_dropped));
        }
        if l.watch_history_untracked != 0 {
            data.insert("watch_history_untracked".into(), uint(l.watch_history_untracked));
        }
        AgentEvent::build(Source::Net, Route::RetainOnly, now_ms, data)
    }

    /// Take one snapshot and compute its records; the collector's state moves with it.
    fn snapshot(&mut self, now_ms: i64) -> Result<(Vec<AgentEvent>, Vec<AgentEvent>, u64), AgentError> {
        let (sockets, reads, read_bytes) = read_all_tables(&self.cfg.proc_net_dir)?;
        for r in reads {
            match r {
                TableRead::Cut => self.losses.tables_cut = self.losses.tables_cut.saturating_add(1),
                TableRead::Failed => self.losses.tables_failed = self.losses.tables_failed.saturating_add(1),
                _ => {}
            }
        }
        // S12: a table not read whole keeps what is known of it; its absent rows are not gone.
        let whole = |proto: &str| {
            TABLES.iter().zip(reads.iter()).any(|((name, _), r)| *name == proto && *r == TableRead::Whole)
        };
        self.last_tables = reads;

        let mut next_listeners: BTreeSet<ListenerKey> =
            self.listeners.iter().filter(|l| !whole(l.proto)).cloned().collect();
        let records_all = self.recording.is_some() || self.record_baseline_and_closing;
        let mut active_conns = BTreeMap::new();
        let mut closing_conns = BTreeMap::new();
        for s in &sockets {
            if is_listener(s.proto, s.state, s.local_port) {
                let key = ListenerKey {
                    proto: s.proto,
                    local_ip: s.local_ip.to_string(),
                    local_port: s.local_port,
                    uid: s.uid,
                };
                if next_listeners.len() < MAX_TRACKED_LISTENERS || next_listeners.contains(&key) {
                    next_listeners.insert(key);
                } else {
                    self.losses.listeners_untracked = self.losses.listeners_untracked.saturating_add(1);
                }
            } else if s.remote_port != 0
                && !s.remote_ip.is_unspecified()
                && (!s.remote_ip.is_loopback()
                    || !s.local_ip.is_loopback()
                    || self.cfg.watch_ports.contains(&s.remote_port))
            {
                if is_active_conn(s.proto, s.state) {
                    active_conns.insert(ConnKey::from_socket(s), s.meta);
                } else if records_all && is_closing_tcp(s.proto, s.state) {
                    closing_conns.insert(ConnKey::from_socket(s), s.meta);
                }
            }
        }
        // S12: a connection to a port this host listens on is inbound; its remote port is the
        // client's ephemeral port, not a destination.
        let family = |p: &str| if p.starts_with("tcp") { "tcp" } else { "udp" };
        let listening: BTreeSet<(&str, u16)> = next_listeners.iter().map(|l| (family(l.proto), l.local_port)).collect();
        let inbound = |c: &ConnKey| listening.contains(&(family(c.proto), c.local_port));

        let next_epoch = self.epoch.saturating_add(1);
        let recording = self.recording.is_some();
        let recording_detector = self.recording_detector.is_some();
        if let Some(detector) = &mut self.recording_detector
            && !detector.queued_watches.is_empty()
        {
            let queued: BTreeSet<_> = self.pending.iter().chain(&detector.retry).map(AgentEvent::id).collect();
            detector.queued_watches.retain(|_, id| queued.contains(id));
        }
        let queued_watches = self.recording_detector.as_ref().map(|detector| &detector.queued_watches);
        let mut overflow_watches =
            self.recording_detector.as_ref().map_or_else(BTreeMap::new, |detector| detector.overflow_watches.clone());
        let retry_slots = self
            .recording_detector
            .as_ref()
            .map_or(0, |detector| MAX_DETECTOR_RETRIES.saturating_sub(detector.retry.len()));
        let event_slots = if recording { MAX_PENDING_EVENTS.saturating_sub(self.pending.len()) } else { usize::MAX };
        let evidence_slots = MAX_PENDING_EVENTS.saturating_sub(self.evidence.len());
        // Records are staged in order and built after the snapshot is judged, so the
        // owner lookup runs at most once, and only when a record names a socket.
        let mut staged: Vec<Staged> = Vec::new();
        let mut emit = |route, data, watch: Option<&ConnKey>, inode: u64| {
            staged.push(Staged { route, data, watch: watch.cloned(), inode });
        };
        let mut new_conns = self.conns.clone();
        let keep_conn = |k: &ConnKey, seen: &mut ConnSeen| {
            if whole(k.proto) {
                if !queued_watches.is_some_and(|keys| keys.contains_key(k)) {
                    seen.open_ms = seen.open_ms.filter(|last| now_ms.saturating_sub(*last) <= CONN_STALE_MS);
                }
                seen.closing_ms = seen.closing_ms.filter(|last| now_ms.saturating_sub(*last) <= CONN_STALE_MS);
            }
            seen.open_ms.is_some() || seen.closing_ms.is_some()
        };
        new_conns.retain(keep_conn);
        overflow_watches.retain(keep_conn);
        // Open detector keys get the same capacity as before. Only collect
        // eviction candidates when both kinds of keys can hit the shared cap.
        let mut closing_only = Vec::new();
        if records_all && new_conns.len() + active_conns.len() > MAX_TRACKED_CONNS {
            closing_only.extend(new_conns.iter().filter(|(_, seen)| seen.open_ms.is_none()).map(|(k, _)| k.clone()));
        }

        let mut next_win_start = self.window_start_ms;
        let mut next_win_remotes = self.window_remotes.clone();
        let mut next_alerted_host = self.alerted_host_fanout;
        let mut next_alerted_ports = self.alerted_port_fanout.clone();
        if next_win_start == 0 || now_ms.saturating_sub(next_win_start) >= FANOUT_WINDOW_MS {
            next_win_start = now_ms;
            next_win_remotes.clear();
            next_alerted_host = false;
            next_alerted_ports.clear();
        }

        if !self.baselined {
            let data = Map::from([
                ("collector_id".into(), Value::from(self.cfg.id.as_str())),
                ("kind".into(), Value::from("net_listener_baseline")),
                ("epoch".into(), uint(next_epoch)),
                ("listener_count".into(), uint(next_listeners.len() as u64)),
                ("conn_count".into(), uint(active_conns.len() as u64)),
            ]);
            emit(Route::RetainOnly, data, None, 0);
            for (k, meta) in &active_conns {
                if new_conns.len() >= MAX_TRACKED_CONNS {
                    self.losses.conns_untracked = self.losses.conns_untracked.saturating_add(1);
                    continue;
                }
                new_conns.insert(k.clone(), ConnSeen { open_ms: Some(now_ms), closing_ms: None });
                if self.record_baseline_and_closing || (recording && k.proto.starts_with("tcp")) {
                    let mut data =
                        connection_data(&self.cfg.id, "net_conn_new", next_epoch, k, inbound(k), Some("open"), meta);
                    if self.record_baseline_and_closing {
                        data.insert("baseline".into(), Value::Bool(true));
                    }
                    emit(Route::RetainOnly, data, None, meta.inode);
                }
            }
        } else {
            for l in next_listeners.difference(&self.listeners) {
                let route = if self.cfg.detect { Route::Alert } else { Route::RetainOnly };
                let mut data = Map::from([
                    ("collector_id".into(), Value::from(self.cfg.id.as_str())),
                    ("kind".into(), Value::from("net_listener_new")),
                    ("epoch".into(), uint(next_epoch)),
                    ("proto".into(), Value::from(l.proto)),
                    ("local_ip".into(), Value::from(l.local_ip.as_str())),
                    ("local_port".into(), int(i64::from(l.local_port))),
                    ("uid".into(), int(i64::from(l.uid))),
                ]);
                // New listeners are few: their row is found again by a scan.
                let meta = sockets
                    .iter()
                    .find(|s| {
                        s.proto == l.proto
                            && s.local_port == l.local_port
                            && s.uid == l.uid
                            && is_listener(s.proto, s.state, s.local_port)
                            && s.local_ip.to_string() == l.local_ip
                    })
                    .map(|s| s.meta);
                if let Some(meta) = &meta {
                    put_meta(&mut data, meta);
                }
                emit(route, data, None, meta.map_or(0, |m| m.inode));
            }
            for l in self.listeners.difference(&next_listeners) {
                let data = Map::from([
                    ("collector_id".into(), Value::from(self.cfg.id.as_str())),
                    ("kind".into(), Value::from("net_listener_gone")),
                    ("epoch".into(), uint(next_epoch)),
                    ("proto".into(), Value::from(l.proto)),
                    ("local_ip".into(), Value::from(l.local_ip.as_str())),
                    ("local_port".into(), int(i64::from(l.local_port))),
                    ("uid".into(), int(i64::from(l.uid))),
                ]);
                emit(Route::RetainOnly, data, None, 0);
            }

            for (c, meta) in &active_conns {
                if let Some(seen) =
                    new_conns.get_mut(c).or_else(|| overflow_watches.get_mut(c)).filter(|seen| seen.open_ms.is_some())
                {
                    seen.open_ms = Some(now_ms);
                    continue;
                }
                let has_closing = |history: &BTreeMap<ConnKey, ConnSeen>| {
                    !history.is_empty()
                        && history
                            .range(c.tuple_start()..)
                            .take_while(|(k, _)| k.same_tuple(c))
                            .any(|(_, seen)| seen.closing_ms.is_some())
                };
                let seen_closing = records_all && (has_closing(&new_conns) || has_closing(&overflow_watches));
                let inbound = inbound(c);
                let watched = if inbound {
                    self.cfg.watch_ports.contains(&c.local_port)
                } else {
                    self.cfg.watch_ports.contains(&c.remote_port)
                };
                let watch_alert = self.cfg.detect && watched;
                if new_conns.len() == MAX_TRACKED_CONNS && !new_conns.contains_key(c) {
                    while let Some(key) = closing_only.pop() {
                        if new_conns.get(&key).is_some_and(|seen| seen.open_ms.is_none()) {
                            new_conns.remove(&key);
                            self.losses.conns_untracked = self.losses.conns_untracked.saturating_add(1);
                            break;
                        }
                    }
                }
                let mut trackable_watch = true;
                if let Some(seen) = overflow_watches.get_mut(c) {
                    seen.open_ms = Some(now_ms);
                } else if new_conns.contains_key(c) || new_conns.len() < MAX_TRACKED_CONNS {
                    new_conns.entry(c.clone()).or_default().open_ms = Some(now_ms);
                } else if recording_detector && watch_alert && overflow_watches.len() < MAX_OVERFLOW_WATCHES {
                    overflow_watches.insert(c.clone(), ConnSeen { open_ms: Some(now_ms), closing_ms: None });
                } else {
                    self.losses.conns_untracked = self.losses.conns_untracked.saturating_add(1);
                    if recording_detector && watch_alert {
                        self.losses.watch_history_untracked = self.losses.watch_history_untracked.saturating_add(1);
                        trackable_watch = false;
                    }
                }
                if watch_alert && trackable_watch {
                    let data = connection_data(&self.cfg.id, "net_watch_port", next_epoch, c, inbound, None, meta);
                    emit(Route::Alert, data, recording_detector.then_some(c), meta.inode);
                }
                if !seen_closing && (!watch_alert || (recording && trackable_watch)) {
                    let first_seen = (records_all && (watch_alert || c.proto.starts_with("tcp"))).then_some("open");
                    let data = connection_data(&self.cfg.id, "net_conn_new", next_epoch, c, inbound, first_seen, meta);
                    emit(Route::RetainOnly, data, None, meta.inode);
                }
                if inbound {
                    // Clients of a listening service are not destinations this host reached.
                    continue;
                }
                if next_win_remotes.len() >= MAX_FANOUT_REMOTES && !next_win_remotes.contains_key(&c.remote_ip) {
                    self.losses.fanout_remotes_untracked = self.losses.fanout_remotes_untracked.saturating_add(1);
                    continue;
                }
                let ports = next_win_remotes.entry(c.remote_ip.clone()).or_default();
                if ports.len() < MAX_FANOUT_PORTS_PER_REMOTE {
                    ports.insert(c.remote_port);
                }
                if self.cfg.detect
                    && ports.len() >= usize::from(self.cfg.fanout_ports)
                    && next_alerted_ports.len() < 64
                    && !next_alerted_ports.contains(&c.remote_ip)
                {
                    emit(Route::Alert, self.port_fanout_data(next_win_start, &c.remote_ip, ports.len()), None, 0);
                    next_alerted_ports.insert(c.remote_ip.clone());
                }
            }

            if self.cfg.detect && !next_alerted_host && next_win_remotes.len() >= usize::from(self.cfg.fanout_hosts) {
                let data = Map::from([
                    ("collector_id".into(), Value::from(self.cfg.id.as_str())),
                    ("kind".into(), Value::from("net_scan_burst")),
                    ("mode".into(), Value::from("horizontal_hosts")),
                    ("window_ms".into(), int(next_win_start)),
                    ("distinct_hosts".into(), uint(next_win_remotes.len() as u64)),
                ]);
                emit(Route::Alert, data, None, 0);
                next_alerted_host = true;
            }
        }

        for (c, meta) in closing_conns {
            let seen = new_conns.range_mut(c.tuple_start()..).next().filter(|(k, _)| k.same_tuple(&c)).or_else(|| {
                if overflow_watches.is_empty() {
                    return None;
                }
                overflow_watches.range_mut(c.tuple_start()..).next().filter(|(k, _)| k.same_tuple(&c))
            });
            if let Some((_, seen)) = seen {
                seen.closing_ms = Some(now_ms);
            } else if new_conns.len() < MAX_TRACKED_CONNS {
                let data =
                    connection_data(&self.cfg.id, "net_conn_new", next_epoch, &c, inbound(&c), Some("closing"), &meta);
                new_conns.insert(c, ConnSeen { open_ms: None, closing_ms: Some(now_ms) });
                emit(Route::RetainOnly, data, None, meta.inode);
            } else {
                self.losses.conns_untracked = self.losses.conns_untracked.saturating_add(1);
            }
        }

        // Owners only for this snapshot's records, and only when one names a socket.
        let targets: BTreeSet<u64> = staged.iter().map(|r| r.inode).filter(|i| *i != 0).collect();
        let owners = if targets.is_empty() { BTreeMap::new() } else { find_owners(&self.proc_root, &targets) };
        let mut events = Vec::new();
        let mut evidence = Vec::new();
        let mut retries = Vec::new();
        let mut new_queued_watches = BTreeMap::new();
        let mut dropped = 0u64;
        let mut retry_dropped = 0u64;
        for Staged { route, mut data, watch, inode } in staged {
            let (lane, slots) = if recording && route == Route::RetainOnly {
                (&mut evidence, evidence_slots)
            } else {
                (&mut events, event_slots)
            };
            let lane = if lane.len() < slots {
                lane
            } else if recording_detector && route == Route::Alert {
                if retries.len() >= retry_slots {
                    retry_dropped = retry_dropped.saturating_add(1);
                    continue;
                }
                &mut retries
            } else {
                dropped = dropped.saturating_add(1);
                continue;
            };
            if let Some(o) = owners.get(&inode) {
                data.insert("pid".into(), Value::from(o.pid));
                if let Some(c) = &o.comm {
                    data.insert("comm".into(), Value::from(c.as_str()));
                }
                if let Some(e) = &o.exe {
                    data.insert("exe".into(), Value::from(e.as_str()));
                }
            }
            let event = AgentEvent::build(Source::Net, route, now_ms, data)?;
            if let Some(key) = watch {
                new_queued_watches.insert(key, event.id().clone());
            }
            lane.push(event);
        }

        self.losses.pending_dropped = self.losses.pending_dropped.saturating_add(dropped);
        self.losses.detector_retry_dropped = self.losses.detector_retry_dropped.saturating_add(retry_dropped);
        if let Some(detector) = &mut self.recording_detector {
            detector.retry.extend(retries);
            detector.queued_watches.extend(new_queued_watches);
            detector.overflow_watches = overflow_watches;
        }
        self.baselined = true;
        self.epoch = next_epoch;
        self.listeners = next_listeners;
        self.conns = new_conns;
        self.window_start_ms = next_win_start;
        self.window_remotes = next_win_remotes;
        self.alerted_host_fanout = next_alerted_host;
        self.alerted_port_fanout = next_alerted_ports;
        Ok((events, evidence, read_bytes))
    }

    fn port_fanout_data(&self, window_ms: i64, remote: &str, ports: usize) -> Map {
        Map::from([
            ("collector_id".into(), Value::from(self.cfg.id.as_str())),
            ("kind".into(), Value::from("net_scan_burst")),
            ("mode".into(), Value::from("vertical_ports")),
            ("window_ms".into(), int(window_ms)),
            ("remote_ip".into(), Value::from(remote)),
            ("distinct_ports".into(), uint(ports as u64)),
        ])
    }
}

fn is_listener(proto: &'static str, state: u8, local_port: u16) -> bool {
    if local_port == 0 {
        return false;
    }
    match proto {
        "tcp" | "tcp6" => state == 0x0A,
        "udp" | "udp6" => state == 0x07,
        _ => false,
    }
}

fn connection_data(
    id: &str,
    kind: &str,
    epoch: u64,
    c: &ConnKey,
    inbound: bool,
    first_seen: Option<&str>,
    meta: &SockMeta,
) -> Map {
    let mut data = Map::from([
        ("collector_id".into(), Value::from(id)),
        ("kind".into(), Value::from(kind)),
        ("epoch".into(), uint(epoch)),
        ("proto".into(), Value::from(c.proto)),
        ("direction".into(), Value::from(if inbound { "inbound" } else { "outbound" })),
        ("local_ip".into(), Value::from(c.local_ip.as_str())),
        ("local_port".into(), int(i64::from(c.local_port))),
        ("remote_ip".into(), Value::from(c.remote_ip.as_str())),
        ("remote_port".into(), int(i64::from(c.remote_port))),
        ("uid".into(), int(i64::from(c.uid))),
    ]);
    if let Some(first_seen) = first_seen {
        data.insert("first_seen".into(), Value::from(first_seen));
    }
    put_meta(&mut data, meta);
    data
}

/// The row's state name, and its inode and queued bytes when not zero. The kernel
/// numbers states from 1, so 0 means no row was read and no state is written.
fn put_meta(data: &mut Map, meta: &SockMeta) {
    if meta.state != 0 {
        data.insert("state".into(), Value::from(state_name(meta.state)));
    }
    if meta.inode != 0 {
        data.insert("inode".into(), uint(meta.inode));
    }
    if meta.tx_queue != 0 {
        data.insert("tx_queue".into(), uint(meta.tx_queue));
    }
    if meta.rx_queue != 0 {
        data.insert("rx_queue".into(), uint(meta.rx_queue));
    }
}

/// Bounded best-effort owner lookup: which process holds each socket inode of
/// `targets`. Reads at most [`MAX_PROC_SCAN_PIDS`] numeric entries of `root`, at
/// most [`MAX_FDS_PER_PID`] descriptors of each and [`MAX_PROC_SCAN_LINKS`] in all,
/// and stops once every inode is found. A process that cannot be read (another
/// account's under `ProtectProc=invisible`, or one that has exited) is skipped
/// silently. The first process found holding an inode is its owner.
fn find_owners(root: &Path, targets: &BTreeSet<u64>) -> BTreeMap<u64, Owner> {
    let mut found = BTreeMap::new();
    let Ok(dir) = std::fs::read_dir(root) else { return found };
    let mut links = 0usize;
    let pids = dir
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()))
        .take(MAX_PROC_SCAN_PIDS);
    for pid in pids {
        if found.len() >= targets.len() || links >= MAX_PROC_SCAN_LINKS {
            break;
        }
        let base = root.join(pid.to_string());
        let Ok(fds) = std::fs::read_dir(base.join("fd")) else { continue };
        let mut held = Vec::new();
        for fd in fds.filter_map(Result::ok).take(MAX_FDS_PER_PID) {
            if links >= MAX_PROC_SCAN_LINKS {
                break;
            }
            links += 1;
            let Ok(target) = std::fs::read_link(fd.path()) else { continue };
            let inode = target
                .to_str()
                .and_then(|t| t.strip_prefix("socket:["))
                .and_then(|t| t.strip_suffix(']'))
                .and_then(|n| n.parse::<u64>().ok());
            if let Some(inode) = inode.filter(|i| targets.contains(i) && !found.contains_key(i)) {
                held.push(inode);
            }
        }
        if held.is_empty() {
            continue;
        }
        let owner = Owner { pid, comm: read_comm(&base.join("comm")), exe: read_exe(&base.join("exe")) };
        for inode in held {
            found.entry(inode).or_insert_with(|| owner.clone());
        }
    }
    found
}

/// Printable, bounded text: control characters become `?`.
fn printable(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(if c.is_control() { '?' } else { c });
    }
    out
}

fn read_comm(path: &Path) -> Option<String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let mut buf = Vec::new();
    f.take(MAX_COMM_BYTES).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    let text = text.trim_end_matches(['\n', '\0']);
    (!text.is_empty()).then(|| printable(text, MAX_COMM_BYTES as usize))
}

fn read_exe(path: &Path) -> Option<String> {
    let target = std::fs::read_link(path).ok()?;
    let text = target.to_string_lossy();
    (!text.is_empty()).then(|| printable(&text, MAX_EXE_CHARS))
}

fn is_active_conn(proto: &'static str, state: u8) -> bool {
    match proto {
        "tcp" | "tcp6" => matches!(state, 0x01..=0x03),
        "udp" | "udp6" => state == 0x01,
        _ => false,
    }
}

fn is_closing_tcp(proto: &'static str, state: u8) -> bool {
    matches!(proto, "tcp" | "tcp6") && matches!(state, 0x04..=0x09 | 0x0B)
}

/// Every table, each with how it was read (S12): one table's failure is never hidden behind
/// another's success. Fails only when no table could be read at all.
fn read_all_tables(dir: &Path) -> Result<(Vec<ParsedSocket>, [TableRead; 4], u64), AgentError> {
    let mut out = Vec::new();
    let mut reads = [TableRead::Missing; 4];
    let mut bytes = 0u64;
    for (slot, (name, v6)) in reads.iter_mut().zip(TABLES) {
        *slot = match read_table(&dir.join(name), name, v6) {
            Ok((mut rows, whole, n)) => {
                out.append(&mut rows);
                bytes = bytes.saturating_add(n);
                if whole { TableRead::Whole } else { TableRead::Cut }
            }
            Err(e) if e.code() == "net_proc_missing" => TableRead::Missing,
            Err(_) => TableRead::Failed,
        };
    }
    if !reads.iter().any(|r| matches!(r, TableRead::Whole | TableRead::Cut)) {
        return Err(reject(if reads.contains(&TableRead::Failed) {
            "net_proc_unavailable"
        } else {
            "net_proc_missing"
        }));
    }
    Ok((out, reads, bytes))
}

/// The rows of one table, whether it was read whole, and the bytes read.
fn read_table(path: &Path, proto: &'static str, v6: bool) -> Result<(Vec<ParsedSocket>, bool, u64), AgentError> {
    let f = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(reject("net_proc_missing")),
        Err(_) => return Err(reject("net_proc_unavailable")),
    };
    let mut buf = Vec::new();
    f.take(MAX_TABLE_BYTES.saturating_add(1)).read_to_end(&mut buf).map_err(|_| reject("net_proc_unavailable"))?;
    let mut whole = buf.len() as u64 <= MAX_TABLE_BYTES;
    if !whole {
        // A cut read ends inside a row: keep only whole rows.
        let keep = buf.iter().rposition(|b| *b == b'\n').map_or(0, |p| p + 1);
        buf.truncate(keep.min(MAX_TABLE_BYTES as usize));
    }
    let n = buf.len() as u64;
    let text = std::str::from_utf8(&buf).map_err(|_| reject("net_proc_invalid"))?;
    let mut out = Vec::new();
    for (rows, line) in text.lines().skip(1).enumerate() {
        if rows >= MAX_TABLE_ROWS {
            whole = false;
            break;
        }
        if let Some(parsed) = parse_proc_line(line, proto, v6) {
            out.push(parsed);
        }
    }
    Ok((out, whole, n))
}

fn parse_proc_line(line: &str, proto: &'static str, v6: bool) -> Option<ParsedSocket> {
    let mut fields = line.split_whitespace();
    let _sl = fields.next()?;
    let local = fields.next()?;
    let remote = fields.next()?;
    let st_hex = fields.next()?;
    let queues = fields.next()?;
    let _tr = fields.next()?;
    let _retr = fields.next()?;
    let uid_str = fields.next()?;
    let _timeout = fields.next();
    // Column 10; a short row (or an unreadable value) has none.
    let inode = fields.next().and_then(|i| i.parse::<u64>().ok()).unwrap_or(0);

    let (local_ip, local_port) = parse_addr_port(local, v6)?;
    let (remote_ip, remote_port) = parse_addr_port(remote, v6)?;
    let state = u8::from_str_radix(st_hex, 16).ok()?;
    let uid = uid_str.parse::<u32>().ok()?;
    // `tx_queue:rx_queue`, both hexadecimal; unreadable counts as zero.
    let queue = |q: &str| if q.len() <= 16 { u64::from_str_radix(q, 16).unwrap_or(0) } else { 0 };
    let (tx_queue, rx_queue) = queues.split_once(':').map_or((0, 0), |(t, r)| (queue(t), queue(r)));
    let meta = SockMeta { state, inode, tx_queue, rx_queue };
    Some(ParsedSocket { proto, local_ip, local_port, remote_ip, remote_port, state, uid, meta })
}

fn parse_addr_port(token: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if v6 { parse_hex_ipv6(addr_hex)? } else { IpAddr::V4(parse_hex_ipv4(addr_hex)?) };
    Some((ip, port))
}

/// Linux `/proc/net/tcp` formats the 32-bit IPv4 address in host byte order.
fn parse_hex_ipv4(hex: &str) -> Option<Ipv4Addr> {
    if hex.len() != 8 {
        return None;
    }
    let val = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(val.to_ne_bytes()))
}

/// Linux `/proc/net/tcp6` formats four 32-bit words in host byte order.
fn parse_hex_ipv6(hex: &str) -> Option<IpAddr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let start = i * 8;
        let word_hex = hex.get(start..start + 8)?;
        let word = u32::from_str_radix(word_hex, 16).ok()?;
        let dst = bytes.get_mut(i * 4..(i + 1) * 4)?;
        dst.copy_from_slice(&word.to_ne_bytes());
    }
    let v6 = Ipv6Addr::from(bytes);
    Some(match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::MemorySink;
    use std::fs;

    fn ipv4_hex(ip: Ipv4Addr) -> String {
        let val = u32::from_ne_bytes(ip.octets());
        format!("{val:08X}")
    }

    fn ipv6_hex(ip: Ipv6Addr) -> String {
        let b = ip.octets();
        let mut out = String::with_capacity(32);
        for chunk in b.as_chunks::<4>().0 {
            let word = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            out.push_str(&format!("{word:08X}"));
        }
        out
    }

    fn line_v4(local: Ipv4Addr, lp: u16, rem: Ipv4Addr, rp: u16, st: u8, uid: u32) -> String {
        format!(
            "   0: {}:{:04X} {}:{:04X} {:02X} 00000000:00000000 00:00000000 00000000 {:5}        0 12345\n",
            ipv4_hex(local),
            lp,
            ipv4_hex(rem),
            rp,
            st,
            uid
        )
    }

    fn line_v6(local: Ipv6Addr, lp: u16, rem: Ipv6Addr, rp: u16, st: u8, uid: u32) -> String {
        format!(
            "   0: {}:{:04X} {}:{:04X} {:02X} 00000000:00000000 00:00000000 00000000 {:5}        0 12345\n",
            ipv6_hex(local),
            lp,
            ipv6_hex(rem),
            rp,
            st,
            uid
        )
    }

    #[test]
    fn parses_proc_net_ipv4_and_ipv6_host_endian_addresses_and_unmaps_v4_mapped() {
        let ip4 = Ipv4Addr::new(192, 0, 2, 10);
        let parsed4 = parse_addr_port(&format!("{}:01BB", ipv4_hex(ip4)), false).unwrap();
        assert_eq!(parsed4, (IpAddr::V4(ip4), 443));

        let mapped = Ipv6Addr::from_bits(0xffff_c633_6405); // ::ffff:198.51.100.5
        let parsed_mapped = parse_addr_port(&format!("{}:0016", ipv6_hex(mapped)), true).unwrap();
        assert_eq!(parsed_mapped, (IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)), 22));

        let v6: Ipv6Addr = "2001:db8::42".parse().unwrap();
        let parsed6 = parse_addr_port(&format!("{}:0050", ipv6_hex(v6)), true).unwrap();
        assert_eq!(parsed6, (IpAddr::V6(v6), 80));
    }

    #[test]
    fn listener_diff_watch_port_and_scan_burst_promote_while_routine_conns_stay_retain_only() {
        let dir = crate::state::testutil::tmpdir();
        let hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
        let l_ip = Ipv4Addr::new(192, 0, 2, 10);
        let z_ip = Ipv4Addr::UNSPECIFIED;
        let peer_a = Ipv4Addr::new(198, 51, 100, 20);
        let peer_b = Ipv4Addr::new(203, 0, 113, 77);

        let tcp_path = dir.path().join("tcp");
        let mut init = String::from(hdr);
        init.push_str(&line_v4(z_ip, 22, z_ip, 0, 0x0A, 0));
        fs::write(&tcp_path, &init).unwrap();

        let cfg = NetConnConfig {
            id: "net".into(),
            proc_net_dir: dir.path().to_path_buf(),
            detect: true,
            watch_ports: BTreeSet::from([4444]),
            fanout_hosts: 3,
            fanout_ports: 3,
        };
        let mut col = NetConnCollector::new(cfg);
        let mut sink = MemorySink::with_capacity(64);

        // Turn 1: baseline only (RetainOnly).
        col.step(&mut sink, 1_000).unwrap();
        assert_eq!(sink.events.len(), 1);
        assert_eq!(sink.events[0].route(), Route::RetainOnly);
        assert_eq!(sink.events[0].source(), Source::Net);
        sink.events.clear();

        // Turn 2: new listener on :8080, routine conn to peer_a:443, watched port conn to :4444,
        // and 3 distinct remote hosts -> horizontal scan burst!
        let mut step2 = String::from(hdr);
        step2.push_str(&line_v4(z_ip, 22, z_ip, 0, 0x0A, 0));
        step2.push_str(&line_v4(z_ip, 8080, z_ip, 0, 0x0A, 1000));
        step2.push_str(&line_v4(l_ip, 41000, peer_a, 443, 0x01, 1000));
        step2.push_str(&line_v4(l_ip, 41001, peer_a, 4444, 0x01, 1000));
        step2.push_str(&line_v4(l_ip, 41002, peer_b, 80, 0x02, 1000));
        step2.push_str(&line_v4(l_ip, 41003, Ipv4Addr::new(198, 51, 100, 99), 80, 0x02, 1000));
        fs::write(&tcp_path, &step2).unwrap();
        // Also verify tcp6 handles dual-stack IPv4-mapped listeners cleanly.
        let mut tcp6 = String::from(hdr);
        tcp6.push_str(&line_v6(Ipv6Addr::UNSPECIFIED, 9000, Ipv6Addr::UNSPECIFIED, 0, 0x0A, 0));
        fs::write(dir.path().join("tcp6"), &tcp6).unwrap();

        col.step(&mut sink, 2_000).unwrap();
        let summary: Vec<(String, Route)> = sink
            .events
            .iter()
            .map(|e| {
                let v = e.to_value().unwrap();
                let kind = v.get("data").and_then(|d| d.get("kind")).and_then(Value::as_str).unwrap().to_owned();
                (kind, e.route())
            })
            .collect();
        assert!(summary.contains(&("net_listener_new".into(), Route::Alert)), "{summary:?}");
        assert!(summary.contains(&("net_conn_new".into(), Route::RetainOnly)), "{summary:?}");
        assert!(summary.contains(&("net_watch_port".into(), Route::Alert)), "{summary:?}");
        assert!(summary.contains(&("net_scan_burst".into(), Route::Alert)), "{summary:?}");
    }

    fn kinds(sink: &MemorySink) -> Vec<String> {
        sink.events
            .iter()
            .map(|e| {
                let v = e.to_value().unwrap();
                v.get("data").and_then(|d| d.get("kind")).and_then(Value::as_str).unwrap().to_owned()
            })
            .collect()
    }

    #[test]
    fn allowances_hold_inbound_clients_are_not_a_scan_and_a_failed_table_keeps_its_state() {
        let dir = crate::state::testutil::tmpdir();
        let hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
        let me = Ipv4Addr::new(192, 0, 2, 10);
        let z = Ipv4Addr::UNSPECIFIED;
        let mut tcp = String::from(hdr);
        tcp.push_str(&line_v4(z, 22, z, 0, 0x0A, 0));
        fs::write(dir.path().join("tcp"), &tcp).unwrap();
        let mut tcp6 = String::from(hdr);
        tcp6.push_str(&line_v6(Ipv6Addr::UNSPECIFIED, 9000, Ipv6Addr::UNSPECIFIED, 0, 0x0A, 0));
        fs::write(dir.path().join("tcp6"), &tcp6).unwrap();
        let cfg = NetConnConfig {
            id: "net".into(),
            proc_net_dir: dir.path().to_path_buf(),
            detect: true,
            watch_ports: BTreeSet::from([22]),
            fanout_hosts: 3,
            fanout_ports: 3,
        };
        let mut col = NetConnCollector::new(cfg);
        let mut sink = MemorySink::with_capacity(64);
        col.step(&mut sink, 1_000).unwrap();
        sink.events.clear();

        // Five clients reach this host's port 22 from ephemeral ports: inbound, watched by
        // the local port, and not a fan-out burst.
        for i in 0..5u8 {
            tcp.push_str(&line_v4(me, 22, Ipv4Addr::new(198, 51, 100, 10 + i), 50_000 + u16::from(i), 0x01, 0));
        }
        fs::write(dir.path().join("tcp"), &tcp).unwrap();
        // tcp6 cannot be read this turn: its listener must not be reported gone.
        fs::remove_file(dir.path().join("tcp6")).unwrap();
        fs::create_dir(dir.path().join("tcp6")).unwrap();
        let first = col.step_bounded(&mut sink, 2_000, 2, u64::MAX).unwrap();
        assert_eq!((first.admitted, first.more), (2, true), "the record allowance holds");
        assert!(first.bytes > 0, "real bytes are reported");
        let mut turns = 0;
        loop {
            let st = col.step_bounded(&mut sink, 2_100 + turns, 2, u64::MAX).unwrap();
            turns += 1;
            if !st.more {
                break;
            }
        }
        let k = kinds(&sink);
        assert_eq!(k.iter().filter(|k| *k == "net_watch_port").count(), 5, "{k:?}");
        assert!(!k.contains(&"net_scan_burst".to_owned()), "inbound clients are not a scan: {k:?}");
        assert!(!k.contains(&"net_listener_gone".to_owned()), "a failed table keeps its state: {k:?}");
        assert!(k.contains(&"net_coverage".to_owned()), "the failed read is reported: {k:?}");
        let dirs: Vec<String> = sink
            .events
            .iter()
            .filter_map(|e| {
                e.to_value()
                    .unwrap()
                    .get("data")
                    .and_then(|d| d.get("direction"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .collect();
        assert!(dirs.iter().all(|d| d == "inbound") && dirs.len() == 5, "{dirs:?}");
        assert_eq!(col.losses().tables_failed, 1);
    }

    fn fixture_collector(dir: &Path, detect: bool) -> NetConnCollector {
        let mut collector = NetConnCollector::new(NetConnConfig::production("net", detect, &[4444], 1, 1));
        collector.set_proc_net_dir(dir);
        // Hermetic: the owner lookup never reads the host's processes (its cost would
        // otherwise count toward the recorder's look pace).
        collector.set_proc_root(dir.join("no-proc"));
        collector
    }

    fn millis(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    #[test]
    fn recorder_full_evidence_lane_yields_to_each_detector_transition() {
        let dir = crate::state::testutil::tmpdir();
        let path = dir.path().join("tcp");
        let local = Ipv4Addr::new(192, 0, 2, 1);
        let peer = Ipv4Addr::new(198, 51, 100, 1);
        let other = Ipv4Addr::new(198, 51, 100, 2);
        let mut table = String::from("header\n");
        for offset in 0..MAX_PENDING_EVENTS as u16 + 4 {
            table.push_str(&line_v4(local, 41000 + offset, peer, 443, 0x06, 0));
        }
        let mut recorder = fixture_collector(dir.path(), true);
        recorder.cfg.fanout_hosts = 2;
        recorder.cfg.fanout_ports = 3;
        recorder.enable_recording(15_000, 1_000, 1_000);
        let mut sink = MemorySink::with_capacity(MAX_PENDING_EVENTS + 16);
        fs::write(&path, &table).unwrap();
        let step = |recorder: &mut NetConnCollector, sink: &mut MemorySink, ms, max| {
            recorder.step_with_clock(sink, ms, max, u64::MAX, &|| millis(ms as u64)).unwrap()
        };
        assert_eq!(step(&mut recorder, &mut sink, 1_000, 1).admitted, 1);
        assert_eq!(recorder.evidence.len(), MAX_PENDING_EVENTS);
        assert!(recorder.losses().pending_dropped > 0);

        let changes = [
            (line_v4(local, 43000, peer, 4444, 0x01, 1000), "net_watch_port"),
            (line_v4(local, 43001, other, 443, 0x01, 1000), "net_scan_burst"),
            (line_v4(local, 8080, Ipv4Addr::UNSPECIFIED, 0, 0x0A, 1000), "net_listener_new"),
        ];
        for (index, (row, kind)) in changes.into_iter().enumerate() {
            table.push_str(&row);
            fs::write(&path, &table).unwrap();
            assert_eq!(step(&mut recorder, &mut sink, 2_000 + index as i64 * 1_000, 1).admitted, 1);
            assert_eq!(kinds(&sink).last().unwrap(), kind);
            assert_eq!(sink.events.last().unwrap().route(), Route::Alert);
            assert!(recorder.evidence.len() >= MAX_PENDING_EVENTS);
        }
        assert!(recorder.alerted_host_fanout);
        assert!(recorder.listeners.iter().any(|key| key.local_port == 8080));
        assert_eq!(recorder.conns.values().filter(|seen| seen.open_ms.is_some()).count(), 2);
        let drained = step(&mut recorder, &mut sink, 5_000, usize::MAX);
        assert!(!drained.more);
        assert!(sink.events[4..].iter().all(|event| event.route() == Route::RetainOnly));
        step(&mut recorder, &mut sink, 6_000, 16);

        // A new watched first sight with room in the lane is also kept as an
        // open record. The UID-less closing row does not create a second copy.
        let watched = line_v4(local, 43002, peer, 4444, 0x01, 1000);
        table.push_str(&watched);
        fs::write(&path, &table).unwrap();
        let before = sink.events.len();
        assert_eq!(step(&mut recorder, &mut sink, 7_000, 16).admitted, 2);
        assert_eq!(&kinds(&sink)[before..], ["net_watch_port", "net_conn_new"]);
        let copy = sink.events.last().unwrap();
        assert_eq!(copy.route(), Route::RetainOnly);
        assert_eq!(copy.to_value().unwrap().get("data").unwrap().get("first_seen").unwrap().as_str(), Some("open"));
        let table = table.replace(&watched, &line_v4(local, 43002, peer, 4444, 0x06, 0));
        fs::write(&path, &table).unwrap();
        assert_eq!(step(&mut recorder, &mut sink, 8_000, 16).admitted, 0);
    }

    #[test]
    fn recorder_idle_slack_does_not_shorten_cost_floor_after_failed_look() {
        use std::cell::Cell;

        let dir = crate::state::testutil::tmpdir();
        let mut recorder = fixture_collector(dir.path(), false);
        recorder.enable_recording(15_000, 15_000, 1_000);
        let mut sink = MemorySink::with_capacity(8);
        let clock = Cell::new(millis(1_450));
        let failed = recorder.step_with_clock(&mut sink, 1_000, 16, u64::MAX, &|| {
            let now = clock.get();
            clock.set(now + millis(201));
            now
        });
        assert_eq!(failed.unwrap_err().code(), "net_proc_missing");
        assert_eq!(recorder.losses().look_backoffs, 1);
        assert!(sink.events.is_empty());
        assert!(!recorder.recording_due(millis(22_449)));
        assert!(recorder.recording_due(millis(22_450)));
        fs::write(dir.path().join("tcp"), "header\n").unwrap();
        assert_eq!(recorder.step_with_clock(&mut sink, 22_000, 16, u64::MAX, &|| millis(22_449)).unwrap().admitted, 0);
        recorder.step_with_clock(&mut sink, 22_000, 16, u64::MAX, &|| millis(22_450)).unwrap();
        assert_eq!(kinds(&sink), ["net_listener_baseline", "net_coverage"]);
        let coverage = sink.events.last().unwrap().to_value().unwrap();
        assert_eq!(coverage.get("data").and_then(|d| d.get("look_backoffs")), Some(&uint(1)));
    }

    #[test]
    fn recorder_retries_transitions_refused_by_its_detector_lane() {
        let dir = crate::state::testutil::tmpdir();
        let path = dir.path().join("tcp");
        fs::write(&path, "header\n").unwrap();
        let mut recorder = fixture_collector(dir.path(), true);
        recorder.enable_recording(15_000, 1_000, 1_000);
        recorder.cfg.watch_ports.insert(8080);
        let mut sink = MemorySink::with_capacity(16);
        recorder.step_with_clock(&mut sink, 1_000, 16, u64::MAX, &|| millis(1_000)).unwrap();

        let queued =
            AgentEvent::build(Source::Net, Route::Alert, 1_000, Map::from([("kind".into(), Value::from("queued"))]))
                .unwrap();
        recorder.pending.resize(MAX_PENDING_EVENTS, queued);
        let local = Ipv4Addr::new(192, 0, 2, 1);
        let peer = Ipv4Addr::new(198, 51, 100, 1);
        let mut table = String::from("header\n");
        table.push_str(&line_v4(local, 8080, Ipv4Addr::UNSPECIFIED, 0, 0x0A, 1000));
        // Only the watched outbound row can contribute to either fan-out threshold.
        table.push_str(&line_v4(local, 41000, peer, 4444, 0x01, 1000));
        table.push_str(&line_v4(local, 8080, peer, 53000, 0x01, 1000));
        fs::write(&path, table).unwrap();
        assert_eq!(recorder.step_with_clock(&mut sink, 2_000, 1, u64::MAX, &|| millis(2_000)).unwrap().admitted, 1);
        assert_eq!(recorder.pending.len(), MAX_PENDING_EVENTS);
        assert_eq!(recorder.recording_detector.as_ref().unwrap().retry.len(), 4);
        assert!(recorder.listeners.iter().any(|key| key.local_port == 8080));
        assert!(recorder.alerted_host_fanout);
        assert!(recorder.alerted_port_fanout.contains(&peer.to_string()));
        assert!(recorder.conns.keys().any(|conn| conn.remote_port == 53000));
        assert_eq!(recorder.losses().detector_retry_dropped, 0);
        assert_eq!(recorder.losses().pending_dropped, 0);

        // Both rows and the listener vanish, and the window rolls over while
        // most transitions are still in retry. New observations cannot recreate them.
        fs::write(&path, "header\n").unwrap();
        let before = sink.events.len();
        let blocked = recorder.step_with_clock(&mut sink, 62_000, 1, u64::MAX, &|| millis(62_000)).unwrap();
        assert!(blocked.more);
        assert_eq!(sink.events.len(), before);
        assert_eq!(recorder.window_start_ms, 62_000);
        assert!(recorder.listeners.is_empty());
        assert!(!recorder.alerted_host_fanout && recorder.alerted_port_fanout.is_empty());
        let drained = recorder.step_with_clock(&mut sink, 62_001, usize::MAX, u64::MAX, &|| millis(62_001)).unwrap();
        assert!(!drained.more);
        assert_eq!(
            &kinds(&sink)[before..],
            [
                "net_listener_new",
                "net_watch_port",
                "net_watch_port",
                "net_scan_burst",
                "net_scan_burst",
                "net_conn_new",
                "net_conn_new",
                "net_listener_gone",
            ]
        );
        let alerts: Vec<_> = sink.events.iter().skip(before).filter(|e| e.route() == Route::Alert).collect();
        assert_eq!(alerts.len(), 5);
        assert!(alerts.iter().all(|e| e.observed_ms() == 2_000));
        let original_data: Vec<_> = alerts.iter().map(|e| e.to_value().unwrap().get("data").unwrap().clone()).collect();
        assert_eq!(original_data.iter().filter(|d| d.get("window_ms") == Some(&int(1_000))).count(), 2);
        assert!(original_data.iter().any(|d| d.get("remote_port") == Some(&int(4444))
            && d.get("direction").and_then(Value::as_str) == Some("outbound")));
        assert!(original_data.iter().any(|d| d.get("remote_port") == Some(&int(53000))
            && d.get("direction").and_then(Value::as_str) == Some("inbound")));
    }

    #[test]
    fn recorder_watch_reserves_history_when_the_open_keys_and_detector_queue_are_full() {
        let dir = crate::state::testutil::tmpdir();
        let local = Ipv4Addr::new(192, 0, 2, 1);
        let peer = Ipv4Addr::new(198, 51, 100, 1);
        let tcp_path = dir.path().join("tcp");
        let udp_path = dir.path().join("udp");
        let mut table = String::from("header\n");
        for offset in 0..(MAX_TRACKED_CONNS / 2) as u16 {
            table.push_str(&line_v4(local, 41000 + offset, peer, 443, 0x01, 1000));
        }
        fs::write(&tcp_path, &table).unwrap();
        fs::write(&udp_path, &table).unwrap();
        let mut recorder = fixture_collector(dir.path(), true);
        recorder.cfg.fanout_hosts = 2;
        recorder.cfg.fanout_ports = 2;
        recorder.enable_recording(15_000, 1_000, 1_000);
        let mut sink = MemorySink::with_capacity(MAX_PENDING_EVENTS + 16);
        let step = |recorder: &mut NetConnCollector, sink: &mut MemorySink, ms, max| {
            recorder.step_with_clock(sink, ms, max, u64::MAX, &|| millis(ms as u64)).unwrap()
        };
        step(&mut recorder, &mut sink, 1_000, usize::MAX);
        assert_eq!(recorder.conns.len(), MAX_TRACKED_CONNS);
        sink.events.clear();

        let queued =
            AgentEvent::build(Source::Net, Route::Alert, 1_000, Map::from([("kind".into(), Value::from("queued"))]))
                .unwrap();
        recorder.pending.resize(MAX_PENDING_EVENTS, queued);
        table.push_str(&line_v4(local, 45000, peer, 4444, 0x01, 1000));
        fs::write(&udp_path, &table).unwrap();

        for ms in [2_000, 3_000] {
            assert!(step(&mut recorder, &mut sink, ms, 1).more);
            let detector = recorder.recording_detector.as_ref().unwrap();
            assert_eq!(detector.overflow_watches.len(), 1);
            assert_eq!(detector.queued_watches.len(), 1);
        }
        assert!(!step(&mut recorder, &mut sink, 4_000, usize::MAX).more);
        step(&mut recorder, &mut sink, 5_000, usize::MAX);
        assert_eq!(kinds(&sink), ["queued", "net_watch_port", "net_conn_new"]);
        let copy = sink.events.last().unwrap();
        assert_eq!(copy.route(), Route::RetainOnly);
        let doc = copy.to_value().unwrap();
        let data = doc.get("data").unwrap();
        assert_eq!(data.get("proto").and_then(Value::as_str), Some("udp"));
        assert_eq!(data.get("remote_port"), Some(&int(4444)));
        assert_eq!(data.get("first_seen").and_then(Value::as_str), Some("open"));
        assert_eq!(recorder.losses().watch_history_untracked, 0);

        // The final tuple exceeds even the overflow history. Its observations
        // are counted and no alert is queued without a reservation.
        for offset in 1..=MAX_OVERFLOW_WATCHES as u16 {
            table.push_str(&line_v4(local, 45000 + offset, peer, 4444, 0x01, 1000));
        }
        fs::write(&udp_path, table).unwrap();
        step(&mut recorder, &mut sink, 6_000, usize::MAX);
        let before = sink.events.len();
        step(&mut recorder, &mut sink, 7_000, usize::MAX);
        assert_eq!(&kinds(&sink)[before..], ["net_coverage"]);
        assert_eq!(recorder.recording_detector.as_ref().unwrap().overflow_watches.len(), MAX_OVERFLOW_WATCHES);
        assert_eq!(kinds(&sink).iter().filter(|kind| *kind == "net_watch_port").count(), MAX_OVERFLOW_WATCHES);
        let coverage = sink.events.last().unwrap().to_value().unwrap();
        assert_eq!(coverage.get("data").and_then(|d| d.get("watch_history_untracked")), Some(&uint(2)));
    }

    #[test]
    fn recorder_detector_retry_overflow_is_counted_in_coverage() {
        let dir = crate::state::testutil::tmpdir();
        let path = dir.path().join("tcp");
        fs::write(&path, "header\n").unwrap();
        let mut recorder = fixture_collector(dir.path(), true);
        recorder.enable_recording(15_000, 1_000, 1_000);
        let mut sink = MemorySink::with_capacity(MAX_DETECTOR_RETRIES + 8);
        recorder.step_with_clock(&mut sink, 1_000, 16, u64::MAX, &|| millis(1_000)).unwrap();
        let queued =
            AgentEvent::build(Source::Net, Route::Alert, 1_000, Map::from([("kind".into(), Value::from("queued"))]))
                .unwrap();
        recorder.pending.resize(MAX_PENDING_EVENTS, queued);
        let mut table = String::from("header\n");
        let ip = Ipv4Addr::UNSPECIFIED;
        for port in 1..=MAX_DETECTOR_RETRIES as u16 + 1 {
            table.push_str(&line_v4(ip, port, ip, 0, 0x0A, 1000));
        }
        fs::write(&path, table).unwrap();
        recorder.step_with_clock(&mut sink, 2_000, 1, u64::MAX, &|| millis(2_000)).unwrap();
        assert_eq!(recorder.losses().detector_retry_dropped, 1);
        assert_eq!(recorder.recording_detector.as_ref().unwrap().retry.len(), MAX_DETECTOR_RETRIES - 1);
        recorder.step_with_clock(&mut sink, 3_000, usize::MAX, u64::MAX, &|| millis(3_000)).unwrap();
        assert_eq!(kinds(&sink).iter().filter(|kind| *kind == "net_listener_new").count(), MAX_DETECTOR_RETRIES);
        let coverage = sink.events.last().unwrap().to_value().unwrap();
        assert_eq!(coverage.get("data").and_then(|d| d.get("detector_retry_dropped")), Some(&uint(1)));
    }

    #[test]
    fn recorder_connection_line_size_at_field_bounds() {
        let ip = Ipv6Addr::from([0xab; 16]).to_string();
        let conn = ConnKey {
            proto: "tcp6",
            local_ip: ip.clone(),
            local_port: u16::MAX,
            remote_ip: ip,
            remote_port: u16::MAX,
            uid: u32::MAX,
        };
        let id = "😀".repeat(48);
        spud_proto::types::text::label(&id, 48).unwrap();
        let data = connection_data(&id, "net_conn_new", u64::MAX, &conn, false, Some("closing"), &SockMeta::default());
        let event = AgentEvent::build(Source::Net, Route::RetainOnly, i64::MAX, data).unwrap();
        assert_eq!(event.encoded().len() + 1, 1_068);
        let rules = [crate::keep_local::KeepLocalRule { id, kinds: vec!["net_conn_new".into()], ..Default::default() }];
        let tagged = crate::keep_local::tag(&rules, &event).unwrap().unwrap();
        assert_eq!(tagged.encoded().len() + 1, 1_678);
    }

    #[test]
    fn recorder_closing_states_deduplicate_across_owner_loss_and_do_not_feed_detection() {
        let dir = crate::state::testutil::tmpdir();
        let path = dir.path().join("tcp");
        let me = Ipv4Addr::new(192, 0, 2, 1);
        let peer = Ipv4Addr::new(198, 51, 100, 1);
        let open = |uid, state| line_v4(me, 41000, peer, 443, state, uid);
        let mut table = String::from("header\n");
        table.push_str(&open(1000, 0x01));
        for state in [0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0B] {
            // On purpose every closing row targets a watched port; one would
            // also be enough to cross either fan-out threshold in this fixture.
            table.push_str(&line_v4(me, 42000 + u16::from(state), peer, 4444, state, 0));
        }
        fs::write(&path, &table).unwrap();

        let mut legacy = fixture_collector(dir.path(), true);
        let mut legacy_sink = MemorySink::with_capacity(32);
        legacy.step(&mut legacy_sink, 1_000).unwrap();
        assert_eq!(kinds(&legacy_sink), ["net_listener_baseline"]);

        let mut recorder = fixture_collector(dir.path(), true);
        recorder.enable_recording(15_000, 1_000, 1_000);
        let mut sink = MemorySink::with_capacity(32);
        recorder.step(&mut sink, 1_000).unwrap();
        let values: Vec<_> = sink
            .events
            .iter()
            .skip(1)
            .map(|e| {
                assert_eq!(e.route(), Route::RetainOnly);
                e.to_value().unwrap()
            })
            .collect();
        assert_eq!(values.len(), 8);
        assert!(
            values
                .iter()
                .all(|v| v.get("data").and_then(|d| d.get("kind")).and_then(Value::as_str) == Some("net_conn_new"))
        );
        assert_eq!(values[0].get("data").and_then(|d| d.get("first_seen")).and_then(Value::as_str), Some("open"));
        assert!(
            values[1..]
                .iter()
                .all(|v| v.get("data").and_then(|d| d.get("first_seen")).and_then(Value::as_str) == Some("closing"))
        );

        table = table.replace(&open(1000, 0x01), &open(0, 0x06));
        // A tuple recorded closing must still reach the open detector if it
        // later appears open; its historical close did not seed fan-out.
        table.push_str(&line_v4(me, 42006, peer, 4444, 0x01, 1000));
        fs::write(&path, &table).unwrap();
        let prior = sink.events.len();
        recorder.step(&mut sink, 16_000).unwrap();
        assert_eq!(&kinds(&sink)[prior..], ["net_watch_port", "net_scan_burst", "net_scan_burst"]);

        // An ordinary legacy connection still has its old payload shape.
        table.push_str(&line_v4(me, 43000, peer, 80, 0x01, 1000));
        fs::write(&path, &table).unwrap();
        legacy.step(&mut legacy_sink, 16_000).unwrap();
        let routine = legacy_sink
            .events
            .iter()
            .map(|e| e.to_value().unwrap())
            .find(|v| v.get("data").and_then(|d| d.get("kind")).and_then(Value::as_str) == Some("net_conn_new"))
            .unwrap();
        assert!(routine.get("data").and_then(|d| d.get("first_seen")).is_none());
    }

    #[test]
    fn recorder_looks_while_pending_and_accounts_for_an_expensive_look() {
        let dir = crate::state::testutil::tmpdir();
        let path = dir.path().join("tcp");
        let me = Ipv4Addr::new(192, 0, 2, 1);
        let peer = Ipv4Addr::new(198, 51, 100, 1);
        let mut table = String::from("header\n");
        for port in 41000..41032 {
            table.push_str(&line_v4(me, port, peer, 443, 0x06, 0));
        }
        fs::write(&path, &table).unwrap();
        let mut recorder = fixture_collector(dir.path(), false);
        recorder.enable_recording(15_000, 1_000, 1_000);
        let mut sink = MemorySink::with_capacity(64);
        assert!(recorder.step_bounded(&mut sink, 1_000, 1, u64::MAX).unwrap().more);
        assert_eq!(recorder.recording_wait(millis(1_000), 60_000), 1_000);
        assert_eq!(recorder.step_bounded(&mut sink, 15_000, 1, u64::MAX).unwrap().admitted, 1);
        assert_eq!(recorder.epoch, 1);
        table.push_str(&line_v4(me, 42000, peer, 443, 0x06, 0));
        fs::write(&path, &table).unwrap();
        assert!(recorder.step_bounded(&mut sink, 16_000, 1, u64::MAX).unwrap().more);
        assert_eq!(recorder.epoch, 2);
        recorder.step(&mut sink, 17_000).unwrap();
        assert_eq!(sink.events.len(), 34);
        assert_eq!(recorder.recording_wait(millis(17_000), 60_000), 14_000);

        // Check the throttle at deterministic costs instead of relying on a
        // machine-specific wall-time spike.
        recorder.note_look(millis(17_000), Duration::from_millis(201));
        assert_eq!(recorder.losses().look_backoffs, 1);
        assert_eq!(recorder.recording_wait(millis(17_000), 15_000), 21_000);
        let coverage = recorder.coverage_event(17_000).unwrap().to_value().unwrap();
        assert_eq!(coverage.get("data").and_then(|d| d.get("look_backoffs")), Some(&uint(1)));
        recorder.step(&mut sink, 37_000).unwrap();
        assert_eq!(recorder.epoch, 2);
        recorder.step(&mut sink, 38_000).unwrap();
        assert_eq!(recorder.epoch, 3);
    }

    fn recorder_config(state: &Path) -> crate::supervisor::Config {
        toml::from_str(&format!(
            r#"
state_dir = {:?}
device = "{}"
epoch = 1
policy_digest = "{}"
[blackbox]
min_free_bytes = {}
[[sources]]
id = "net"
kind = "net_conn"
interval_ms = 60_000
delivery = "blackbox"
"#,
            state,
            "01".repeat(32),
            "02".repeat(32),
            crate::blackbox::MIN_MIN_FREE_BYTES,
        ))
        .unwrap()
    }

    #[test]
    fn baseline_and_closing_option_parses_defaults_off_and_is_net_conn_only() {
        use crate::supervisor::Kind;
        let dir = crate::state::testutil::tmpdir();
        let cfg = recorder_config(dir.path());
        let mut source = cfg.sources[0].clone();
        assert!(!source.record_baseline_and_closing, "off unless asked for");
        source.record_baseline_and_closing = true;
        cfg.validate_source(&source).unwrap();
        source.kind = Kind::Tail;
        source.delivery = crate::supervisor::DeliveryMode::Stream;
        source.path = Some(dir.path().join("x.log"));
        assert_eq!(cfg.validate_source(&source).unwrap_err().code(), "source_net_conn");
        let parsed: crate::supervisor::SourceConfig =
            toml::from_str("id = \"n\"\nkind = \"net_conn\"\nrecord_baseline_and_closing = true\n").unwrap();
        assert!(parsed.record_baseline_and_closing);
    }

    fn expired_turn_clock(
        supervisor: &mut crate::supervisor::Supervisor,
    ) -> std::sync::Arc<std::sync::atomic::AtomicU64> {
        use std::sync::{
            Arc,
            atomic::{AtomicU64, Ordering::Relaxed},
        };
        let calls = AtomicU64::new(0);
        supervisor.set_work_clock(Box::new(move || calls.fetch_add(1_000, Relaxed)));
        let now = Arc::new(AtomicU64::new(0));
        let reader = now.clone();
        supervisor.set_recording_clock(Box::new(move || millis(reader.load(Relaxed))));
        now
    }

    #[test]
    fn recorder_source_config_bounds_and_scheduled_idle_gap() {
        use crate::supervisor::{Cancellation, DeliveryMode, Kind, Supervisor};
        use std::sync::atomic::Ordering::Relaxed;
        let dir = crate::state::testutil::tmpdir();
        let proc_net = crate::state::testutil::tmpdir();
        fs::write(proc_net.path().join("tcp"), "header\n").unwrap();
        let mut cfg = recorder_config(dir.path());
        let mut source = cfg.sources[0].clone();
        for ms in [999, 86_400_001] {
            source.idle_look_ms = Some(ms);
            assert_eq!(cfg.validate_source(&source).unwrap_err().code(), "source_idle_look_ms");
        }
        source.idle_look_ms = Some(1_000);
        cfg.validate_source(&source).unwrap();
        source.idle_look_ms = Some(86_400_000);
        cfg.validate_source(&source).unwrap();
        source.idle_look_ms = None;
        cfg.tick_ms = 60_000;
        cfg.validate().unwrap();
        source.idle_look_ms = Some(59_999);
        assert_eq!(cfg.validate_source(&source).unwrap_err().code(), "source_idle_look_ms");
        source.delivery = DeliveryMode::Stream;
        cfg.validate_source(&source).unwrap();
        source.kind = Kind::Tail;
        assert_eq!(cfg.validate_source(&source).unwrap_err().code(), "source_idle_look_ms");
        cfg.tick_ms = 1_000;

        let mut supervisor = Supervisor::open(cfg, 1_000, Default::default()).unwrap();
        supervisor.set_net_conn_proc_dir("net", proc_net.path().into()).unwrap();
        // A deadline saved by an earlier non-recording run cannot defer the
        // recorder's first look.
        supervisor
            .db()
            .execute("UPDATE endpoint_sources SET next_ms=61000,backoff_ms=60000 WHERE id='net'", [])
            .unwrap();

        // A turn already over its wall budget still offers the due recorder a slice.
        let clock = expired_turn_clock(&mut supervisor);
        let cancel = Cancellation::default();
        for now in [1_000, 15_500, 30_000] {
            clock.store(now as u64, Relaxed);
            supervisor.tick(now, &cancel).unwrap();
            let due: i64 = supervisor
                .db()
                .query_row("SELECT next_ms FROM endpoint_sources WHERE id='net'", [], |r| r.get(0))
                .unwrap();
            assert_eq!(due, now + 15_000);
        }
    }

    #[test]
    fn recorder_overdue_slice_rotates_through_sixteen_with_health_in_first_turn() {
        use crate::supervisor::{Cancellation, Supervisor};
        use std::sync::atomic::Ordering::Relaxed;
        let dir = crate::state::testutil::tmpdir();
        let proc_net = crate::state::testutil::tmpdir();
        let mut table = String::from("header\n");
        for port in 41000..41020 {
            table.push_str(&line_v4(Ipv4Addr::new(192, 0, 2, 1), port, Ipv4Addr::new(198, 51, 100, 1), 443, 0x06, 0));
        }
        fs::write(proc_net.path().join("tcp"), table).unwrap();
        let mut cfg = recorder_config(dir.path());
        let ids: Vec<_> = (0..16).map(|i| format!("net-{i:02}")).collect();
        cfg.sources = ids
            .iter()
            .map(|id| {
                let mut source = cfg.sources[0].clone();
                source.id.clone_from(id);
                source
            })
            .collect();
        cfg.max_records = 16;
        let mut supervisor = Supervisor::open(cfg, 1_000, Default::default()).unwrap();
        for id in &ids {
            supervisor.set_net_conn_proc_dir(id, proc_net.path().into()).unwrap();
        }
        let clock = expired_turn_clock(&mut supervisor);
        let cancel = Cancellation::default();
        for (index, id) in ids.iter().enumerate() {
            let turn = index as i64 + 1;
            let now = turn * 1_000;
            clock.store(now as u64, Relaxed);
            let result = supervisor.tick(now, &cancel).unwrap();
            assert!(result.budget_exhausted);
            assert_eq!((result.slices, result.attempted, result.records), (1, 1, 16));
            let served: String = supervisor
                .db()
                .query_row("SELECT source FROM endpoint_source_fair WHERE turn=?1", [turn], |r| r.get(0))
                .unwrap();
            assert_eq!(&served, id);
            if turn == 1 {
                let heartbeat: i64 = supervisor
                    .db()
                    .query_row("SELECT heartbeat_ms FROM endpoint_meta WHERE id=1", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(heartbeat, now);
                let reports: i64 = supervisor
                    .db()
                    .query_row("SELECT count(*) FROM spool WHERE source='health'", [], |r| r.get(0))
                    .unwrap();
                assert!(reports > 0);
            }
        }
    }

    fn data_of(e: &AgentEvent) -> Value {
        e.to_value().unwrap().get("data").unwrap().clone()
    }

    /// A row as the kernel writes it, with its queues and inode.
    fn row_v4(
        local: Ipv4Addr,
        lp: u16,
        rem: Ipv4Addr,
        rp: u16,
        st: u8,
        (queues, uid, inode): (&str, u32, u64),
    ) -> String {
        format!(
            "   0: {}:{:04X} {}:{:04X} {:02X} {queues} 00:00000000 00000000 {uid:5}        0 {inode} 1 0000000000000000 20 4 30 10 -1\n",
            ipv4_hex(local),
            lp,
            ipv4_hex(rem),
            rp,
            st,
        )
    }

    #[test]
    fn rows_carry_inode_and_queues_and_short_rows_still_parse() {
        let me = Ipv4Addr::new(192, 0, 2, 10);
        let peer = Ipv4Addr::new(198, 51, 100, 20);
        let full = row_v4(me, 41000, peer, 443, 0x01, ("0000000A:00000014", 1000, 98765));
        let s = parse_proc_line(full.trim_end(), "tcp", false).unwrap();
        assert_eq!(s.meta, SockMeta { state: 0x01, inode: 98765, tx_queue: 10, rx_queue: 20 });
        assert_eq!((s.uid, s.state), (1000, 0x01));
        // Ends at the uid column: no inode, as before.
        let short =
            format!("0: {}:A028 {}:01BB 01 00000000:00000000 00:00000000 00000000  1000", ipv4_hex(me), ipv4_hex(peer));
        let s = parse_proc_line(&short, "tcp", false).unwrap();
        assert_eq!(s.meta, SockMeta { state: 0x01, inode: 0, tx_queue: 0, rx_queue: 0 });
        // Unreadable queues and inode count as zero; the row is kept.
        let odd =
            format!("0: {}:A028 {}:01BB 06 zz:00000001 00:00000000 00000000 1000 0 x", ipv4_hex(me), ipv4_hex(peer));
        let s = parse_proc_line(&odd, "tcp", false).unwrap();
        assert_eq!(s.meta, SockMeta { state: 0x06, inode: 0, tx_queue: 0, rx_queue: 1 });
        // A row cut before its uid is still refused.
        assert!(
            parse_proc_line(
                &format!("0: {}:A028 {}:01BB 01 00000000:00000000", ipv4_hex(me), ipv4_hex(peer)),
                "tcp",
                false
            )
            .is_none()
        );
    }

    #[test]
    fn state_names_follow_the_kernel() {
        let names: Vec<&str> = (0u8..=0x0C).map(state_name).collect();
        assert_eq!(
            names,
            [
                "UNKNOWN",
                "ESTABLISHED",
                "SYN_SENT",
                "SYN_RECV",
                "FIN_WAIT1",
                "FIN_WAIT2",
                "TIME_WAIT",
                "CLOSE",
                "CLOSE_WAIT",
                "LAST_ACK",
                "LISTEN",
                "CLOSING",
                "UNKNOWN",
            ]
        );
    }

    /// A fake `/proc`: one process holding socket 5555 (and a file), one without a
    /// descriptor table, one with an empty table, and names that are not processes.
    fn fake_proc(root: &Path) {
        use std::os::unix::fs::symlink;
        let p = root.join("100");
        fs::create_dir_all(p.join("fd")).unwrap();
        symlink("/dev/null", p.join("fd/0")).unwrap();
        symlink("socket:[5555]", p.join("fd/3")).unwrap();
        symlink("pipe:[5555]", p.join("fd/4")).unwrap();
        fs::write(p.join("comm"), "nc\x07x\n").unwrap();
        symlink("/usr/bin/nc", p.join("exe")).unwrap();
        // Exited or hidden: no descriptor table at all.
        fs::create_dir_all(root.join("200")).unwrap();
        fs::create_dir_all(root.join("300/fd")).unwrap();
        fs::create_dir_all(root.join("self/fd")).unwrap();
        symlink("socket:[7777]", root.join("self/fd/9")).unwrap();
        fs::write(root.join("uptime"), "1 1\n").unwrap();
    }

    #[test]
    fn owner_lookup_finds_socket_inodes_and_skips_what_it_cannot_read() {
        let dir = crate::state::testutil::tmpdir();
        fake_proc(dir.path());
        let found = find_owners(dir.path(), &BTreeSet::from([5555, 7777]));
        assert_eq!(
            found,
            BTreeMap::from([(5555, Owner { pid: 100, comm: Some("nc?x".into()), exe: Some("/usr/bin/nc".into()) })])
        );
        // A root that cannot be read finds nothing and fails nothing.
        assert!(find_owners(&dir.path().join("missing"), &BTreeSet::from([5555])).is_empty());
        // A process whose descriptor table cannot be listed is skipped.
        use std::os::unix::fs::PermissionsExt;
        let fd = dir.path().join("100/fd");
        fs::set_permissions(&fd, fs::Permissions::from_mode(0o000)).unwrap();
        let denied = fs::read_dir(&fd).is_err();
        let found = find_owners(dir.path(), &BTreeSet::from([5555]));
        fs::set_permissions(&fd, fs::Permissions::from_mode(0o755)).unwrap();
        if denied {
            assert!(found.is_empty(), "{found:?}");
        }
    }

    #[test]
    fn new_records_carry_state_queues_inode_and_their_owner() {
        let dir = crate::state::testutil::tmpdir();
        let proc_root = dir.path().join("proc");
        fake_proc(&proc_root);
        let net = dir.path().join("net");
        fs::create_dir_all(&net).unwrap();
        let me = Ipv4Addr::new(192, 0, 2, 10);
        let z = Ipv4Addr::UNSPECIFIED;
        let peer = Ipv4Addr::new(203, 0, 113, 77);
        let mut tcp = String::from("header\n");
        fs::write(net.join("tcp"), &tcp).unwrap();
        let mut col = NetConnCollector::new(NetConnConfig::production("net", true, &[4444], 50, 50));
        col.set_proc_net_dir(&net);
        col.set_proc_root(&proc_root);
        let mut sink = MemorySink::with_capacity(64);
        col.step(&mut sink, 1_000).unwrap();
        assert_eq!(kinds(&sink), ["net_listener_baseline"]);
        sink.events.clear();

        tcp.push_str(&row_v4(z, 8080, z, 0, 0x0A, ("00000000:00000003", 1000, 4242)));
        tcp.push_str(&row_v4(me, 41000, peer, 443, 0x01, ("00000010:00000000", 1000, 5555)));
        tcp.push_str(&row_v4(me, 41001, peer, 4444, 0x02, ("00000000:00000000", 1000, 7777)));
        fs::write(net.join("tcp"), &tcp).unwrap();
        col.step(&mut sink, 2_000).unwrap();
        assert_eq!(kinds(&sink), ["net_listener_new", "net_conn_new", "net_watch_port"]);
        let listener = data_of(&sink.events[0]);
        assert_eq!(listener.get("state").and_then(Value::as_str), Some("LISTEN"));
        assert_eq!(listener.get("inode"), Some(&uint(4242)));
        assert_eq!(listener.get("rx_queue"), Some(&uint(3)));
        assert!(listener.get("tx_queue").is_none() && listener.get("pid").is_none());
        let conn = data_of(&sink.events[1]);
        assert_eq!(conn.get("state").and_then(Value::as_str), Some("ESTABLISHED"));
        assert_eq!(conn.get("inode"), Some(&uint(5555)));
        assert_eq!(conn.get("tx_queue"), Some(&uint(16)));
        assert!(conn.get("rx_queue").is_none());
        assert_eq!(conn.get("pid"), Some(&Value::from(100u32)));
        assert_eq!(conn.get("comm").and_then(Value::as_str), Some("nc?x"));
        assert_eq!(conn.get("exe").and_then(Value::as_str), Some("/usr/bin/nc"));
        let watch = data_of(&sink.events[2]);
        assert_eq!(watch.get("state").and_then(Value::as_str), Some("SYN_SENT"));
        assert_eq!(watch.get("inode"), Some(&uint(7777)));
        assert!(watch.get("pid").is_none(), "7777 is held by no readable numeric process");
        sink.events.clear();
        // A quiet look emits nothing (and so looks up no owner).
        col.step(&mut sink, 3_000).unwrap();
        assert!(sink.events.is_empty());
    }

    #[test]
    fn baseline_and_closing_records_are_opt_in_for_stream_delivery() {
        let me = Ipv4Addr::new(192, 0, 2, 10);
        let peer = Ipv4Addr::new(198, 51, 100, 20);
        let first = [
            row_v4(me, 41000, peer, 443, 0x01, ("00000000:00000000", 1000, 111)),
            row_v4(me, 41001, peer, 22, 0x01, ("00000000:00000000", 1000, 112)),
        ];
        let udp = row_v4(me, 5353, peer, 53, 0x01, ("00000000:00000000", 1000, 113));
        let closing = row_v4(me, 41002, peer, 443, 0x06, ("00000000:00000000", 0, 0));
        let run = |on: bool| {
            let dir = crate::state::testutil::tmpdir();
            fs::write(dir.path().join("tcp"), format!("header\n{}{}", first[0], first[1])).unwrap();
            fs::write(dir.path().join("udp"), format!("header\n{udp}")).unwrap();
            let mut col = fixture_collector(dir.path(), true);
            col.set_record_baseline_and_closing(on);
            let mut sink = MemorySink::with_capacity(64);
            col.step(&mut sink, 1_000).unwrap();
            let baseline: Vec<Value> = sink.events.iter().map(data_of).collect();
            sink.events.clear();
            fs::write(dir.path().join("tcp"), format!("header\n{}{}{closing}", first[0], first[1])).unwrap();
            col.step(&mut sink, 2_000).unwrap();
            let routes: Vec<Route> = sink.events.iter().map(AgentEvent::route).collect();
            (baseline, sink.events.iter().map(data_of).collect::<Vec<_>>(), routes)
        };

        // Off (the default): the first look is its count only and a closing row is unseen.
        let (baseline, later, _) = run(false);
        assert_eq!(baseline.len(), 1);
        assert_eq!(baseline[0].get("kind").and_then(Value::as_str), Some("net_listener_baseline"));
        assert_eq!(baseline[0].get("conn_count"), Some(&uint(3)));
        assert!(later.is_empty(), "{later:?}");

        // On: every pre-existing connection (TCP and UDP) and the closing TCP row.
        let (baseline, later, routes) = run(true);
        let kinds: Vec<&str> = baseline.iter().filter_map(|d| d.get("kind").and_then(Value::as_str)).collect();
        assert_eq!(kinds, ["net_listener_baseline", "net_conn_new", "net_conn_new", "net_conn_new"]);
        for d in &baseline[1..] {
            assert_eq!(d.get("baseline"), Some(&Value::Bool(true)));
            assert_eq!(d.get("first_seen").and_then(Value::as_str), Some("open"));
            assert_eq!(d.get("state").and_then(Value::as_str), Some("ESTABLISHED"));
        }
        let protos: BTreeSet<&str> =
            baseline[1..].iter().filter_map(|d| d.get("proto").and_then(Value::as_str)).collect();
        assert_eq!(protos, BTreeSet::from(["tcp", "udp"]));
        assert_eq!(later.len(), 1, "{later:?}");
        assert_eq!(routes, [Route::RetainOnly]);
        let c = &later[0];
        assert_eq!(c.get("kind").and_then(Value::as_str), Some("net_conn_new"));
        assert_eq!(c.get("first_seen").and_then(Value::as_str), Some("closing"));
        assert_eq!(c.get("state").and_then(Value::as_str), Some("TIME_WAIT"));
        assert_eq!(c.get("remote_port"), Some(&int(443)));
        assert!(c.get("inode").is_none() && c.get("baseline").is_none());
    }

    #[test]
    fn a_full_record_with_its_owner_stays_far_below_the_box_line() {
        let ip = Ipv6Addr::from([0xab; 16]).to_string();
        let conn = ConnKey {
            proto: "tcp6",
            local_ip: ip.clone(),
            local_port: u16::MAX,
            remote_ip: ip,
            remote_port: u16::MAX,
            uid: u32::MAX,
        };
        let id = "😀".repeat(48);
        let meta = SockMeta { state: 0x04, inode: u64::MAX, tx_queue: u64::MAX, rx_queue: u64::MAX };
        let mut data = connection_data(&id, "net_conn_new", u64::MAX, &conn, false, Some("closing"), &meta);
        data.insert("baseline".into(), Value::Bool(true));
        data.insert("pid".into(), Value::from(u32::MAX));
        data.insert("comm".into(), Value::from(printable(&"\u{1}".repeat(64), MAX_COMM_BYTES as usize).as_str()));
        data.insert("exe".into(), Value::from(printable(&"😀".repeat(256), MAX_EXE_CHARS).as_str()));
        let event = AgentEvent::build(Source::Net, Route::RetainOnly, i64::MAX, data).unwrap();
        println!("full record line: {}", event.encoded().len() + 1);
        assert!(event.encoded().len() < 4_096, "{}", event.encoded().len());
    }

    #[test]
    #[ignore = "synthetic recorder cost measurement"]
    fn recorder_look_measurement() {
        use crate::event::Admission;
        use std::io::{BufWriter, Write};

        struct Discard;
        impl EventSink for Discard {
            fn admit(&mut self, batch: &[AgentEvent]) -> Result<Admission, SinkError> {
                Ok(Admission { accepted: batch.len(), duplicates: 0 })
            }
        }

        let rows: usize = std::env::var("SPUD_NET_ROWS").unwrap().parse().unwrap();
        let tables: usize = std::env::var("SPUD_NET_TABLES").unwrap_or_else(|_| "1".to_owned()).parse().unwrap();
        let dir = crate::state::testutil::tmpdir();
        let me = Ipv4Addr::new(192, 0, 2, 1);
        let peer = Ipv4Addr::new(198, 51, 100, 1);
        for (name, v6) in TABLES.into_iter().take(tables) {
            let mut file = BufWriter::new(fs::File::create(dir.path().join(name)).unwrap());
            writeln!(file, "header").unwrap();
            for i in 0..rows {
                let port = 30000 + u16::try_from(i).unwrap();
                let state = if name.starts_with("tcp") { 0x06 } else { 0x01 };
                let line = if v6 {
                    line_v6(me.to_ipv6_mapped(), port, peer.to_ipv6_mapped(), 443, state, 0)
                } else {
                    line_v4(me, port, peer, 443, state, 0)
                };
                writeln!(file, "{:<149}", line.trim_end()).unwrap();
            }
        }

        let mut recorder = fixture_collector(dir.path(), false);
        recorder.enable_recording(15_000, 15_000, 1_000);
        if std::env::var_os("SPUD_NET_CONTROL").is_some() {
            return;
        }
        let began = Instant::now();
        let step = recorder.step_bounded(&mut Discard, 1_000, 16, 256 * 1024).unwrap();
        let elapsed = began.elapsed();
        println!(
            "{rows} rows x {tables} tables: {} us, {} bytes read/admitted, {} connections tracked, {:?}",
            elapsed.as_micros(),
            step.bytes,
            recorder.conns.len(),
            recorder.losses()
        );
    }

    #[test]
    fn exports_posture_pack_snapshot_from_proc_net_listeners() {
        let dir = crate::state::testutil::tmpdir();
        let tcp = format!(
            "header\n{}{}",
            line_v4(Ipv4Addr::UNSPECIFIED, 22, Ipv4Addr::UNSPECIFIED, 0, 0x0A, 0),
            line_v4(Ipv4Addr::LOCALHOST, 8080, Ipv4Addr::UNSPECIFIED, 0, 0x0A, 1000),
        );
        let tcp6 = format!("header\n{}", line_v6(Ipv6Addr::UNSPECIFIED, 443, Ipv6Addr::UNSPECIFIED, 0, 0x0A, 0),);
        fs::write(dir.path().join("tcp"), tcp).unwrap();
        fs::write(dir.path().join("tcp6"), tcp6).unwrap();

        let collector = fixture_collector(dir.path(), true);
        let snap = collector.export_posture_snapshot("host-a", 1_793_000_500, 86_400).unwrap();
        assert_eq!(snap.get("schema").and_then(Value::as_str), Some("spudguard.posture-pack.snapshot.v1"));
        assert_eq!(snap.get("host_id").and_then(Value::as_str), Some("host-a"));
        assert_eq!(snap.get("listeners_complete").and_then(Value::as_bool), Some(true));
        let listeners = snap.get("listeners").and_then(Value::as_array).unwrap();
        assert_eq!(listeners.len(), 3);
        assert!(listeners.iter().any(|l| l.get("port").and_then(Value::as_i64) == Some(22)
            && l.get("address").and_then(Value::as_str) == Some("0.0.0.0")
            && l.get("proto").and_then(Value::as_str) == Some("tcp")));
        assert!(listeners.iter().any(|l| l.get("port").and_then(Value::as_i64) == Some(443)
            && l.get("address").and_then(Value::as_str) == Some("::")
            && l.get("proto").and_then(Value::as_str) == Some("tcp")));
        assert!(collector.export_posture_snapshot("bad host!", 1_793_000_500, 86_400).is_err());
    }
}
