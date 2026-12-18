//! The sensor engine: scope filter, flow table, timers, record emission and fault handling.
//!
//! Pure logic over injected inputs: packets come from a [`PacketSource`] or direct calls,
//! wall time is passed in (never read), and records go to a [`RecordSink`] only after they
//! pass the projected-v1 validator. Memory is bounded by `max_flows`, the parser budget and
//! the pending-application cap; eviction under pressure is counted and visible.

use crate::clock::Clock;
use crate::decode::{Decoded, L4, MacAddr, Skip, decode, decode_supplied};
use crate::dedup::{MirrorDedup, MirrorDedupConfig};
use crate::error::SensorError;
use crate::flow::{Ctx, Ep, EXTENDED_SCHEMA, ExtendedOpts, Flow, FlowKey, LinkScope, Proto, Timeouts, icmp_ports, is_ipv4_mapped, is_link_scoped};
use crate::health::{CaptureMonitor, FaultCode, Health, LossReport, capture_stats_value};
use crate::l2_anomaly::{L2Alert, L2AnomalyDetector, L2Config};
use crate::projected::parse_projected_record;
use crate::record::Record;
use crate::source::{CaptureScope, FrameMeta, LinkType, PacketSource, SourceStats};
use crate::uid::UidSource;
use crate::util::{Budget, inc};
use spud_proto::Value;
use std::collections::{BTreeSet, HashMap, HashSet};

/// Latest packet timestamp accepted (the consumer's 4,102,444,800 s ceiling), in nanoseconds.
pub const MAX_TS_NS: u64 = 4_102_444_800 * 1_000_000_000;
/// A frame or idle tick further than this behind the sensor's clock is a wall-clock step back
/// (counted in `clock_steps_back`); closer ones are reordering and are clamped
/// (`time_regressions`), as before.
pub const CLOCK_STEP_BACK_NS: u64 = 5 * 1_000_000_000;
const UID_ATTEMPTS: usize = 8;
/// Flows, nearest deadline first, looked at for an unanswered one when the table is full.
const EVICT_SCAN: usize = 64;
/// Flush between flows once this many records have accumulated. One flow can emit several rows.
const FINALIZE_BATCH_RECORDS: usize = 256;
/// Hard cap on queued opt-in extended sidecar records before draining.
const MAX_EXTENDED_OUTBOX: usize = 2_048;

/// Sensor configuration. All limits are explicit; none is silently adjusted.
#[derive(Clone, Debug)]
pub struct SensorConfig {
    /// The host interface MAC (observation scope).
    pub own_mac: MacAddr,
    /// Maximum tracked flows; the flow with the earliest deadline is evicted (and counted).
    pub max_flows: usize,
    /// Timers.
    pub timeouts: Timeouts,
    /// Bytes of transient parser buffers allowed across all flows.
    pub parser_budget_bytes: usize,
    /// Pending DNS/HTTP halves allowed across all flows before the touched flow is flushed.
    pub max_pending_app: usize,
    /// Capture interface label used for flow-key scope when the source does not supply one.
    /// Zero means "not identified"; link-local flows created then are counted as
    /// `link_local_unscoped` because flows on different links may have merged.
    pub interface: u32,
    /// Mirrored-duplicate filter. `None` (default) keeps every frame; enable it only for a
    /// supplied mirror vantage, where one packet can arrive twice.
    pub mirror_dedup: Option<MirrorDedupConfig>,
    /// Opt-in: emit TLS JA4 fingerprints and TLS 1.2 structural certificate flags to the
    /// extended record outbox (`false` by default).
    pub emit_tls_ja4: bool,
    /// Opt-in: emit QUIC Long Header Initial metadata to the extended record outbox
    /// (`false` by default).
    pub emit_quic: bool,
    /// Opt-in: passive L2 anomaly detector (ARP spoof, rogue DHCPv4, rogue IPv6 RA).
    /// `None` (default) disables L2 frame inspection.
    pub l2_anomaly: Option<L2Config>,
}

impl SensorConfig {
    /// Defaults sized for a small sensor: a few MiB of flow state in total.
    pub fn new(own_mac: MacAddr) -> Self {
        SensorConfig {
            own_mac,
            max_flows: 8_192,
            timeouts: Timeouts::default(),
            parser_budget_bytes: 4 * 1024 * 1024,
            max_pending_app: 32_768,
            interface: 0,
            mirror_dedup: None,
            emit_tls_ja4: false,
            emit_quic: false,
            l2_anomaly: None,
        }
    }

    fn validate(&self) -> Result<(), SensorError> {
        if self.max_flows == 0 || self.parser_budget_bytes == 0 || self.max_pending_app == 0 {
            return Err(SensorError::ConfigInvalid);
        }
        if let Some(dedup) = &self.mirror_dedup {
            dedup.validate()?;
        }
        Ok(())
    }
}

/// Why a sink refused a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkError {
    /// The durable store is full.
    Full,
    /// Any other durable-store failure.
    Failed,
}

/// Destination for validated records (the narrow adapter to a durable store).
pub trait RecordSink {
    /// Accept one record. `canonical_json` is exactly what the consumer will hash and store
    /// (at most 4,096 bytes, already validated). An error makes the sensor stop admitting
    /// packets: the durable boundary failed and that must stay distinguishable from loss.
    fn accept(&mut self, record: &Record, canonical_json: &[u8]) -> Result<(), SinkError>;
}

/// Collects records in memory (tests and offline replay).
#[derive(Debug, Default)]
pub struct VecSink {
    /// Accepted records with their canonical bytes.
    pub items: Vec<(Record, Vec<u8>)>,
    /// When set, the sink refuses every record after this many were accepted.
    pub capacity: Option<usize>,
}

impl VecSink {
    /// Unlimited sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sink that reports `Full` after `capacity` records.
    pub fn with_capacity_limit(capacity: usize) -> Self {
        VecSink { items: Vec::new(), capacity: Some(capacity) }
    }

    /// Records of one kind, in arrival order.
    pub fn of_kind(&self, kind: &str) -> Vec<&Record> {
        self.items.iter().map(|(r, _)| r).filter(|r| r.kind() == kind).collect()
    }
}

impl RecordSink for VecSink {
    fn accept(&mut self, record: &Record, canonical_json: &[u8]) -> Result<(), SinkError> {
        if self.capacity.is_some_and(|cap| self.items.len() >= cap) {
            return Err(SinkError::Full);
        }
        self.items.push((record.clone(), canonical_json.to_vec()));
        Ok(())
    }
}

/// Sensor lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Admitting packets.
    Running,
    /// Gracefully stopped: flows finalized and records flushed.
    Stopped,
    /// Sticky fault: no more packets are admitted.
    Fault(FaultCode),
}

/// What [`Sensor::run`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunSummary {
    /// Frames read from the source.
    pub frames: u64,
    /// Records the sink accepted during the whole life of the sensor.
    pub records: u64,
    /// Final status.
    pub status: Status,
}

/// The sensor engine.
pub struct Sensor {
    cfg: SensorConfig,
    flows: HashMap<u64, Flow>,
    index: HashMap<FlowKey, u64>,
    sched: BTreeSet<(u64, u64)>,
    uids: HashSet<String>,
    next_id: u64,
    now_ns: u64,
    health: Health,
    budget: Budget,
    uid_source: Box<dyn UidSource + Send>,
    pending_app: usize,
    outbox: Vec<Record>,
    status: Status,
    monitor: Option<CaptureMonitor>,
    sink_failed: bool,
    dedup: Option<MirrorDedup>,
    capture_scope: CaptureScope,
    l2: Option<L2AnomalyDetector>,
    extended_outbox: Vec<Value>,
    extended_dropped: u64,
}

impl std::fmt::Debug for Sensor {
    // Counts only; no addresses, UIDs or bytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sensor").field("flows", &self.flows.len()).field("status", &self.status).finish_non_exhaustive()
    }
}

impl Sensor {
    /// Build a sensor. Fails on an invalid configuration.
    pub fn new(cfg: SensorConfig, uid_source: Box<dyn UidSource + Send>) -> Result<Self, SensorError> {
        cfg.validate()?;
        let budget = Budget::new(cfg.parser_budget_bytes);
        let dedup = cfg.mirror_dedup.map(MirrorDedup::new).transpose()?;
        let l2 = cfg.l2_anomaly.clone().map(L2AnomalyDetector::new);
        Ok(Sensor {
            cfg,
            flows: HashMap::new(),
            index: HashMap::new(),
            sched: BTreeSet::new(),
            uids: HashSet::new(),
            next_id: 1,
            now_ns: 0,
            health: Health::default(),
            budget,
            uid_source,
            pending_app: 0,
            outbox: Vec::new(),
            status: Status::Running,
            monitor: None,
            sink_failed: false,
            dedup,
            capture_scope: CaptureScope::OwnMac,
            l2,
            extended_outbox: Vec::new(),
            extended_dropped: 0,
        })
    }

    /// Pipeline counters.
    pub fn health(&self) -> &Health {
        &self.health
    }

    /// Lifecycle state.
    pub fn status(&self) -> Status {
        self.status
    }

    /// Admission scope of this sensor's input. Supplied captures have unverified vantage;
    /// their recorded interface labels and direction never establish local-host ownership.
    /// Projected-v1 records have no provenance field, so replay callers must retain this
    /// scope alongside their output and must not publish it as verified own-host capture.
    pub fn capture_scope(&self) -> CaptureScope {
        self.capture_scope
    }

    /// Live flows.
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    /// Transient parser-buffer bytes currently reserved.
    pub fn parser_bytes_reserved(&self) -> usize {
        self.budget.used()
    }

    /// Pending application halves across all flows.
    pub fn pending_app(&self) -> usize {
        self.pending_app
    }

    /// Drain queued opt-in extended metadata records (`spudguard.netsensor-extended.v1`).
    /// Always empty unless `emit_tls_ja4`, `emit_quic`, or `l2_anomaly` is enabled.
    pub fn take_extended_records(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.extended_outbox)
    }

    /// Number of extended metadata records dropped because the bounded outbox was full.
    pub fn extended_dropped(&self) -> u64 {
        self.extended_dropped
    }

    fn push_extended_l2(&mut self, alert: &L2Alert) {
        if self.extended_outbox.len() >= MAX_EXTENDED_OUTBOX {
            self.extended_dropped = self.extended_dropped.saturating_add(1);
            return;
        }
        let mut m = match alert.to_value() {
            Value::Object(map) => map,
            _ => spud_proto::Map::new(),
        };
        m.insert("schema".into(), Value::from(EXTENDED_SCHEMA));
        self.extended_outbox.push(Value::Object(m));
    }

    /// Start watching capture statistics (call when the source can report them).
    pub fn enable_capture_monitor(&mut self, now_mono_ms: u64) {
        if self.monitor.is_none() {
            self.monitor = Some(CaptureMonitor::new(now_mono_ms));
        }
    }

    /// A full loss statement. `loss_observable` is false until a source reports counters.
    pub fn loss_report(&self) -> LossReport {
        LossReport {
            indicators: self.health.loss_indicators(),
            loss_observable: self.monitor.as_ref().is_some_and(|m| m.reports() > 0),
            capture_dropped_total: self.monitor.as_ref().map_or(0, CaptureMonitor::dropped_total),
            capture_loss_events: self.monitor.as_ref().map_or(0, CaptureMonitor::loss_events),
            fault: match self.status {
                Status::Fault(code) => Some(code),
                _ => None,
            },
        }
    }

    /// The capture-statistics watchdog, once a source has reported counters or one was enabled.
    pub fn capture_monitor(&self) -> Option<&CaptureMonitor> {
        self.monitor.as_ref()
    }

    /// The `capture_stats` health object from real source counters, or `None` when the
    /// source has reported none (an invented zero would hide that loss is unobservable).
    pub fn capture_stats(&self, wall_secs: f64) -> Option<Value> {
        let stats = self.monitor.as_ref()?.last()?;
        capture_stats_value(wall_secs, &stats)
    }

    /// Raise a sticky fault. Visible inside the crate so a driving loop that reads the source
    /// itself (the `spud-netsensord` service) faults exactly as [`Sensor::run`] does.
    pub(crate) fn fault(&mut self, code: FaultCode) {
        if self.status == Status::Running {
            self.status = Status::Fault(code);
        }
    }

    /// Fold one capture-statistics report. A rise in the drop count is counted as loss (see
    /// [`Sensor::capture_monitor`]); only a counter regression is a sticky fault here.
    pub fn observe_source_stats(&mut self, stats: SourceStats, now_mono_ms: u64) -> Result<(), SensorError> {
        let monitor = self.monitor.get_or_insert_with(|| CaptureMonitor::new(now_mono_ms));
        match monitor.observe(stats, now_mono_ms) {
            Ok(()) => Ok(()),
            Err(code) => {
                self.fault(code);
                Err(SensorError::Faulted(code.as_str()))
            }
        }
    }

    /// Check the capture heartbeat deadlines (independent of packet arrival).
    pub fn check_liveness(&mut self, now_mono_ms: u64) -> Result<(), SensorError> {
        let Some(monitor) = self.monitor.as_mut() else { return Ok(()) };
        match monitor.check_liveness(now_mono_ms) {
            Ok(()) => Ok(()),
            Err(code) => {
                self.fault(code);
                Err(SensorError::Faulted(code.as_str()))
            }
        }
    }

    // ---- packet path -------------------------------------------------------------------------

    /// Process one captured frame. `wall` is the emission clock for any records produced.
    pub fn ingest(
        &mut self,
        meta: &FrameMeta,
        frame: &[u8],
        wall: f64,
        sink: &mut dyn RecordSink,
    ) -> Result<(), SensorError> {
        self.ingest_on(meta, frame, self.cfg.interface, wall, sink)
    }

    /// Like [`Sensor::ingest_on`], draining extended records at finalization batch boundaries.
    pub fn ingest_on_with_extended(
        &mut self,
        meta: &FrameMeta,
        frame: &[u8],
        link: u32,
        wall: f64,
        sink: &mut dyn RecordSink,
        on_extended: &mut dyn FnMut(Vec<Value>),
    ) -> Result<(), SensorError> {
        let mut cb: Option<&mut dyn FnMut(Vec<Value>)> = Some(on_extended);
        self.ingest_frame(meta, frame, link, LinkType::Ethernet, wall, sink, &mut cb)
    }

    /// Like [`Sensor::ingest`] for a frame seen on the link labelled `link` (zero: not
    /// identified). Flows on different links never merge, even with identical addresses.
    pub fn ingest_on(
        &mut self,
        meta: &FrameMeta,
        frame: &[u8],
        link: u32,
        wall: f64,
        sink: &mut dyn RecordSink,
    ) -> Result<(), SensorError> {
        self.ingest_frame(meta, frame, link, LinkType::Ethernet, wall, sink, &mut None)
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_frame(
        &mut self,
        meta: &FrameMeta,
        frame: &[u8],
        link: u32,
        link_type: LinkType,
        wall: f64,
        sink: &mut dyn RecordSink,
        on_extended: &mut Option<&mut dyn FnMut(Vec<Value>)>,
    ) -> Result<(), SensorError> {
        if self.status != Status::Running {
            return Err(SensorError::NotRunning);
        }
        inc(&mut self.health.frames_seen);
        if meta.orig_len > meta.cap_len {
            inc(&mut self.health.capture_truncated);
        }
        if meta.ts_ns > MAX_TS_NS {
            inc(&mut self.health.bad_timestamp);
            return Ok(());
        }
        let ts = if meta.ts_ns < self.now_ns {
            if self.now_ns - meta.ts_ns > CLOCK_STEP_BACK_NS {
                self.step_back(meta.ts_ns, wall, sink, on_extended);
                meta.ts_ns
            } else {
                inc(&mut self.health.time_regressions);
                self.now_ns
            }
        } else {
            meta.ts_ns
        };
        self.expire(ts, wall, sink, on_extended);
        self.now_ns = ts;
        // Finish delivering old records before admitting a new frame. A full batch can fail
        // with an empty outbox, so check the sticky fault even when there is no tail to flush.
        if self.sink_failed || !self.outbox.is_empty() {
            self.flush(wall, sink)?;
        }
        if link_type == LinkType::Ethernet
            && let Some(l2) = self.l2.as_mut()
            && let Some(alert) = l2.observe_ethernet(frame, ts / 1_000_000_000)
        {
            self.push_extended_l2(&alert);
        }
        let decoded = if link_type == LinkType::Ethernet {
            decode(frame, self.cfg.own_mac)
        } else {
            decode_supplied(frame, link_type)
        };
        match decoded {
            Ok(decoded) => {
                inc(&mut self.health.frames_in_scope);
                if decoded.vlan.is_tagged() {
                    inc(&mut self.health.vlan_decoded);
                }
                if is_ipv4_mapped(&decoded.src) || is_ipv4_mapped(&decoded.dst) {
                    inc(&mut self.health.ipv4_mapped_frames);
                }
                let duplicate = match self.dedup.as_mut() {
                    Some(filter) => {
                        let verdict = filter.check(ts, link, frame);
                        if verdict.evicted_live {
                            inc(&mut self.health.mirror_dedup_evictions);
                        }
                        verdict.duplicate
                    }
                    None => false,
                };
                if duplicate {
                    inc(&mut self.health.mirror_duplicates);
                } else {
                    self.dispatch(&decoded, LinkScope::new(link, decoded.vlan), ts);
                }
            }
            Err(skip) => {
                if skip == Skip::Fragment {
                    let bytes = u64::from(meta.orig_len.max(meta.cap_len));
                    self.health.decode_fragment_bytes = self.health.decode_fragment_bytes.saturating_add(bytes);
                }
                self.count_skip(skip);
            }
        }
        self.flush(wall, sink)
    }

    /// Advance network time without a packet (idle live source), expiring due flows.
    pub fn tick(&mut self, net_ns: u64, wall: f64, sink: &mut dyn RecordSink) -> Result<(), SensorError> {
        self.tick_inner(net_ns, wall, sink, &mut None)
    }

    /// Like [`Sensor::tick`], draining extended records at finalization batch boundaries.
    pub fn tick_with_extended(
        &mut self,
        net_ns: u64,
        wall: f64,
        sink: &mut dyn RecordSink,
        on_extended: &mut dyn FnMut(Vec<Value>),
    ) -> Result<(), SensorError> {
        let mut cb: Option<&mut dyn FnMut(Vec<Value>)> = Some(on_extended);
        self.tick_inner(net_ns, wall, sink, &mut cb)
    }

    fn tick_inner(
        &mut self,
        net_ns: u64,
        wall: f64,
        sink: &mut dyn RecordSink,
        on_extended: &mut Option<&mut dyn FnMut(Vec<Value>)>,
    ) -> Result<(), SensorError> {
        if self.status != Status::Running {
            return Err(SensorError::NotRunning);
        }
        let net = net_ns.min(MAX_TS_NS);
        if net.saturating_add(CLOCK_STEP_BACK_NS) < self.now_ns {
            self.step_back(net, wall, sink, on_extended);
        }
        let ts = net.max(self.now_ns);
        self.expire(ts, wall, sink, on_extended);
        self.now_ns = ts;
        self.flush(wall, sink)
    }

    /// The wall clock stepped back to `ts`. Without this the sensor's time stayed at the high value
    /// until restart, flows never expired and records carried wrong times. Every open
    /// flow's times belong to the old clock, so each is finalized now (as at a restart),
    /// and time continues from `ts`. Counted in `clock_steps_back`.
    fn step_back(
        &mut self,
        ts: u64,
        wall: f64,
        sink: &mut dyn RecordSink,
        on_extended: &mut Option<&mut dyn FnMut(Vec<Value>)>,
    ) {
        inc(&mut self.health.clock_steps_back);
        self.finalize_all(wall, sink, on_extended);
        self.now_ns = ts;
    }

    /// Graceful stop: end admission, finalize every flow (application records first, one
    /// final `conn` row each), flush to the sink, and declare stopped. A crash cannot do
    /// this; that case must be detected from the unclean-stop evidence kept outside.
    pub fn finish(&mut self, wall: f64, sink: &mut dyn RecordSink) -> Result<(), SensorError> {
        self.finish_inner(wall, sink, &mut None)
    }

    /// Like [`Sensor::finish`], draining extended records at finalization batch boundaries so
    /// shutting down a large flow table never overflows `extended_outbox`.
    pub fn finish_with_extended(
        &mut self,
        wall: f64,
        sink: &mut dyn RecordSink,
        on_extended: &mut dyn FnMut(Vec<Value>),
    ) -> Result<(), SensorError> {
        let mut cb: Option<&mut dyn FnMut(Vec<Value>)> = Some(on_extended);
        self.finish_inner(wall, sink, &mut cb)
    }

    fn finish_inner(
        &mut self,
        wall: f64,
        sink: &mut dyn RecordSink,
        on_extended: &mut Option<&mut dyn FnMut(Vec<Value>)>,
    ) -> Result<(), SensorError> {
        self.finalize_all(wall, sink, on_extended);
        if let Some(cb) = on_extended.as_deref_mut()
            && !self.extended_outbox.is_empty()
        {
            cb(std::mem::take(&mut self.extended_outbox));
        }
        let flushed = self.flush(wall, sink);
        if self.status == Status::Running {
            self.status = Status::Stopped;
        }
        flushed
    }

    /// Drive a whole source: ingest frames, poll its counters, finish at end of input.
    /// Explicit supplied-capture replay requires a fresh sensor (no earlier frames or
    /// capture monitor), retains unverified scope, and never fills missing labels from
    /// the configured live interface. Existing Ethernet source/ingest APIs remain strict.
    pub fn run<S: PacketSource>(
        &mut self,
        source: &mut S,
        clock: &dyn Clock,
        sink: &mut dyn RecordSink,
    ) -> Result<RunSummary, SensorError> {
        let mut frames = 0u64;
        let outcome = match self.prepare_source(source) {
            Ok(()) => {
                if source.stats().is_some() {
                    self.enable_capture_monitor(clock.mono_ms());
                }
                self.pump(source, clock, sink, &mut frames)
            }
            Err(error) => Err(error),
        };
        // Whatever stopped the loop, end admission cleanly: finalize flows and flush.
        let finished = self.finish(clock.wall_secs(), sink);
        outcome?;
        finished?;
        Ok(RunSummary { frames, records: self.health.records_emitted(), status: self.status })
    }

    fn prepare_source<S: PacketSource>(&mut self, source: &S) -> Result<(), SensorError> {
        let scope = source.capture_scope();
        let link_type = source.link_type();
        if (link_type != LinkType::Ethernet && scope != CaptureScope::SuppliedCaptureUnverified)
            || (scope != self.capture_scope
                && (self.health.frames_seen > 0 || self.monitor.is_some() || self.capture_scope == CaptureScope::SuppliedCaptureUnverified))
        {
            self.fault(FaultCode::SourceFailure);
            return Err(SensorError::CaptureScopeInvalid);
        }
        self.capture_scope = scope;
        Ok(())
    }

    fn pump<S: PacketSource>(
        &mut self,
        source: &mut S,
        clock: &dyn Clock,
        sink: &mut dyn RecordSink,
        frames: &mut u64,
    ) -> Result<(), SensorError> {
        let scope = self.capture_scope;
        let link_type = source.link_type();
        let mut buf = Vec::new();
        loop {
            let meta = match source.next_frame(&mut buf) {
                Ok(Some(meta)) => meta,
                Ok(None) if source.idle() => {
                    self.poll_source(source, clock)?;
                    self.check_liveness(clock.mono_ms())?;
                    let net_ns = (clock.wall_secs() * 1_000_000_000.0) as u64;
                    self.tick(net_ns, clock.wall_secs(), sink)?;
                    continue;
                }
                Ok(None) => break,
                Err(error) => {
                    buf.fill(0);
                    buf.clear();
                    // Preserve the latest loss report even when this read also failed.
                    let _ = self.poll_source(source, clock);
                    self.fault(FaultCode::SourceFailure);
                    return Err(error);
                }
            };
            // A live read refreshed reset-on-read counters: check before admission,
            // including when the sink/decoder would otherwise end this iteration.
            if source.poll_each_frame() && let Err(error) = self.poll_source(source, clock) {
                buf.fill(0);
                buf.clear();
                return Err(error);
            }
            let fallback = if scope == CaptureScope::SuppliedCaptureUnverified { 0 } else { self.cfg.interface };
            let link = source.link_label().unwrap_or(fallback);
            let admitted = self.ingest_frame(&meta, &buf, link, link_type, clock.wall_secs(), sink, &mut None);
            buf.fill(0);
            buf.clear();
            admitted?;
            *frames = frames.saturating_add(1);
            if !source.poll_each_frame() && (*frames).is_multiple_of(256) {
                self.poll_source(source, clock)?;
            }
        }
        self.poll_source(source, clock)
    }

    fn poll_source<S: PacketSource>(&mut self, source: &S, clock: &dyn Clock) -> Result<(), SensorError> {
        if let Some(stats) = source.stats() {
            self.observe_source_stats(stats, clock.mono_ms())?;
        }
        Ok(())
    }

    fn count_skip(&mut self, skip: Skip) {
        let h = &mut self.health;
        match skip {
            Skip::NotOwnMac => inc(&mut h.out_of_scope_mac),
            Skip::NotIpEthertype => inc(&mut h.out_of_scope_ethertype),
            Skip::VlanTagged => inc(&mut h.out_of_scope_vlan),
            Skip::TruncatedFrame => inc(&mut h.decode_truncated_frame),
            Skip::MalformedLink => inc(&mut h.decode_malformed_link),
            Skip::MalformedIp => inc(&mut h.decode_malformed_ip),
            Skip::ExtensionLimit => inc(&mut h.decode_extension_limit),
            Skip::ExtensionTruncated => inc(&mut h.decode_extension_truncated),
            Skip::Fragment => inc(&mut h.decode_fragments),
            Skip::UnsupportedProtocol => inc(&mut h.decode_unsupported_protocol),
            Skip::TruncatedTransport => inc(&mut h.decode_truncated_transport),
            Skip::MalformedTransport => inc(&mut h.decode_malformed_transport),
        }
    }

    fn dispatch(&mut self, decoded: &Decoded<'_>, scope: LinkScope, ts: u64) {
        let (proto, src, dst, one_way) = match &decoded.l4 {
            L4::Tcp(seg) => (
                Proto::Tcp,
                Ep { ip: decoded.src, port: seg.sport },
                Ep { ip: decoded.dst, port: seg.dport },
                false,
            ),
            L4::Udp(dgram) => (
                Proto::Udp,
                Ep { ip: decoded.src, port: dgram.sport },
                Ep { ip: decoded.dst, port: dgram.dport },
                false,
            ),
            L4::Icmp(msg) => {
                let (sp, dp, one_way) = icmp_ports(msg);
                let proto = if msg.v6 { Proto::Icmp6 } else { Proto::Icmp4 };
                (proto, Ep { ip: decoded.src, port: sp }, Ep { ip: decoded.dst, port: dp }, one_way)
            }
        };
        let key = FlowKey::scoped(scope, proto, src, dst, one_way);
        let mut found = self.index.get(&key).copied();
        if let (Some(id), L4::Tcp(seg)) = (found, &decoded.l4) {
            let reuse = self.flows.get(&id).is_some_and(|flow| {
                let dir = flow.dir_of(src);
                !flow.should_flip(dir, seg) && flow.is_new_generation(dir, seg)
            });
            if reuse {
                self.finalize_flow(id);
                inc(&mut self.health.tuple_reuse);
                found = None;
            }
        }
        let id = match found {
            Some(id) => id,
            None => match self.create_flow(proto, key, src, dst, ts, &decoded.l4) {
                Some(id) => id,
                None => return,
            },
        };

        let Some(flow) = self.flows.get_mut(&id) else { return };
        let old_deadline = flow.deadline;
        let pending_before = flow.pending_app();
        {
            let extended = (self.cfg.emit_tls_ja4 || self.cfg.emit_quic).then_some(ExtendedOpts {
                emit_tls_ja4: self.cfg.emit_tls_ja4,
                emit_quic: self.cfg.emit_quic,
                out: &mut self.extended_outbox,
                cap: MAX_EXTENDED_OUTBOX,
                dropped: &mut self.extended_dropped,
            });
            let mut ctx = Ctx { health: &mut self.health, budget: &mut self.budget, out: &mut self.outbox, extended };
            let mut dir = flow.dir_of(src);
            match &decoded.l4 {
                L4::Tcp(seg) => {
                    if flow.should_flip(dir, seg) {
                        flow.flip();
                        dir = flow.dir_of(src);
                    }
                    flow.on_tcp(dir, seg, ts, &mut ctx);
                }
                L4::Udp(dgram) => flow.on_udp(dir, dgram, ts, &mut ctx),
                L4::Icmp(msg) => flow.on_icmp(dir, msg, ts),
            }
        }
        let counted = flow.pending_app();
        self.pending_app = self.pending_app.saturating_sub(pending_before).saturating_add(counted);
        if self.pending_app > self.cfg.max_pending_app {
            // Global pending cap: flush the touched flow's halves as incomplete records.
            let mut ctx = Ctx { health: &mut self.health, budget: &mut self.budget, out: &mut self.outbox, extended: None };
            flow.flush_app(&mut ctx);
            self.pending_app = self.pending_app.saturating_sub(counted).saturating_add(flow.pending_app());
        }
        self.sched.remove(&(old_deadline, id));
        flow.deadline = flow.compute_deadline(&self.cfg.timeouts);
        self.sched.insert((flow.deadline, id));
    }

    fn mint_uid(&mut self) -> Option<String> {
        for _ in 0..UID_ATTEMPTS {
            match self.uid_source.next_uid() {
                Ok(uid) if !self.uids.contains(&uid) => return Some(uid),
                Ok(_) => {}
                Err(_) => {
                    self.fault(FaultCode::EntropyUnavailable);
                    break;
                }
            }
        }
        inc(&mut self.health.uid_failures);
        None
    }

    fn create_flow(&mut self, proto: Proto, key: FlowKey, src: Ep, dst: Ep, ts: u64, l4: &L4<'_>) -> Option<u64> {
        if self.flows.len() >= self.cfg.max_flows {
            self.evict_one();
        }
        let uid = self.mint_uid()?;
        if key.scope().iface_unknown() && (is_link_scoped(&src.ip) || is_link_scoped(&dst.ip)) {
            inc(&mut self.health.link_local_unscoped);
        }
        // A first-seen SYN-ACK means the sender is the responder.
        let syn_ack_first = matches!(l4, L4::Tcp(seg) if seg.flags.syn && seg.flags.ack && !seg.flags.rst);
        let (orig, resp) = if syn_ack_first { (dst, src) } else { (src, dst) };
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let flow = Flow::new(id, uid.clone(), key, proto, orig, resp, ts);
        self.sched.insert((flow.deadline, id));
        self.index.insert(key, id);
        self.uids.insert(uid);
        self.flows.insert(id, flow);
        inc(&mut self.health.flows_created);
        Some(id)
    }

    /// Counted eviction when the table is full. Among the [`EVICT_SCAN`] flows nearest their
    /// deadline, the first that has had no reply (a SYN or probe nobody answered) is finalized
    /// early; only when all of them were answered does the nearest one go. A flood of new one-way
    /// flows therefore evicts its own kind before a live connection.
    fn evict_one(&mut self) {
        let unanswered = self
            .sched
            .iter()
            .take(EVICT_SCAN)
            .map(|(_, id)| *id)
            .find(|id| self.flows.get(id).is_some_and(|flow| !flow.answered()));
        let Some(id) = unanswered.or_else(|| self.sched.first().map(|(_, id)| *id)) else { return };
        if self.flows.get(&id).is_some_and(Flow::answered) {
            inc(&mut self.health.flows_evicted_answered);
        }
        self.finalize_flow(id);
        inc(&mut self.health.flows_evicted);
    }

    fn expire(
        &mut self,
        ts: u64,
        wall: f64,
        sink: &mut dyn RecordSink,
        on_extended: &mut Option<&mut dyn FnMut(Vec<Value>)>,
    ) {
        while let Some(&(deadline, id)) = self.sched.first() {
            if deadline > ts {
                break;
            }
            self.finalize_batched(id, wall, sink, on_extended);
        }
    }

    fn finalize_all(
        &mut self,
        wall: f64,
        sink: &mut dyn RecordSink,
        on_extended: &mut Option<&mut dyn FnMut(Vec<Value>)>,
    ) {
        let mut ids: Vec<u64> = self.flows.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            self.finalize_batched(id, wall, sink, on_extended);
        }
    }

    // Check at flow boundaries so all application records precede their final connection row.
    // A failed flush sets sink_failed. Keep draining and counting subsequent rows as lost.
    // Each caller flushes the last partial batch and propagates the sticky error.
    fn finalize_batched(
        &mut self,
        id: u64,
        wall: f64,
        sink: &mut dyn RecordSink,
        on_extended: &mut Option<&mut dyn FnMut(Vec<Value>)>,
    ) {
        self.finalize_flow(id);
        if self.outbox.len() >= FINALIZE_BATCH_RECORDS {
            let _ = self.flush(wall, sink);
        }
        if let Some(cb) = on_extended.as_deref_mut()
            && self.extended_outbox.len() >= FINALIZE_BATCH_RECORDS
        {
            cb(std::mem::take(&mut self.extended_outbox));
        }
    }

    fn finalize_flow(&mut self, id: u64) {
        let Some(mut flow) = self.flows.remove(&id) else {
            // A stale schedule entry can never outlive its flow; drop it defensively.
            self.sched.retain(|(_, sid)| *sid != id);
            return;
        };
        self.sched.remove(&(flow.deadline, id));
        self.index.remove(&flow.key);
        self.uids.remove(&flow.uid);
        self.pending_app = self.pending_app.saturating_sub(flow.pending_app());
        let extended = (self.cfg.emit_tls_ja4 || self.cfg.emit_quic).then_some(ExtendedOpts {
            emit_tls_ja4: self.cfg.emit_tls_ja4,
            emit_quic: self.cfg.emit_quic,
            out: &mut self.extended_outbox,
            cap: MAX_EXTENDED_OUTBOX,
            dropped: &mut self.extended_dropped,
        });
        let mut ctx = Ctx { health: &mut self.health, budget: &mut self.budget, out: &mut self.outbox, extended };
        flow.finalize(&mut ctx);
        inc(&mut self.health.flows_finalized);
    }

    // ---- output ----------------------------------------------------------------------------------

    /// Validate and hand queued records to the sink. A sink failure is a sticky fault and
    /// every record not accepted is counted lost; none is silently dropped.
    fn flush(&mut self, wall: f64, sink: &mut dyn RecordSink) -> Result<(), SensorError> {
        let records = std::mem::take(&mut self.outbox);
        for record in records {
            if self.sink_failed {
                inc(&mut self.health.records_lost_sink);
                continue;
            }
            let bytes = match record.to_canonical(wall) {
                Ok(bytes) => bytes,
                Err(_) => {
                    inc(&mut self.health.records_projection_rejected);
                    continue;
                }
            };
            // The producer must never emit a record its own consumer would reject.
            if parse_projected_record(&bytes, None).is_err() {
                inc(&mut self.health.records_projection_rejected);
                continue;
            }
            match sink.accept(&record, &bytes) {
                Ok(()) => match record.kind() {
                    "conn" => inc(&mut self.health.records_conn),
                    "dns" => inc(&mut self.health.records_dns),
                    "tls" => inc(&mut self.health.records_tls),
                    _ => inc(&mut self.health.records_http),
                },
                Err(_) => {
                    inc(&mut self.health.sink_failures);
                    inc(&mut self.health.records_lost_sink);
                    self.sink_failed = true;
                    self.fault(FaultCode::StoreFailure);
                }
            }
        }
        if self.sink_failed { Err(SensorError::StoreFailure) } else { Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::tests::message;
    use crate::fixtures::{Eth, Pkt};
    use crate::uid::SequentialUidSource;
    use proptest::prelude::*;

    const OWN: MacAddr = MacAddr([2, 0, 0, 0, 0, 1]);
    const SEC: u64 = 1_000_000_000;
    const NOW: u64 = 1_700_000_000 * SEC;
    const WALL: f64 = 1_700_000_500.0;

    fn query(sensor: &mut Sensor, sink: &mut VecSink, id: u16, ts_ns: u64) -> Result<(), SensorError> {
        let wire = message(id, 0x0100, &["example", "test"], 1, 0, 0, 0);
        let frame = Pkt::udp_v4(Eth::to(OWN), [192, 0, 2, 2], [192, 0, 2, 1], 41000 + id, 53).payload(&wire).build();
        let len = frame.len() as u32;
        sensor.ingest(&FrameMeta { ts_ns, cap_len: len, orig_len: len }, &frame, WALL, sink)
    }

    #[test]
    fn expiry_flushes_by_record_count_and_keeps_application_rows_first() -> Result<(), SensorError> {
        for step_back in [false, true] {
            let mut sensor = Sensor::new(SensorConfig::new(OWN), Box::new(SequentialUidSource::new()))?;
            let mut sink = VecSink::new();
            let count = FINALIZE_BATCH_RECORDS as u16 / 2 + 1;
            for id in 0..count {
                query(&mut sensor, &mut sink, id, NOW)?;
            }
            if step_back {
                sensor.step_back(NOW - 10 * SEC, WALL, &mut sink, &mut None);
            } else {
                sensor.expire(NOW + 10 * SEC, WALL, &mut sink, &mut None);
            }
            assert_eq!(sink.items.len(), FINALIZE_BATCH_RECORDS);
            assert_eq!(sensor.outbox.len(), 2);
            sensor.flush(WALL, &mut sink)?;
            assert_eq!(sink.items.len(), 2 * usize::from(count));
            let (pairs, remainder) = sink.items.as_chunks::<2>();
            assert!(remainder.is_empty());
            for [(dns, _), (conn, _)] in pairs {
                assert_eq!((dns.kind(), conn.kind()), ("dns", "conn"));
                assert_eq!(dns.uid, conn.uid);
            }
        }
        Ok(())
    }

    #[test]
    fn failed_batch_counts_remaining_records_before_any_new_admission() -> Result<(), SensorError> {
        // Both an exact batch boundary and a partial tail, during ordinary expiry and a clock step.
        for next in [NOW + 10 * SEC, NOW - 10 * SEC] {
            for count in [FINALIZE_BATCH_RECORDS as u16, FINALIZE_BATCH_RECORDS as u16 + 1] {
                let mut sensor = Sensor::new(SensorConfig::new(OWN), Box::new(SequentialUidSource::new()))?;
                let mut sink = VecSink::with_capacity_limit(FINALIZE_BATCH_RECORDS + 1);
                for id in 0..count {
                    query(&mut sensor, &mut sink, id, NOW)?;
                }
                assert_eq!(query(&mut sensor, &mut sink, count, next), Err(SensorError::StoreFailure));
                assert_eq!(sensor.status(), Status::Fault(FaultCode::StoreFailure));
                assert_eq!((sensor.flow_count(), sensor.pending_app(), sensor.outbox.len()), (0, 0, 0));
                assert_eq!(sensor.finish(WALL, &mut sink), Err(SensorError::StoreFailure));
                let health = sensor.health();
                assert_eq!((health.flows_created, health.flows_finalized), (u64::from(count), u64::from(count)));
                assert_eq!(health.sink_failures, 1);
                assert_eq!(health.records_emitted(), (FINALIZE_BATCH_RECORDS + 1) as u64);
                assert_eq!(health.records_lost_sink + health.records_emitted(), 2 * u64::from(count));
            }
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]
        #[test]
        fn table_pressure_keeps_indexes_and_pending_counts_in_sync(
            cap in 1u16..17, extra in 1u16..17, pending in 1usize..17,
        ) {
            let mut cfg = SensorConfig::new(OWN);
            cfg.max_flows = usize::from(cap);
            cfg.max_pending_app = pending;
            let mut sensor = Sensor::new(cfg, Box::new(SequentialUidSource::new()))?;
            let mut sink = VecSink::new();
            let count = cap + extra;
            for id in 0..count {
                query(&mut sensor, &mut sink, id, NOW)?;
                let live = usize::from((id + 1).min(cap));
                prop_assert_eq!(
                    (sensor.flow_count(), sensor.index.len(), sensor.sched.len(), sensor.uids.len()),
                    (live, live, live, live)
                );
                prop_assert_eq!(sensor.health().flows_evicted, u64::from((id + 1).saturating_sub(cap)));
                prop_assert!(sensor.pending_app() <= pending);
                prop_assert_eq!(sensor.pending_app() as u64 + sensor.health().records_dns, u64::from(id + 1));
            }
            sensor.tick(NOW + 10 * SEC, WALL, &mut sink)?;
            prop_assert_eq!((sensor.flow_count(), sensor.pending_app(), sensor.parser_bytes_reserved()), (0, 0, 0));
            prop_assert!(sensor.index.is_empty() && sensor.sched.is_empty() && sensor.uids.is_empty());
            let expected = u64::from(count);
            prop_assert_eq!((sensor.health().records_dns, sensor.health().records_conn), (expected, expected));
            prop_assert_eq!(sensor.health().records_projection_rejected, 0);
        }
    }
}
